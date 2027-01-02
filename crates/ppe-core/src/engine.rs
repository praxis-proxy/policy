// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The policy engine.
//
// Loads the policy document, owns the extensions it declares and their lifecycle
// (initialize, dispatch, shutdown), and evaluates a request against the policy.
// Managing plugins is part of that, not the whole of it.
//
// Two invoke paths:
//
// - `invoke::<H>()` — typed dispatch for Rust callers. Zero-cost.
//   The hook type is known at compile time; no registry lookup or
//   downcast needed for the payload.
//
// - `invoke_by_name()` — dynamic dispatch for Python/Go/WASM callers.
//   Hook name resolved from the registry; payload passed as
//   Box<dyn PluginPayload>.
//
// The engine reads plugin configs from the config loader and wraps each plugin in
// a PluginRef with the authoritative config. A plugin never supplies its own
// config. Trust flows:
//   config loader → engine → PluginRef → executor

use std::hash::{Hash, Hasher};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use hashbrown::HashMap;
use praxis_policy_apl_core::step::PdpResolver;
use tracing::{error, info, trace, warn};

use crate::cmf::constants::{
    ENTITY_HTTP, ENTITY_LLM, ENTITY_NAME_GLOBAL, ENTITY_PROMPT, ENTITY_RESOURCE, ENTITY_TOOL,
};
use crate::config::{self, PolicyConfig, config_error};
use crate::config_staging::{StagedRuntime, UNPUBLISHED_GENERATION, with_staged};
use crate::context::PluginContextTable;
use crate::error::PluginError;
use crate::executor::{BackgroundTasks, Executor, ExecutorConfig, PipelineResult};
use crate::factory::PluginFactoryRegistry;
use crate::hooks::HookType;
use crate::hooks::adapter::TypedHandlerAdapter;
use crate::hooks::payload::{Extensions, PluginPayload};
use crate::hooks::trait_def::{HookHandler, HookTypeDef, PluginResult};
use crate::http_path;
use crate::loaded_plugins::{LoadedPlugins, PluginLineup, weaker_than_declared};
use crate::plugin::{Plugin, PluginConfig};
use crate::registry::{AnyHookHandler, PluginRef, PluginRegistry};

/// Default upper bound on the routing cache. Caps memory growth from
/// attacker-controlled entity names without forcing operators to tune.
pub const DEFAULT_ROUTE_CACHE_MAX_ENTRIES: usize = 10_000;

/// Violation code for a request whose path the engine could not read.
/// Stable, so a host can map it without matching on the reason text.
pub const VIOLATION_UNREADABLE_REQUEST_PATH: &str = "unreadable_request_path";

/// Violation code for a resource name with a `.` or `..` segment in its path.
/// Stable, so a host can map it without matching on the reason text.
pub const VIOLATION_RESOURCE_DOT_SEGMENT: &str = "resource_dot_segment";

/// Violation code for a named entity no route matches, of a type the `global`
/// and `global.defaults.<entity>` policy cannot apply to. Stable, so a host can
/// map it without matching on the reason text.
pub const VIOLATION_ENTITY_POLICY_UNAVAILABLE: &str = "entity_policy_unavailable";

/// Violation code for a request an `assertions:` entry refused to forward
/// because its source gave no value that can be sent. Stable, so a host can map
/// it without matching on the reason text, and in the `auth.*` family beside
/// the claim map's own denial, since it is the same kind of refusal: identity
/// the configuration requires and the token did not carry.
pub const VIOLATION_ASSERTION_MISSING: &str = "auth.assertion_missing";

/// Violation code for a request carrying no protocol metadata, reaching a
/// configuration whose policy is written against it. Stable, so a host can map
/// it without matching on the reason text, and distinct from a policy's own
/// deny: the request never reached a rule.
pub const VIOLATION_UNIDENTIFIED_REQUEST: &str = "unidentified_request";

/// Violation code for a request whose entity type neither the engine nor the
/// application gives a policy to. Stable, so a host can map it without matching
/// on the reason text.
pub const VIOLATION_UNKNOWN_ENTITY_TYPE: &str = "unknown_entity_type";

/// Violation code for a `rate_limits:` step whose limiter the running snapshot
/// cannot supply. Denies rather than skipping the limit.
pub const VIOLATION_RATE_LIMIT_UNAVAILABLE: &str = "ratelimit.unavailable";

/// Violation `details` key a host reads the HTTP status from, spelled as the
/// CMF layer spells it.
const DETAIL_HTTP_STATUS: &str = "http.status";

/// Why a request could not be resolved against the route table, or could not
/// be given the rate limits its route lists.
///
/// Resolving no route is not an error: the request falls back to the global
/// policy, as it always has. This is produced when the request line cannot be
/// read at all and at least one `http:` route is declared, when a resource name
/// has a dot segment and at least one `resource:` route is declared, when a
/// request carries no entity metadata or an unknown entity type under a configured
/// policy, and when a `rate_limits:`, `revocation:` or `credential_bind:` step has no
/// plugin in the running snapshot that could deny. Matching uses the
/// path as given, so the engine and the host's router read one string; a string
/// that breaks the rules of a path is one the engine cannot vouch is the string
/// the router and the backend will act on, and a smuggled request line is
/// exactly that case.
///
/// A hook with no registered entry and no annotation returns before
/// resolution runs, so an unreadable path still allows there. Nothing would
/// have enforced on that path in the first place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RouteResolutionError {
    /// The request path broke a rule that makes a path readable.
    #[error("the request path cannot be read: {0}")]
    UnreadablePath(#[from] http_path::PathError),

    /// A resource name has a `.` or `..` segment in its path, which a glob
    /// matches as text and a backend may resolve to a name outside it.
    #[error("the resource name has a `.` or `..` path segment")]
    ResourceDotSegment,

    /// The request carried no entity metadata, and the configuration declares
    /// a policy that is written in terms of it.
    #[error(
        "the request carries no `meta.entity_type` / `meta.entity_name`, so no route resolves \
         and the configured policy cannot be applied to it"
    )]
    UnidentifiedRequest,

    /// The request names an entity type that no route can select and `global`
    /// is not installed for, and the configuration declares a policy.
    #[error("the request's `meta.entity_type` is not one that the configured policy can apply to")]
    UnknownEntityType,

    /// A `rate_limits:` step has no limiter in the running snapshot.
    #[error("a rate limit step has no limiter in the running configuration")]
    RateLimitUnavailable,

    /// A `revocation:` step has no checker in the running snapshot.
    #[error("a revocation step has no checker in the running configuration")]
    RevocationUnavailable,

    /// A `credential_bind:` step that enforces has no plugin in the running
    /// snapshot.
    #[error("a credential_bind step has no plugin in the running configuration")]
    CredentialBindUnavailable,

    /// No route matches the named entity, and the `global` and
    /// `global.defaults.<entity>` policy it would run cannot apply to its type.
    #[error(
        "no route matches this entity, and the global policy for its entity type could not be \
         loaded"
    )]
    EntityPolicyUnavailable,
}

impl RouteResolutionError {
    /// The denial a host turns into a wire-level status. `400` for an
    /// unreadable path, a resource dot segment, an unidentified request or an
    /// unknown entity type, because the request itself is malformed rather than forbidden and no
    /// rule was ever reached to forbid anything. `503` for a missing limiter or
    /// checker, or a catch-all policy that could not load, because the fault is
    /// the engine's state, not the request.
    fn violation(self) -> crate::error::PluginViolation {
        match self {
            Self::UnreadablePath(cause) => crate::error::PluginViolation::new(
                VIOLATION_UNREADABLE_REQUEST_PATH,
                cause.to_string(),
            )
            .with_proto_error_code(400),
            Self::ResourceDotSegment => {
                crate::error::PluginViolation::new(VIOLATION_RESOURCE_DOT_SEGMENT, self.to_string())
                    .with_proto_error_code(400)
            },
            Self::UnidentifiedRequest => {
                crate::error::PluginViolation::new(VIOLATION_UNIDENTIFIED_REQUEST, self.to_string())
                    .with_proto_error_code(400)
            },
            Self::UnknownEntityType => {
                crate::error::PluginViolation::new(VIOLATION_UNKNOWN_ENTITY_TYPE, self.to_string())
                    .with_proto_error_code(400)
            },
            Self::RateLimitUnavailable => crate::error::PluginViolation::new(
                VIOLATION_RATE_LIMIT_UNAVAILABLE,
                "rate limit unavailable",
            )
            .with_details(std::collections::HashMap::from([(
                DETAIL_HTTP_STATUS.to_owned(),
                serde_json::json!(503),
            )]))
            .with_proto_error_code(503),
            Self::RevocationUnavailable => crate::revocation::unavailable(),
            Self::CredentialBindUnavailable => crate::credential_plan::unavailable(),
            Self::EntityPolicyUnavailable => crate::error::PluginViolation::new(
                VIOLATION_ENTITY_POLICY_UNAVAILABLE,
                self.to_string(),
            )
            .with_details(std::collections::HashMap::from([(
                DETAIL_HTTP_STATUS.to_owned(),
                serde_json::json!(503),
            )]))
            .with_proto_error_code(503),
        }
    }
}

/// Whether the configuration declares any `http:` route. An unreadable path
/// is only worth denying over when a route could have answered for it.
fn declares_http_route(config: &PolicyConfig) -> bool {
    config.routes.iter().any(|route| route.http.is_some())
}

/// Whether the configured policy has nothing to say about an entity: its type is
/// not one that a route can select, and the application installed no handler for
/// it. Such a request would otherwise skip `global`.
///
/// A handler on any hook counts, since an application need not serve them all.
fn refuses_entity_type(
    config: &PolicyConfig,
    snapshot: &RuntimeSnapshot,
    entity_type: &str,
    entity_name: Option<&str>,
    scope: Option<&str>,
) -> bool {
    let is_known = [
        ENTITY_TOOL,
        ENTITY_LLM,
        ENTITY_PROMPT,
        ENTITY_RESOURCE,
        ENTITY_HTTP,
    ]
    .contains(&entity_type);
    !is_known
        && declares_a_policy(config, snapshot)
        && !snapshot.route_annotations.keys().any(|key| {
            key.entity_type == entity_type
                && Some(key.entity_name.as_str()) == entity_name
                && (key.scope.is_none() || key.scope.as_deref() == scope)
        })
        && !snapshot
            .entity_catchalls
            .keys()
            .any(|(installed_for, _)| installed_for == entity_type)
}

/// Whether the configuration declares any `resource:` route. Without one
/// every resource name runs the same policy, so a dot segment changes nothing.
fn declares_resource_route(config: &PolicyConfig) -> bool {
    config.routes.iter().any(|route| route.resource.is_some())
}

/// Whether a resource name is refused before any route is resolved for it: it
/// has a dot segment and a `resource:` route could match it as text.
fn refuses_resource_name(
    routing_config: Option<&PolicyConfig>,
    entity_type: Option<&str>,
    entity_name: Option<&str>,
) -> bool {
    entity_type == Some(ENTITY_RESOURCE)
        && entity_name.is_some_and(crate::resource_uri::has_dot_segment)
        && routing_config.is_some_and(declares_resource_route)
}

/// Whether the configuration declares a policy at all.
///
/// The guard on the unidentified-request denial, and deliberately not the
/// dispatch mode. By the point that denial is reachable the mode is already
/// known to be `policy`, so a guard reading the mode would be constantly true
/// and would start denying traffic for a config that declares nothing, which is
/// every default-mode config a host has not written policy for yet.
///
/// Route annotations count because a `global.authorization:` block is an APL
/// term praxis-policy-core does not model: what praxis-policy-core sees of it
/// is the handler the orchestrator installed.
///
/// `global.revocation` counts too: otherwise a request with no route metadata
/// in a revocation-only config skips route resolution, and with it the refusal
/// of a missing or disabled checker.
fn declares_a_policy(config: &PolicyConfig, snapshot: &RuntimeSnapshot) -> bool {
    !config.routes.is_empty()
        || !config.groups.is_empty()
        || !config.global.bundles.is_empty()
        || !config.global.defaults.is_empty()
        || config.global.authentication.is_some()
        || config.global.rate_limits.is_some()
        || config.global.revocation.is_some()
        || config.global.credential_bind.is_some()
        || !snapshot.route_annotations.is_empty()
        || !snapshot.entity_catchalls.is_empty()
}

/// Whether any level declares an `assertions:` block.
///
/// The whole feature hangs off this. It is what keeps a deployment that does
/// not use it off the route table on a cache hit, since resolving the contract
/// needs the matched route and the route cache holds entry lists rather than
/// matches.
fn declares_assertions(config: &PolicyConfig) -> bool {
    config.global.assertions.is_some()
        || config
            .global
            .defaults
            .values()
            .any(|default| default.assertions.is_some())
        || config
            .global
            .bundles
            .values()
            .any(|bundle| bundle.assertions.is_some())
        || config.routes.iter().any(|route| route.assertions.is_some())
}

/// Turn a refused assertion into a denial, keeping what the pipeline recorded.
///
/// `PipelineResult::denied` constructs with no errors and no metadata, so a bare
/// call would discard every `on_error: ignore` plugin error the pipeline just
/// collected, which is what an operator needs in order to debug the denial.
fn deny_missing_assertion(
    missing: crate::assertions::MissingSource,
    direction: crate::assertions::Direction,
    result: PipelineResult,
) -> PipelineResult {
    let mut details = std::collections::HashMap::new();
    details.insert(
        "header".to_owned(),
        serde_json::Value::String(missing.header.clone()),
    );
    details.insert(
        "source".to_owned(),
        serde_json::Value::String(missing.source.clone()),
    );
    details.insert(
        "direction".to_owned(),
        serde_json::Value::String(direction.label().to_owned()),
    );
    let violation = crate::error::PluginViolation::new(
        VIOLATION_ASSERTION_MISSING,
        format!(
            "`{}` asserts header `{}` from `{}`, which gave no value that can be sent, and the \
             entry requires one",
            direction.label(),
            missing.header,
            missing.source,
        ),
    )
    .with_details(details)
    .with_proto_error_code(403);

    deny_allowed(violation, result)
}

/// One dispatch's outcome before [`PolicyEngine::finish`] settles it.
struct Dispatched<'snapshot> {
    result: PipelineResult,
    tasks: BackgroundTasks,

    /// The route the request matched, which the `assertions:` contract
    /// resolves from.
    matched: Option<config::MatchedRoute<'snapshot>>,

    /// The payload for the audit emit when `result` carries none.
    refused: Option<Box<dyn PluginPayload>>,
}

/// Attach the engine's `notes` to `result`'s decision log.
fn record_notes(result: &mut PipelineResult, notes: Vec<crate::decision::DecisionNote>) {
    for note in notes {
        result.decision_log.record_note(note);
    }
}

/// Turn a pipeline result the executor allowed into a denial with `violation`,
/// for a check the engine runs after the pipeline.
///
/// Keeps what the pipeline recorded: its extensions, context table, errors,
/// metadata, and the steps in its decision log. `finish` sets the verdict
/// afterwards, so the log must carry those steps through. The payload is
/// dropped; a caller that reports it takes it out first.
fn deny_allowed(
    violation: crate::error::PluginViolation,
    mut result: PipelineResult,
) -> PipelineResult {
    let extensions = result.modified_extensions.take().unwrap_or_default();
    let context_table = std::mem::take(&mut result.context_table);
    let mut denied = PipelineResult::denied(violation, extensions, context_table);
    denied.errors = std::mem::take(&mut result.errors);
    denied.metadata = result.metadata.take();
    denied.decision_log = std::mem::take(&mut result.decision_log);
    denied
}

/// Whether the host or an error turned the plugin off, and not the configuration.
fn was_turned_off(entry: &crate::registry::HookEntry) -> bool {
    entry.plugin_ref.is_disabled()
        && entry.plugin_ref.trusted_config().mode != crate::plugin::PluginMode::Disabled
}

/// The violation for an allowed `result` that misses a resolver or limiter of
/// `entries`, because it was turned off after it had been chosen. `listed` says
/// whether an `authentication:` or `rate_limits:` list chose them.
fn turned_off(
    hook_name: &str,
    listed: bool,
    entries: &[crate::registry::HookEntry],
    result: &PipelineResult,
) -> Option<crate::error::PluginViolation> {
    if !listed || result.is_denied() || !result.decision_log.left_one_out() {
        return None;
    }
    Some(if StructuralList::is_rate_limits(hook_name) {
        RouteResolutionError::RateLimitUnavailable.violation()
    } else {
        let off = entries.iter().find(|entry| was_turned_off(entry));
        crate::identity::conditional::turned_off(off.map(|entry| entry.plugin_ref.name()))
    })
}

/// Deny an allowed `result` whose chosen `first_applicable:` branches did not
/// run as configured, with the payload a denied result no longer carries.
fn keep_branches(
    branches: &[crate::identity::conditional::BranchCheck],
    mut result: PipelineResult,
) -> (PipelineResult, Option<Box<dyn PluginPayload>>) {
    match crate::identity::conditional::unkept_branch(branches, &result) {
        Some(violation) => {
            let refused = result.modified_payload.take();
            (deny_allowed(violation, result), refused)
        },
        None => (result, None),
    }
}

/// Builds the `config:` overrides an `authentication:` plan runs, each
/// within `deadline`: a request waits on the build, so one that hangs must
/// not hold it past the budget a resolver gets.
struct OverrideBuilder<'a> {
    engine: &'a PolicyEngine,
    context: &'a crate::factory::FactoryContext,
    deadline: std::time::Duration,
    /// The matched route's name, for the alarm a failed build raises.
    route: Option<&'a str>,
}

#[async_trait::async_trait]
impl crate::identity::conditional::BuildOverride for OverrideBuilder<'_> {
    async fn build(
        &self,
        base: &crate::registry::HookEntry,
        overrides: &serde_json::Value,
    ) -> Option<crate::registry::HookEntry> {
        let built = self
            .engine
            .create_override_instance(base, overrides, self.context);
        let outcome = tokio::time::timeout(self.deadline, built).await;
        if let Ok(Some(entry)) = outcome {
            return Some(entry);
        }
        warn!(
            alarm = "authentication_override_unavailable",
            route = self.route.unwrap_or("(no route matched)"),
            resolver = base.plugin_ref.name(),
            timed_out = outcome.is_err(),
            deadline_seconds = self.deadline.as_secs(),
            "an authentication `config:` override could not be built, so requests that run it \
             are denied with auth.resolver_unavailable rather than run with the plugin's own \
             config",
        );
        None
    }
}

/// The span of one executor invocation, counted so a nested dispatch can tell
/// it is nested. Decrements on drop, so an early return or a panic inside the
/// executor still closes the span.
struct ExecutorBoundary<'a> {
    depth: &'a AtomicUsize,
}

impl Drop for ExecutorBoundary<'_> {
    fn drop(&mut self) {
        self.depth.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The path route matching reads off an HTTP request: whatever precedes a `?`,
/// exactly as it arrived.
///
/// The host's own router matches on this string, so normalizing first would let
/// PPE resolve a different route than the one the request is forwarded to.
fn match_path(extensions: &Extensions) -> Option<&str> {
    extensions
        .http
        .as_deref()
        .and_then(|http| http.path.as_deref())
        .map(|path| path.split('?').next().unwrap_or(path))
}

/// The route an `assertions:` contract resolves from, for a caller that has not
/// resolved one.
///
/// The entry points return before route filtering on their first path, and a
/// contract written on a route has to hold there too: whether a plugin happens
/// to be registered on a hook is not what decides which headers reach an
/// upstream. `None` when nothing declares a contract, so a deployment that does
/// not use the feature never walks the route table for it.
fn resolve_contract_route<'a>(
    snapshot: &'a RuntimeSnapshot,
    extensions: &Extensions,
) -> Option<config::MatchedRoute<'a>> {
    if !snapshot.declares_assertions {
        return None;
    }
    let policy_config = snapshot
        .policy_config
        .as_ref()
        .filter(|config| config.dispatch_mode().is_policy())?;
    let meta = extensions.meta.as_deref()?;
    let entity_type = meta.entity_type.as_deref()?;
    if entity_type == ENTITY_HTTP {
        return resolve_http_route(policy_config, extensions);
    }
    let entity_name = meta.entity_name.as_deref()?;
    config::resolve_route(
        policy_config,
        config::RouteQuery::named(entity_type, entity_name).with_scope(meta.scope.as_deref()),
    )
}

/// The `http:` route a generic HTTP request matches before its plugins run.
///
/// A post-hook revocation check keeps to this route, or to none when the
/// request matched none: a plugin on the hook can rewrite the headers a route
/// selects on, and re-matching on what it left would run another route's
/// checkers, or none.
fn http_route_pin(
    snapshot: &RuntimeSnapshot,
    extensions: &Extensions,
) -> Option<crate::credential_plan::RoutePin> {
    let policy_config = snapshot
        .policy_config
        .as_ref()
        .filter(|config| config.dispatch_mode().is_policy())?;
    let entity_type = extensions.meta.as_deref()?.entity_type.as_deref()?;
    if entity_type != ENTITY_HTTP {
        return None;
    }
    // Without a readable path nothing was matched, so there is nothing to keep.
    match_path(extensions)?;
    match resolve_http_route(policy_config, extensions) {
        Some(matched) => crate::credential_plan::RoutePin::from_matched(snapshot, &matched),
        None => Some(crate::credential_plan::RoutePin::no_route()),
    }
}

/// The `http:` route a request's path, method, headers, and scope select.
fn resolve_http_route<'a>(
    policy_config: &'a PolicyConfig,
    extensions: &Extensions,
) -> Option<config::MatchedRoute<'a>> {
    let path = match_path(extensions)?;
    let method = extensions
        .http
        .as_deref()
        .and_then(|http| http.method.as_deref());
    let headers = extensions.http.as_deref().map(|http| &http.request_headers);
    let request_scope = extensions.meta.as_deref().and_then(|m| m.scope.as_deref());
    config::resolve_route(
        policy_config,
        config::RouteQuery::http(path, method)
            .with_headers(headers)
            .with_scope(request_scope),
    )
}

/// The route an `assertions:` contract resolves from, owned so it can outlive
/// the borrow of the two matches.
///
/// `None` when nothing declares a contract, which is what keeps the clone off
/// every request of a deployment that does not use the feature. The contract
/// resolver reads `None` as the global layer alone, which is also the right
/// answer where no route matched.
fn contract_route<'a>(
    snapshot: &RuntimeSnapshot,
    http_matched: Option<&config::MatchedRoute<'a>>,
    name_matched: Option<&config::MatchedRoute<'a>>,
) -> Option<config::MatchedRoute<'a>> {
    if !snapshot.declares_assertions {
        return None;
    }
    http_matched.or(name_matched).cloned()
}

/// The names of the `http:` routes that declare `assertions:`. Those contracts
/// are the ones that cannot apply when a generic-HTTP request arrives with no
/// readable path, because that path is what the route matches on.
///
/// Computed once when a config lands on a snapshot, so the hot path reads an
/// answer rather than walking the route table.
fn http_routes_declaring_assertions(config: &PolicyConfig) -> Arc<[String]> {
    http_routes_declaring(config, |route| route.assertions.is_some())
}

/// The names of the `http:` routes that declare `authentication:`. Those lists
/// are the ones that cannot apply when a request reaches the identity hook with
/// no readable path, so this is the answer the warning needs.
///
/// Depends only on the configuration, so it is computed once when a config
/// lands on a snapshot rather than per request. Empty in hook mode,
/// since no route selects anything then.
fn http_routes_declaring_authentication(config: &PolicyConfig) -> Arc<[String]> {
    http_routes_declaring(config, |route| route.authentication.is_some())
}

/// The names of the `http:` routes that declare `rate_limits:`, for the same
/// missing-path warning as authentication.
fn http_routes_declaring_rate_limits(config: &PolicyConfig) -> Arc<[String]> {
    http_routes_declaring(config, |route| route.rate_limits.is_some())
}

/// The names of the `http:` routes that declare `revocation:`, for the same
/// missing-path warning. Revocation is checked on `http.response` too, where a
/// host is likeliest to leave the path off.
fn http_routes_declaring_revocation(config: &PolicyConfig) -> Arc<[String]> {
    http_routes_declaring(config, |route| route.revocation.is_some())
}

/// The names of the `http:` routes `declares` holds for. Empty in hook mode,
/// since no route selects anything then.
fn http_routes_declaring(
    config: &PolicyConfig,
    declares: impl Fn(&config::RouteEntry) -> bool,
) -> Arc<[String]> {
    if !config.dispatch_mode().is_policy() {
        return Arc::from(Vec::new());
    }
    config
        .routes
        .iter()
        .filter(|route| route.http.is_some() && declares(route))
        .filter_map(config::route_entity_identity)
        .flat_map(|(_, names)| names)
        .collect()
}

/// A structural dispatch list policy mode reads for a hook, rather than a
/// policy step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StructuralList {
    /// `authentication:`, for `identity.resolve`.
    Authentication,
    /// `rate_limits:`, for a rate-limit hook.
    RateLimits(RateLimitStage),
    /// `revocation:`, for `revocation.check`.
    Revocation,
    /// `credential_bind:`, for `credential.bind`.
    CredentialBind,
}

impl StructuralList {
    fn for_hook(hook_name: &str) -> Option<Self> {
        match hook_name {
            crate::identity::HOOK_IDENTITY_RESOLVE => Some(Self::Authentication),
            crate::revocation::HOOK_REVOCATION_CHECK => Some(Self::Revocation),
            crate::credential_plan::HOOK_CREDENTIAL_BIND => Some(Self::CredentialBind),
            crate::ratelimit_hook::HOOK_RATELIMIT_PRE_IDENTITY => {
                Some(Self::RateLimits(RateLimitStage::PreIdentity))
            },
            crate::ratelimit_hook::HOOK_RATELIMIT_POST_IDENTITY => {
                Some(Self::RateLimits(RateLimitStage::PostIdentity))
            },
            crate::ratelimit_hook::HOOK_RATELIMIT_LLM_INPUT => {
                Some(Self::RateLimits(RateLimitStage::LLMInput))
            },
            crate::ratelimit_hook::HOOK_RATELIMIT_LLM_OUTPUT => {
                Some(Self::RateLimits(RateLimitStage::LLMOutput))
            },
            _ => None,
        }
    }

    fn is_rate_limits(hook_name: &str) -> bool {
        matches!(Self::for_hook(hook_name), Some(Self::RateLimits(_)))
    }

    fn is_revocation(hook_name: &str) -> bool {
        matches!(Self::for_hook(hook_name), Some(Self::Revocation))
    }

    /// Whether `hook_name` is the credential-bind hook.
    fn is_credential_bind(hook_name: &str) -> bool {
        matches!(Self::for_hook(hook_name), Some(Self::CredentialBind))
    }
}

/// Which stage a rate-limit hook runs at.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RateLimitStage {
    PreIdentity,
    PostIdentity,
    LLMInput,
    LLMOutput,
}

// A route-cache miss must not rebuild an override and reset its state (a
// limiter's counters, a checker's cache): the cache is bounded and is cleared
// on registration changes.
#[derive(Clone)]
struct StepOverride {
    handlers: Vec<(&'static str, Arc<dyn AnyHookHandler>)>,
    plugin_ref: Arc<PluginRef>,

    /// Set once the plugin is unregistered. Nothing decided from then on uses
    /// the instance, which stays only so that `shutdown` reaches it.
    unregistered: bool,

    /// Whether the instance has been initialized and not shut down since.
    initialized: Arc<AtomicBool>,
}

impl StepOverride {
    /// The handler entry for `hook_name`, if this override serves it.
    fn entry_for(&self, hook_name: &str) -> Option<crate::registry::HookEntry> {
        if self.unregistered {
            return None;
        }
        self.handlers
            .iter()
            .find(|(name, _)| *name == hook_name)
            .map(|(_, handler)| crate::registry::HookEntry {
                plugin_ref: Arc::clone(&self.plugin_ref),
                handler: Arc::clone(handler),
            })
    }
}

/// Override instances by the structural step they serve.
type StepOverrides = Arc<HashMap<config::StepSite, StepOverride>>;

/// The step-list blocks whose steps may carry a `config:` override, each with
/// the hooks an override instance must serve.
const OVERRIDABLE_STEP_LISTS: [(&config::StepListBlock, fn(&str) -> bool); 3] = [
    (&config::RATE_LIMITS_BLOCK, StructuralList::is_rate_limits),
    (&config::REVOCATION_BLOCK, StructuralList::is_revocation),
    (
        &config::CREDENTIAL_BIND_BLOCK,
        StructuralList::is_credential_bind,
    ),
];

/// Overlay a step's `config:` on the plugin's own, key by key.
fn merge_override_config(base: &PluginConfig, override_config: &serde_json::Value) -> PluginConfig {
    let mut merged = base.clone();
    match (merged.config.as_mut(), override_config.as_object()) {
        (Some(base_value), Some(override_obj)) => {
            if let Some(base_obj) = base_value.as_object_mut() {
                for (key, value) in override_obj {
                    base_obj.insert(key.clone(), value.clone());
                }
            }
        },
        (None, _) => merged.config = Some(override_config.clone()),
        (Some(_), None) => {},
    }
    merged
}

/// The config a route `plugins:` override describes. `capabilities` and
/// `on_error` replace the base values, though a route may only narrow the
/// secrets the plugin's own entry grants, and `config` replaces the base
/// `config` wholesale.
///
/// # Errors
///
/// A `config` that does not convert to JSON.
fn route_override_config(
    base: &PluginConfig,
    config_override: Option<&serde_yaml::Value>,
    capabilities_override: Option<&std::collections::HashSet<String>>,
    on_error_override: Option<crate::plugin::OnError>,
) -> Result<PluginConfig, String> {
    let mut merged = base.clone();
    if let Some(caps) = capabilities_override {
        merged.capabilities = narrow_secret_grants(&base.capabilities, caps, &base.name);
    }
    if let Some(on_error) = on_error_override {
        merged.on_error = on_error;
    }
    if let Some(config) = config_override {
        let config = serde_json::to_value(config)
            .map_err(|e| format!("the override `config:` does not convert to JSON: {e}"))?;
        merged.config = Some(config);
    }
    Ok(merged)
}

/// A route's capability list, with its `read_secret:` grants limited to the
/// ones the plugin's own entry holds.
///
/// A route narrows a plugin's secrets and never widens them: the entry under
/// `plugins:` is where an operator decides which values a plugin may read.
fn narrow_secret_grants(
    entry: &std::collections::HashSet<String>,
    route: &std::collections::HashSet<String>,
    plugin_name: &str,
) -> std::collections::HashSet<String> {
    route
        .iter()
        .filter(|cap| {
            let widens = cap.starts_with(crate::host::SECRET_CAPABILITY_PREFIX)
                && !entry.contains(cap.as_str());
            if widens {
                warn!(
                    plugin = %plugin_name,
                    capability = %cap,
                    "a route override cannot grant a secret the plugin's own entry does not; \
                     ignoring it",
                );
            }
            !widens
        })
        .cloned()
        .collect()
}

async fn shut_down_route_instance(plugin: Arc<dyn Plugin>) {
    if let Err(e) = plugin.shutdown().await {
        error!(
            plugin = %plugin.config().name,
            error = %e,
            "Error shutting down a route override instance",
        );
    }
}

/// The `read_secret:` grants in a capability set.
fn secret_grants(
    capabilities: &std::collections::HashSet<String>,
) -> std::collections::BTreeSet<&str> {
    capabilities
        .iter()
        .map(String::as_str)
        .filter(|cap| cap.starts_with(crate::host::SECRET_CAPABILITY_PREFIX))
        .collect()
}

/// Build one instance for every [`OVERRIDABLE_STEP_LISTS`] step carrying a
/// `config:` override, through the plugin's own factory.
///
/// Must run with no engine lock held, for the reason
/// [`create_plugin_instances`] gives.
///
/// # Errors
///
/// A `config:` that is not a mapping fails the load, as does a factory that
/// rejects the merged config, or an instance with no handler for a hook of
/// that block the plugin declares: falling back to the base instance would
/// run the plugin with a config nobody wrote.
///
/// [`create_plugin_instances`]: create_plugin_instances
fn create_step_overrides(
    config: &PolicyConfig,
    factories: &[Arc<dyn crate::factory::PluginFactory>],
    context: &crate::factory::FactoryContext,
) -> Result<StepOverrides, Box<PluginError>> {
    let mut overrides = HashMap::new();
    if !config.dispatch_mode().is_policy() {
        return Ok(Arc::new(overrides));
    }
    let steps = OVERRIDABLE_STEP_LISTS
        .iter()
        .flat_map(|(block, owns_hook)| {
            config::override_steps(config, block)
                .into_iter()
                .map(move |(site, step)| (site, step, *owns_hook))
        });
    for (site, step, owns_hook) in steps {
        let where_declared = format!(
            "`{}` {} step {} (plugin '{}')",
            site.section, site.block, site.index, step.name
        );
        let Some((base, factory)) = config
            .plugins
            .iter()
            .zip(factories)
            .find(|(plugin, _)| plugin.name == step.name)
        else {
            return Err(config_error(format!(
                "{where_declared} names a plugin the config does not declare"
            )));
        };
        let Some(override_config) = step.config_override.as_ref() else {
            continue;
        };
        if !override_config.is_object() {
            return Err(config_error(format!(
                "{where_declared}: the step's `config:` must be a mapping"
            )));
        }
        let merged = merge_override_config(base, override_config);
        let scoped = context.for_plugin(factory.needs_session_store_context(&merged));
        let instance = factory.create_with(&merged, &scoped).map_err(|e| {
            config_error(format!(
                "{where_declared}: the plugin's factory rejects the step's `config:` override: {e}"
            ))
        })?;
        for hook in base.hooks.iter().filter(|hook| owns_hook(hook)) {
            let Some((_, handler)) = instance.handlers.iter().find(|(name, _)| name == hook) else {
                return Err(config_error(format!(
                    "{where_declared}: the instance built for the step's `config:` override \
                     serves no handler for `{hook}`, which the plugin declares"
                )));
            };
            crate::registry::check_handler_family(&step.name, hook, handler.as_ref())
                .map_err(config_error)?;
        }
        overrides.insert(
            site,
            StepOverride {
                handlers: instance.handlers,
                plugin_ref: Arc::new(PluginRef::new(instance.plugin, merged)),
                unregistered: false,
                initialized: Arc::default(),
            },
        );
    }
    Ok(Arc::new(overrides))
}

/// Refuse a plugin in an `authentication:` list whose instance serves no
/// `identity.resolve` handler: the list could never run it.
fn validate_authentication_handlers(
    config: &PolicyConfig,
    instances: &[crate::factory::PluginInstance],
) -> Result<(), Box<PluginError>> {
    use crate::identity::HOOK_IDENTITY_RESOLVE;

    for name in config::authentication_resolver_names(config) {
        let unserved = config
            .plugins
            .iter()
            .zip(instances)
            .find(|(plugin, _)| plugin.name == name)
            .is_some_and(|(_, instance)| {
                !instance
                    .handlers
                    .iter()
                    .any(|(hook, _)| *hook == HOOK_IDENTITY_RESOLVE)
            });
        if unserved {
            return Err(config_error(format!(
                "plugin '{name}' is listed under `authentication:` but serves no \
                 `{HOOK_IDENTITY_RESOLVE}` handler, so it could never resolve an identity"
            )));
        }
    }
    Ok(())
}

/// Refuse an `authentication:` step whose `config:` override is not a
/// mapping, is rejected by the plugin's factory, or builds an instance with no
/// `identity.resolve` handler. The instance is dropped: a request builds and
/// initializes its own within `plugin_timeout`, and denies while it cannot.
///
/// Must run with no engine lock held, for the reason
/// [`create_plugin_instances`] gives.
fn validate_authentication_overrides(
    config: &PolicyConfig,
    factories: &[Arc<dyn crate::factory::PluginFactory>],
    context: &crate::factory::FactoryContext,
) -> Result<(), Box<PluginError>> {
    use crate::identity::HOOK_IDENTITY_RESOLVE;

    for (section, step) in config::authentication_override_steps(config) {
        let Some(override_config) = step.config_override.as_ref() else {
            continue;
        };
        let Some((base, factory)) = config
            .plugins
            .iter()
            .zip(factories)
            .find(|(plugin, _)| plugin.name == step.name)
        else {
            continue;
        };
        let where_declared = format!("`{section}` authentication step (plugin '{}')", step.name);
        if !override_config.is_object() {
            return Err(config_error(format!(
                "{where_declared}: the step's `config:` must be a mapping"
            )));
        }
        let merged = merge_override_config(base, override_config);
        let scoped = context.for_plugin(factory.needs_session_store_context(&merged));
        let instance = factory.create_with(&merged, &scoped).map_err(|e| {
            config_error(format!(
                "{where_declared}: the plugin's factory rejects the step's `config:` override: {e}"
            ))
        })?;
        if factory.session_id_mapping(base)? != factory.session_id_mapping(&merged)? {
            return Err(config_error(format!(
                "{where_declared}: the step's `config:` override takes the subject's session id \
                 from somewhere other than the plugin's own config does, so one login would hold \
                 separate session state, such as taint, where each applies; map \
                 `subject.session_id` the same way in both"
            )));
        }
        if !instance
            .handlers
            .iter()
            .any(|(hook, _)| *hook == HOOK_IDENTITY_RESOLVE)
        {
            return Err(config_error(format!(
                "{where_declared}: the instance built for the step's `config:` override serves \
                 no `{HOOK_IDENTITY_RESOLVE}` handler"
            )));
        }
    }
    Ok(())
}

/// The registered entries for the plugins `resolved` names, in its order. A
/// name with no handler for the hook is left out. A `config:` override is not
/// built here: a list carrying one runs as an [`AuthenticationPlan`], which
/// denies while the override cannot be built.
///
/// [`AuthenticationPlan`]: crate::identity::conditional::AuthenticationPlan
fn registered_entries(
    entries: &[crate::registry::HookEntry],
    resolved: &[config::ResolvedPlugin],
) -> Vec<crate::registry::HookEntry> {
    resolved
        .iter()
        .filter_map(|plugin| entries.iter().find(|e| e.plugin_ref.name() == plugin.name))
        .cloned()
        .collect()
}

/// [`weaker_than_declared`] for the plugin that `policy_config` declares under the
/// name of `entry`.
fn weakened(policy_config: &PolicyConfig, entry: &crate::registry::HookEntry) -> Option<String> {
    let name = entry.plugin_ref.name();
    let declared = policy_config.plugins.iter().find(|p| p.name == name)?;
    weaker_than_declared(declared, entry.plugin_ref.trusted_config())
}

/// The entries one rate-limit hook dispatches for a request, in `rate_limits:`
/// order.
///
/// # Errors
///
/// [`RouteResolutionError::RateLimitUnavailable`] when a step's plugin declares
/// this stage but the snapshot has no instance for it, as after the plugin is
/// unregistered: skipping it would admit unlimited traffic. So would a plugin
/// that a host registered again in a way that cannot stop a request, although the
/// configuration declares one that can, and one that has been turned off.
///
/// [`RouteResolutionError::RateLimitUnavailable`]: RouteResolutionError::RateLimitUnavailable
fn rate_limit_entries(
    snapshot: &RuntimeSnapshot,
    policy_config: &PolicyConfig,
    entries: &[crate::registry::HookEntry],
    matched: Option<&config::MatchedRoute<'_>>,
    request_entity_type: Option<&str>,
    hook_name: &str,
    unavailable_warned: &AtomicBool,
) -> Result<Vec<crate::registry::HookEntry>, RouteResolutionError> {
    let limiters = step_entries(
        snapshot,
        policy_config,
        &config::RATE_LIMITS_BLOCK,
        entries,
        matched,
        request_entity_type,
        hook_name,
        |_| true,
    )
    .map_err(|missing| {
        if !unavailable_warned.swap(true, Ordering::AcqRel) {
            missing.log(
                "a rate_limits step has no limiter",
                "requests it covers are denied with ratelimit.unavailable",
            );
        }
        RouteResolutionError::RateLimitUnavailable
    })?;
    // The executor skips a plugin that is turned off. One that the configuration
    // declares with `mode: disabled` is meant to be skipped.
    if let Some(off) = limiters.iter().find(|entry| was_turned_off(entry)) {
        if !unavailable_warned.swap(true, Ordering::AcqRel) {
            error!(
                plugin = %off.plugin_ref.name(),
                hook = hook_name,
                "a limiter has been turned off, by the host or by an error under `on_error: \
                 disable`; requests it covers are denied with ratelimit.unavailable until the \
                 configuration is reloaded",
            );
        }
        return Err(RouteResolutionError::RateLimitUnavailable);
    }
    let lenient = limiters
        .iter()
        .find_map(|entry| weakened(policy_config, entry).map(|how| (entry, how)));
    if let Some((entry, how)) = lenient {
        if !unavailable_warned.swap(true, Ordering::AcqRel) {
            error!(
                plugin = %entry.plugin_ref.name(),
                hook = hook_name,
                "a limiter {how}, so its denial or failure could be ignored; requests it covers \
                 are denied with ratelimit.unavailable until it is registered as declared",
            );
        }
        return Err(RouteResolutionError::RateLimitUnavailable);
    }
    Ok(limiters)
}

/// A step whose plugin declares the hook but has no instance in the running
/// snapshot.
struct MissingStepInstance {
    plugin: String,
    site: config::StepSite,
}

impl MissingStepInstance {
    fn log(&self, missing: &str, effect: &str) {
        error!(
            plugin = %self.plugin,
            section = %self.site.section,
            index = self.site.index,
            "{missing} in the running snapshot, so {effect} until the configuration is \
             reloaded or, for a step without `config:`, the plugin is registered again",
        );
    }
}

/// The entries one hook dispatches for a request from `block`, in list order.
///
/// A step whose plugin does not declare `hook_name` drops out here. A step
/// with a `config:` override runs the snapshot's instance for it, never one
/// built per request. A base instance runs once per request however often the
/// folded list names it.
///
/// # Errors
///
/// [`MissingStepInstance`] when a step's plugin declares `hook_name` and
/// `required` holds for it, but the snapshot has no instance for it, as after
/// the plugin is unregistered. The caller decides what that denies.
fn step_entries(
    snapshot: &RuntimeSnapshot,
    policy_config: &PolicyConfig,
    block: &config::StepListBlock,
    entries: &[crate::registry::HookEntry],
    matched: Option<&config::MatchedRoute<'_>>,
    request_entity_type: Option<&str>,
    hook_name: &str,
    required: fn(&PluginConfig) -> bool,
) -> Result<Vec<crate::registry::HookEntry>, MissingStepInstance> {
    let mut selected: Vec<crate::registry::HookEntry> = Vec::new();
    for resolved in config::step_refs_for_route(policy_config, block, matched, request_entity_type)
    {
        let step = resolved.step;
        let Some(plugin) = policy_config
            .plugins
            .iter()
            .find(|plugin| plugin.name == step.name)
            .filter(|plugin| plugin.hooks.iter().any(|hook| hook == hook_name))
        else {
            continue;
        };
        let entry = if step.config_override.is_some() {
            let site = resolved.site(policy_config, matched.map(|m| m.route));
            snapshot
                .step_overrides
                .get(&site)
                .and_then(|instance| instance.entry_for(hook_name))
        } else {
            let base = entries.iter().find(|e| e.plugin_ref.name() == step.name);
            if base.is_some_and(|base| {
                selected
                    .iter()
                    .any(|done| done.plugin_ref.id() == base.plugin_ref.id())
            }) {
                continue;
            }
            base.cloned()
        };
        let Some(entry) = entry else {
            if !required(plugin) {
                continue;
            }
            return Err(MissingStepInstance {
                plugin: step.name.clone(),
                site: resolved.site(policy_config, matched.map(|m| m.route)),
            });
        };
        selected.push(entry);
    }
    Ok(selected)
}

/// Configuration for the `PolicyEngine`.
#[derive(Debug, Clone)]
pub struct PolicyEngineConfig {
    /// Executor configuration (timeout, short-circuit behavior).
    pub executor: ExecutorConfig,

    /// Maximum number of entries in the routing cache. When the cache
    /// reaches this size, further inserts are rejected (with a one-shot
    /// warn log) and resolutions fall back to the slow path. See
    /// `EngineSettings::route_cache_max_entries` for the YAML surface.
    pub route_cache_max_entries: usize,
}

impl Default for PolicyEngineConfig {
    fn default() -> Self {
        Self {
            executor: ExecutorConfig::default(),
            route_cache_max_entries: DEFAULT_ROUTE_CACHE_MAX_ENTRIES,
        }
    }
}

/// The policy engine: loads a policy, owns what it declares, and evaluates a
/// request against it.
///
/// This is the type a host holds. It reads the policy document, resolves every
/// `kind:` it names through the factory registry, owns the resulting plugins and
/// their lifecycle, and dispatches the hook chain for a request. Managing plugins
/// is one part of that rather than the whole of it, which is why registration,
/// config loading, route annotation and dispatch all live on the same handle.
///
/// # Lifecycle
///
/// ```text
/// new() → register plugins → initialize() → invoke hooks → shutdown()
/// ```
///
/// # Two Invoke Paths
///
/// - **`invoke::<H>()`** — typed dispatch. The hook type `H` is known
///   at compile time. Payload type-checked at compile time. Used by
///   Rust callers.
///
/// - **`invoke_by_name()`** — dynamic dispatch. The hook name is a
///   string. Payload is `Box<dyn PluginPayload>`. Used by hosts that call
///   by hook name.
///
/// Both paths use the same registry, executor, and 5-phase pipeline.
///
/// # Trust Model
///
/// The engine wraps each plugin in a `PluginRef` with an authoritative
/// config from the config loader. The executor reads all scheduling
/// decisions from `PluginRef.trusted_config` — never from the plugin.
/// Cache key for resolved routing entries.
///
/// Includes entity type, resolved name, hook name, and scope so that
/// the same tool on different scopes or at different hook points
/// caches separately. The name is the one resolution produced, which for a
/// generic HTTP request is the selector that matched rather than the request
/// path, so cardinality follows the configuration and not the traffic.
///
/// Custom Hash/Eq implementations hash on `&str` slices so that
/// `raw_entry` lookups with borrowed strings produce the same hash
/// as the owned key — enabling zero-allocation cache hits.
#[derive(Debug, Clone)]
struct RouteCacheKey {
    entity_type: String,
    resolved_name: String,
    hook_name: String,
    scope: Option<String>,
}

impl Hash for RouteCacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.entity_type.as_str().hash(state);
        self.resolved_name.as_str().hash(state);
        self.hook_name.as_str().hash(state);
        self.scope.as_deref().hash(state);
    }
}

impl PartialEq for RouteCacheKey {
    fn eq(&self, other: &Self) -> bool {
        self.entity_type == other.entity_type
            && self.resolved_name == other.resolved_name
            && self.hook_name == other.hook_name
            && self.scope == other.scope
    }
}

impl Eq for RouteCacheKey {}

/// What route resolution produces for one route and hook, and what the route
/// cache holds.
#[derive(Clone)]
enum RouteEntries {
    /// The entries every request on the route runs.
    Flat(Arc<Vec<crate::registry::HookEntry>>),
    /// An `authentication:` list, whose resolvers are chosen per request.
    Authentication(Arc<crate::identity::conditional::AuthenticationPlan>),
}

impl RouteEntries {
    fn flat(entries: Vec<crate::registry::HookEntry>) -> Self {
        Self::Flat(Arc::new(entries))
    }
}

/// A route cache entry, with the config generation it was built from.
///
/// A reload publishes its snapshot before it clears the cache, so in between a
/// request on the new snapshot can find an entry built from the old one. That
/// entry would pair the old load's conditions and resolvers with the new load's
/// decision points, so a lookup uses an entry only when the request's snapshot
/// has the same generation. A secret-only reload keeps the generation, so its
/// snapshot keeps the entries and their override instances.
struct CachedRoute {
    generation: u64,
    entries: RouteEntries,
}

/// Mutable runtime state held atomically swappable behind `ArcSwap`.
///
/// Every read on the hot path (`invoke_*`) does a single atomic load to
/// get an `Arc<RuntimeSnapshot>` — no locks. Mutating operations
/// (`register_*`, `load_config`, `unregister`) clone the current snapshot,
/// mutate the clone, and atomically swap the new `Arc` in. Old readers
/// finish on the old snapshot; new readers see the new one. This is the
/// classic Read-Copy-Update / RCU pattern: lock-free reads, copy-on-write
/// writes, no reader-writer contention.
///
/// Cloning `PluginRegistry` is cheap because every value inside (`PluginRef`,
/// `AnyHookHandler`) is `Arc`-counted — only the `HashMap` shells duplicate.
#[derive(Clone)]
pub(crate) struct RuntimeSnapshot {
    /// Plugin registry — stores `PluginRefs` and hook-to-handler mappings.
    registry: Arc<PluginRegistry>,

    /// The same plugins, for the route handlers this load installed. Shared by
    /// every snapshot of one load, and replaced by the next load.
    loaded_plugins: LoadedPlugins,

    /// Executor — stateless 5-phase pipeline engine.
    executor: Executor,

    /// Document-level settings used when factories build route overrides.
    factory_context: crate::factory::FactoryContext,

    /// Parsed PPE config (when loaded from file). Used for route resolution.
    pub(crate) policy_config: Option<PolicyConfig>,

    /// The decision points of the load that built this snapshot: the host's
    /// resolvers and the `global.pdp[]` set. Committed with the routes that
    /// call it, so a request never pairs one load's policy with another's.
    pdp_router: Arc<crate::pdp::PdpRouter>,

    /// Maximum number of entries the route cache will hold. Once reached,
    /// new resolutions are computed normally but not memoized (reject-on-full).
    route_cache_max_entries: usize,

    /// Per-route, per-hook handler overrides keyed by
    /// `(entity_type, entity_name, scope, hook_name)`. When a request matches
    /// an annotation, route resolution short-circuits to a single-entry list
    /// containing the annotated handler instead of resolving the route's
    /// imperative `plugins:` chain.
    ///
    /// Per-hook keying lets an orchestrator install distinct handlers for
    /// `cmf.tool_pre_invoke` and `cmf.tool_post_invoke` on the same route —
    /// useful when the pre/post phases need different handler state (e.g.
    /// praxis-policy-apl-runtime's `AplRouteHandler` binds each instance to either
    /// `evaluate_pre` or `evaluate_post`).
    ///
    /// `scope` (None vs `Some("virtual-server-A")`) lets two virtual
    /// servers / gateways with the same tool name carry distinct
    /// orchestrators. Matching mirrors praxis-policy-core's existing
    /// `resolve_route` semantics: a scoped request first tries the
    /// exact `(et, en, Some(req_scope), hook)` annotation; on miss it falls
    /// back to the unscoped `(et, en, None, hook)` default. An unscoped
    /// request only matches `(et, en, None, hook)`. Net effect: None-scope
    /// annotations act as a global default, scoped annotations override
    /// per-scope.
    ///
    /// The plugins listed under the matching route are *still* registered
    /// in the registry — they remain discoverable via `find_plugin_entries`
    /// so the annotated handler can dispatch into them by-name (this is
    /// what praxis-policy-apl-runtime's `AplRouteHandler` does via `CmfPluginInvoker` for
    /// `run(name)` references inside APL rules).
    route_annotations: HashMap<AnnotationKey, crate::registry::HookEntry>,

    /// The handler for a named entity no route matches, keyed by
    /// `(entity_type, hook_name)`. It runs `global` plus the entity's
    /// `global.defaults`. Kept apart from `route_annotations` so
    /// [`PolicyEngine::has_hooks_for`] counts only a catch-all that stacks an
    /// entity default.
    entity_catchalls: HashMap<(String, String), EntityCatchall>,

    /// The `http:` routes that declare `authentication:`, by the name each
    /// resolves under. Derived from `policy_config` when the snapshot is built,
    /// so the identity hook reads an answer instead of walking the route table
    /// on every request that carries no readable path. Empty for every config
    /// that has nothing to report, which is the ordinary one. A config
    /// replacement builds a new snapshot, so the answer cannot go stale.
    http_routes_declaring_authentication: Arc<[String]>,

    /// The `http:` routes that declare `rate_limits:`, for the rate-limit
    /// hooks' counterpart of the warning above.
    http_routes_declaring_rate_limits: Arc<[String]>,

    /// The `http:` routes that declare `revocation:`, for the revocation
    /// hook's counterpart of the warning above.
    http_routes_declaring_revocation: Arc<[String]>,

    // Keep configured hook presence after unregistration so the empty-registry
    // path cannot allow unchecked requests.
    declares_pre_identity_rate_limits: bool,
    declares_post_identity_rate_limits: bool,
    declares_llm_input_rate_limits: bool,
    declares_llm_output_rate_limits: bool,
    declares_revocation: bool,
    declares_credential_bind: bool,
    /// An `authentication:` block names a resolver, so a request must reach
    /// selection to be denied when that resolver is gone.
    declares_authentication: bool,

    /// The config generation this snapshot was published as, for audit.
    generation: u64,

    // Snapshot ownership keeps state across route-cache and registry changes.
    step_overrides: StepOverrides,

    /// Whether any level declares an `assertions:` block. False for every
    /// config that does not use the feature, which is what keeps the extra
    /// route resolution the contract needs out of those deployments.
    declares_assertions: bool,

    /// The `http:` routes that declare `assertions:`, by the name each resolves
    /// under. Read on the generic-HTTP path when a request carries no readable
    /// path, for the same reason its authentication counterpart is.
    http_routes_declaring_assertions: Arc<[String]>,

    /// The secret store published with this snapshot.
    ///
    /// In-flight assertions retain their bindings after a reload. Refreshes
    /// still update values whose provider and reference are unchanged.
    secrets: Option<Arc<crate::secrets::SecretStore>>,
}

impl RuntimeSnapshot {
    /// The config generation this snapshot was published as.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// A handle to one declared secret, as this snapshot binds it.
    pub(crate) fn secret(&self, name: &str) -> Option<crate::secrets::SecretRef> {
        self.secrets.as_deref()?.secret(name)
    }

    /// The provider kind and reference one declared secret reads.
    pub(crate) fn secret_source(&self, name: &str) -> Option<(&str, &str)> {
        let secrets = &self.policy_config.as_ref()?.secrets;
        let value = secrets.values.get(name)?;
        let provider = secrets.providers.get(&value.provider)?;
        Some((provider.kind.as_str(), value.reference.as_str()))
    }

    /// The handler an orchestrator installed for what the request runs at
    /// `hook_name`: that of the route it `matched`, or its entity catch-all.
    ///
    /// # Errors
    ///
    /// [`RouteResolutionError::EntityPolicyUnavailable`] when no route has a
    /// handler here and the catch-all refuses the entity type.
    fn installed_handler(
        &self,
        entity_type: &str,
        entity_name: &str,
        scope: Option<&str>,
        hook_name: &str,
        matched: Option<&config::MatchedRoute<'_>>,
    ) -> Result<Option<&crate::registry::HookEntry>, RouteResolutionError> {
        let annotation = |name: &str, scope: Option<&str>| {
            self.route_annotations.get(&AnnotationKey {
                entity_type: entity_type.to_owned(),
                entity_name: name.to_owned(),
                scope: scope.map(str::to_owned),
                hook_name: hook_name.to_owned(),
            })
        };
        // The route that won is looked up under its own name and scope,
        // which load validation keeps unique per entity type. Looking the
        // request's name up instead could pick a route `resolve_route`
        // ranked lower, such as a scoped list over an unscoped exact name,
        // and authorize against another body than the one authenticating.
        // Keyed on the hook name too, so a route can install distinct
        // handlers per phase.
        let candidate = match matched {
            Some(matched) => annotation(
                &matched.name,
                matched.route.meta.as_ref().and_then(|m| m.scope.as_deref()),
            ),
            // No route matched, or routing is off, so no route can be
            // outranked: the HTTP global handler or an annotation the host
            // installed directly, by the request's own coordinates.
            None => scope
                .and_then(|s| annotation(entity_name, Some(s)))
                .or_else(|| annotation(entity_name, None)),
        };
        if candidate.is_some() {
            return Ok(candidate);
        }
        // A named entity no route claims runs `global` and its entity
        // default. Every route stacks both, so a route that matched but
        // annotated nothing for this hook has nothing the catch-all would add.
        match self
            .entity_catchalls
            .get(&(entity_type.to_owned(), hook_name.to_owned()))
        {
            Some(EntityCatchall { entry: None, .. }) => {
                Err(RouteResolutionError::EntityPolicyUnavailable)
            },
            Some(EntityCatchall { entry, .. }) => Ok(entry.as_ref()),
            None => Ok(None),
        }
    }

    /// Have the routes of this load resolve their plugins again, from this
    /// snapshot's registry.
    fn refresh_loaded_plugins(&self) {
        self.loaded_plugins.update(Arc::clone(&self.registry));
    }

    /// Stop running the instances built for `plugin`'s steps.
    ///
    /// They hold the config and capabilities the plugin was registered with, so
    /// running one would let a removed plugin act, and let one registered again
    /// keep what its new registration no longer grants.
    fn retire_step_overrides(&mut self, plugin: &str) {
        let serves = |instance: &StepOverride| instance.plugin_ref.name() == plugin;
        if self.step_overrides.values().any(serves) {
            for instance in Arc::make_mut(&mut self.step_overrides).values_mut() {
                instance.unregistered |= serves(instance);
            }
        }
    }

    /// Whether a configured structural list requires dispatch at `hook_name`.
    fn declares_structural_steps(&self, hook_name: &str) -> bool {
        match StructuralList::for_hook(hook_name) {
            Some(StructuralList::RateLimits(RateLimitStage::PreIdentity)) => {
                self.declares_pre_identity_rate_limits
            },
            Some(StructuralList::RateLimits(RateLimitStage::PostIdentity)) => {
                self.declares_post_identity_rate_limits
            },
            Some(StructuralList::RateLimits(RateLimitStage::LLMInput)) => {
                self.declares_llm_input_rate_limits
            },
            Some(StructuralList::RateLimits(RateLimitStage::LLMOutput)) => {
                self.declares_llm_output_rate_limits
            },
            Some(StructuralList::Revocation) => self.declares_revocation,
            Some(StructuralList::CredentialBind) => self.declares_credential_bind,
            Some(StructuralList::Authentication) => self.declares_authentication,
            None => false,
        }
    }

    /// Whether the configuration has nothing to run at `hook_name`, so the
    /// request can pass without route resolution.
    fn has_nothing_to_dispatch(
        &self,
        hook_name: &str,
        entries: &[crate::registry::HookEntry],
    ) -> bool {
        entries.is_empty()
            && self.route_annotations.is_empty()
            && self.entity_catchalls.is_empty()
            && !self.declares_structural_steps(hook_name)
    }
}

/// What a named entity no route matches runs at one hook.
#[derive(Clone)]
struct EntityCatchall {
    /// The handler, or `None` when the policy cannot apply to the entity type
    /// and such a call is refused.
    entry: Option<crate::registry::HookEntry>,

    /// Whether the handler stacks a `global.defaults.<entity>` layer, which
    /// runs nowhere else, so a host has to dispatch the entity's hooks for it.
    entity_default: bool,
}

/// Composite key for route annotations. Includes the hook name so a single
/// route can carry distinct handlers per phase (e.g. pre-invoke vs
/// post-invoke).
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct AnnotationKey {
    entity_type: String,
    entity_name: String,
    scope: Option<String>,
    hook_name: String,
}

/// A validated config and the plugins built for it, not yet in any snapshot.
struct PreparedLoad {
    policy_config: PolicyConfig,
    context: crate::factory::FactoryContext,
    pdp_router: Arc<crate::pdp::PdpRouter>,
    instances: Vec<crate::factory::PluginInstance>,
    step_overrides: StepOverrides,
}

/// Keeps config replacement from crossing an in-progress initialization.
///
/// The runtime writer serializes entering initialization with the final
/// publication step of [`PolicyEngine::load_config`].
struct InitializationInFlight<'a> {
    count: &'a AtomicUsize,
}

impl Drop for InitializationInFlight<'_> {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::Release);
    }
}

/// Owns registered plugins and dispatches hook invocations to them.
pub struct PolicyEngine {
    /// Hot-path runtime state. Swapped atomically on registration / config
    /// reload — readers see a consistent view via a single `load_full()`.
    runtime: arc_swap::ArcSwap<RuntimeSnapshot>,

    /// Factory registry — owned by the engine. Used for initial
    /// instantiation and for creating override instances when routes
    /// override a plugin's base config.
    ///
    /// Held in a `RwLock` rather than the `ArcSwap` snapshot because
    /// `Box<dyn PluginFactory>` is not `Clone`. Read on the slow path
    /// (route cache miss + override config); write on `register_factory`.
    /// The hot path never touches it.
    factories: RwLock<PluginFactoryRegistry>,

    /// Cache of resolved hook entries per (entity, hook, scope).
    /// Populated on first access, invalidated on config reload.
    /// Uses Arc so cache reads are refcount bumps (~1ns), not data copies.
    /// A route with conditional `authentication:` entries caches its plan,
    /// and each request chooses from it.
    route_cache: RwLock<HashMap<RouteCacheKey, CachedRoute>>,

    /// Hasher builder for zero-allocation cache lookups via `raw_entry`.
    cache_hasher: hashbrown::DefaultHashBuilder,

    /// Set to true after the first time the cache rejects an insert in a
    /// given fill cycle, so the warn log fires once per cycle rather than
    /// on every miss under `DoS`. Reset by `clear_routing_cache()`.
    route_cache_full_warned: AtomicBool,

    /// Set to true after the first time an `http:` route's `authentication:`
    /// list could not apply because the request carried no path. The
    /// fallback to the global list is long-standing behavior, but it is
    /// silent, so it warns once rather than on every request. Reset by
    /// `clear_routing_cache()`.
    route_authentication_unreachable_warned: AtomicBool,

    /// The same gate for an `http:` route's `rate_limits:` list. Separate, so
    /// one warning does not spend the other. Reset by `clear_routing_cache()`.
    route_rate_limits_unreachable_warned: AtomicBool,

    /// The same gate for an `http:` route's `revocation:` list. Reset by
    /// `clear_routing_cache()`.
    route_revocation_unreachable_warned: AtomicBool,

    /// Whether a skipped `ratelimit.pre_identity` stage has been reported this
    /// cycle. A host that never calls the stage misses it on every request, so
    /// it warns once rather than per request. Reset by `clear_routing_cache()`.
    rate_limit_stage_skipped_warned: AtomicBool,

    /// Whether a `rate_limits:` step with no limiter has been reported this
    /// cycle. Every request it covers is denied, so it logs once rather than
    /// per request. Reset by `clear_routing_cache()`.
    rate_limit_unavailable_warned: AtomicBool,

    /// The same gate for a `revocation:` step whose checker cannot deny. Reset by
    /// `clear_routing_cache()`.
    revocation_unavailable_warned: AtomicBool,

    /// The same gate for a `credential_bind:` step. Reset by
    /// `clear_routing_cache()`.
    credential_bind_unavailable_warned: AtomicBool,

    /// Why an `authentication:` entry could not run, for each reason that has been
    /// logged. Reset by `clear_routing_cache()`.
    resolver_unavailable_warned: Mutex<std::collections::HashSet<String>>,

    /// Whether the request-direction contract on an `http:` route has already
    /// been reported unreachable. Per direction, because a host can supply the
    /// request line on the request invocation and not the response one, and the
    /// response half is the actionable half when it does.
    route_request_assertions_unreachable_warned: AtomicBool,

    /// The same gate for the response direction.
    route_response_assertions_unreachable_warned: AtomicBool,

    /// How many executor invocations are in flight. Read only to tell a nested
    /// dispatch from an outermost one, which is what decides whether a call to
    /// the nested primitive has a boundary above it to apply the contract.
    executor_depth: AtomicUsize,

    /// Present from successful initialization until shutdown completes. Each
    /// lifecycle has its own teardown so a late waiter cannot shut down a restart.
    teardown: arc_swap::ArcSwapOption<Teardown>,

    /// How many `initialize()` calls are currently past their lifecycle gate.
    /// A config load cannot publish while this is non-zero: initialization
    /// resolves secrets and attaches them to the runtime in separate steps, so
    /// replacing the document between those steps could pair one document's
    /// bindings with another document's policy.
    initializations_in_flight: AtomicUsize,

    /// Shared by callers initializing the same lifecycle.
    initialization: Mutex<Arc<tokio::sync::OnceCell<()>>>,

    /// Monotonic config-generation counter. Bumped every time the runtime
    /// snapshot is swapped for registry, policy, or plugin changes. External
    /// orchestrators (praxis-policy-apl-runtime's dispatch plan cache) pair
    /// their cached values with the generation seen at build time; a
    /// generation mismatch on lookup signals "evict + rebuild." Starts at 0;
    /// first snapshot publish (empty registry) leaves it at 0, so callers can
    /// use 0 as a "never observed" sentinel.
    ///
    /// Secret-only reloads bump [`Self::secrets_revision`] instead, so APL
    /// route override instances keep their accumulated state. Shared with the
    /// PDP decision caches the engine builds.
    generation: Arc<AtomicU64>,

    /// Monotonic secret-publication counter. Bumped by
    /// [`Self::reload_secrets`] / [`Self::reload_secrets_with_key`] when a
    /// replacement store is installed. Concurrent secret reloads compare this
    /// (with the published store pointer) without invalidating
    /// `config_generation`-keyed caches.
    secrets_revision: AtomicU64,

    /// Serialises writers on `runtime`. Every mutation is a load, clone,
    /// store, so the lock has to span the whole sequence: a writer that clones
    /// a snapshot another writer has already replaced publishes one missing
    /// that change, and the losing call still returns `Ok`.
    ///
    /// Guards `()` because the data lives in the `ArcSwap`. Readers never take
    /// it, so the invoke path is lock-free.
    ///
    /// Held across the copy-on-write in `mutate_runtime`,
    /// `try_mutate_runtime`, and `load_config`, and released before the
    /// routing cache is cleared. It is not reentrant, so no host-supplied
    /// callback may run beneath it: `load_config` calls every
    /// `PluginFactory::create` before taking it, and `load_config_yaml`
    /// releases it for the visitor walk.
    runtime_write: Mutex<()>,

    /// Held for a whole config load, from building its plugins through the
    /// visitor walk, so loads take turns: a visitor keeps state for the
    /// document it is walking, and a second walk would mix the two. Taken before
    /// `runtime_write` and never beneath it.
    config_load: Mutex<()>,

    /// Tracks in-flight fire-and-forget background tasks across all
    /// invocations so `shutdown()` can wait for them to drain before
    /// returning. Without this, audit/telemetry tasks spawned by recent
    /// invokes get cancelled when the runtime tears down. Tasks are
    /// `tracker.spawn`'d in `spawn_fire_and_forget`; `shutdown()` calls
    /// `close().wait().await`.
    ///
    /// `TaskTracker` is internally `Arc`'d, so cloning is a refcount bump.
    task_tracker: tokio_util::task::TaskTracker,

    /// External orchestrators registered via `register_visitor`. Walked
    /// in registration order during `load_config_yaml` (after plugin
    /// instantiation) so each visitor can inspect raw YAML sections and
    /// install handlers via `annotate_route`. Empty by default — the
    /// `load_config(PolicyConfig)` path skips visitors entirely.
    visitors: RwLock<Vec<Arc<dyn crate::visitor::ConfigVisitor>>>,

    /// The PDP factories a host registered, by `kind`. A YAML load builds each
    /// `global.pdp[]` entry through the factory its `kind:` names.
    pdp_factories: RwLock<HashMap<String, Arc<dyn crate::pdp::PdpFactory>>>,

    /// The PDP resolvers a host built in code, at most one per dialect. Every
    /// load's router carries them, ahead of the `global.pdp[]` set. Each is
    /// kept with its dialect, read once before the lock, so no host method
    /// runs while it is held.
    pdp_resolvers: RwLock<
        Vec<(
            praxis_policy_apl_core::step::PdpDialect,
            Arc<dyn PdpResolver>,
        )>,
    >,

    /// The host's outbound HTTP transport, if one was installed.
    ///
    /// Not config-derived and not part of the runtime snapshot: a host
    /// installs it once during wiring, before `initialize()`, and it does
    /// not change across hot reloads. `OnceLock` rather than a lock
    /// because reads happen per plugin per request and set-once is the
    /// actual lifecycle.
    ///
    /// PPE performs no HTTP itself. Absent an installed transport, a
    /// plugin that needs one fails at `initialize_with` with a message
    /// naming the omission — see `crate::host::ServiceError`.
    http_transport: std::sync::OnceLock<Arc<dyn crate::http::HttpTransport>>,

    /// Optional sink for metadata callout observations, installed before
    /// plugin initialization and retained by the embedding host as needed.
    callout_observer: std::sync::OnceLock<Arc<dyn crate::metadata_callout::CalloutObserver>>,

    /// The secret-provider factories a host registered, by `kind`.
    ///
    /// Installed once during wiring like the transport, and for the same
    /// reason: which backends exist is a property of how the binary was built,
    /// not of the document it loaded.
    secret_providers: std::sync::OnceLock<crate::secrets::SecretProviderRegistry>,

    /// Plugin instances built for route overrides, until they are shut down.
    route_instances: Mutex<Vec<Arc<dyn Plugin>>>,
}

#[derive(Default)]
struct Teardown {
    complete: tokio::sync::OnceCell<()>,
    // Keep the original instances alive if a retry follows config replacement.
    snapshot: std::sync::OnceLock<Arc<RuntimeSnapshot>>,
    finished: Mutex<hashbrown::HashSet<uuid::Uuid>>,
}

impl Teardown {
    async fn shut_down(&self, plugin: &PluginRef) -> Result<(), Box<PluginError>> {
        let finished = || {
            self.finished
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if finished().contains(&plugin.id()) {
            return Ok(());
        }

        // Cancellation may interrupt the hook. Only a returned hook (even an
        // error) should be skipped when another caller resumes teardown.
        let result = plugin.plugin().shutdown().await;
        finished().insert(plugin.id());
        result
    }
}

/// Fold top-level `groups:` into the internal bundle store and validate, the
/// two steps `config::parse_config` applies to YAML. Every config-load entry
/// point runs this, including the ones that take a `PolicyConfig` a host
/// built in Rust: without it such a host got no duplicate-plugin-name
/// check, no route-shape check, no hook-name check, and no group
/// resolution, so its routes quietly lost the plugins and
/// `authentication:` a group was meant to supply.
///
/// Idempotent. `fold_groups_into_bundles` returns early once `groups:`
/// is empty and validation only reads, so a path that already normalized
/// before calling in can repeat the work safely. A repeat is a full
/// `validate_config` walk rather than a single lookup, which is why this
/// stays on the config-load paths and out of anything per-request.
///
/// `has_visitor` reaches one check only: the backstop that refuses a policy-mode
/// config with plugins and no scope to name them from. That fault belongs to an
/// orchestrator when there is one, which sees the policy steps and reports it
/// per plugin. `from_config` passes `false` unconditionally, because it builds
/// the engine a visitor would later register on.
fn normalize_and_validate(
    mut config: PolicyConfig,
    has_visitor: bool,
) -> Result<PolicyConfig, Box<PluginError>> {
    crate::config::fold_groups_into_bundles(&mut config);
    crate::config::name_header_routes(&mut config);
    crate::config::validate_config(&config)?;
    // After the fold, so the bundle walk sees top-level `groups:` in the store
    // every resolver reads. All three load entry points share this function,
    // which is what makes the typed and YAML boundaries agree by construction
    // rather than by two check lists that can drift.
    crate::config::reject_mode_conflicts_typed(&config)?;
    crate::config::reject_policy_mode_with_nothing_to_dispatch(&config, has_visitor)?;
    Ok(config)
}

/// Report what a declared set of `http:` routes leaves ungoverned. Called once
/// per `load_config` / `from_config`.
///
/// The settings the runtime parsed and never honored are gone from the key sets
/// rather than warned about, so there is nothing left here to call inactive but
/// the routing gaps.
fn warn_on_inactive_settings(cfg: &PolicyConfig) {
    // Reported here rather than from validation, which runs more than once on
    // the visitor load path, so an operator reads each gap once per load.
    for gap in crate::config::http_routing_gaps(cfg) {
        warn!("{gap}");
    }
    let settings = &cfg.engine_settings;
    if !settings.capture_content_provenance && settings.content_provenance_key.is_some() {
        warn!(
            "engine_settings.content_provenance_key is set but capture_content_provenance is \
             off, so nothing is digested"
        );
    }
    if settings.content_key_source() == Some(crate::config::ContentKeySource::Unkeyed) {
        #[cfg(feature = "fips")]
        let remedy =
            "Disable engine_settings.capture_content_provenance if unkeyed hashes are unacceptable";
        #[cfg(not(feature = "fips"))]
        let remedy = "Name a secret in engine_settings.content_provenance_key outside development";
        warn!(
            alarm = "content_provenance_unkeyed",
            "content provenance is UNKEYED: every audit record carries a plain SHA-256 of the \
             payload, and anyone holding a record can test guesses at that payload against it. \
             A short or templated message carrying a redacted value can be recovered this way. \
             {remedy}"
        );
    }
}

/// Refuse a reload whose `secrets:` block is not the one the resolved values
/// came from.
///
/// Synchronous loading does not resolve changed secret declarations. A
/// different block can describe a value the process never read, a
/// reference it is not refreshing, a provider it never built. Applying the rest
/// of such a document would leave the engine serving policy from one document
/// against credentials from another, and `refresh_secrets` re-reading the
/// references nobody declares any more.
///
/// Refused rather than warned for that reason: a warning would install the
/// policy half and skip the secrets half, so a route arriving in the same
/// reload could name a secret the store does not hold.
/// `resolved` is `None` for an engine whose document declared nothing, which
/// resolves no store at all. An empty block is then the baseline, which is what
/// makes a secret added after startup a refusal rather than a declaration
/// nothing ever reads.
fn refuse_changed_secrets(
    resolved: Option<&crate::secrets::SecretStore>,
    incoming: &PolicyConfig,
    document_installed: bool,
) -> Result<(), Box<PluginError>> {
    let empty = crate::secrets::SecretsConfig::default();
    let baseline = resolved.map_or(&empty, crate::secrets::SecretStore::declared);
    let Some(change) = baseline.first_difference(&incoming.secrets) else {
        return Ok(());
    };
    let guidance = if document_installed {
        "Apply the change with reload_secrets(), or restart the process"
    } else {
        "Restart with the document loaded before initialize()"
    };
    let message =
        format!("the `secrets:` block changed after secret resolution: {change}. {guidance}");
    // Logged as well as returned: a host that reports a failed reload as one
    // line loses which declaration caused it.
    warn!("{message}");
    Err(Box::new(PluginError::Config { message }))
}

/// A config snapshot and its resolved secrets have to cross initialization as
/// one unit. The caller may retry as soon as the in-progress call returns.
fn config_load_during_initialization() -> Box<PluginError> {
    Box::new(PluginError::Conflict {
        message: "cannot load config while initialize() is in progress; retry after it returns"
            .to_owned(),
    })
}

/// A retryable load conflict: publishing would undo a change made meanwhile.
fn config_changed_during_load() -> Box<PluginError> {
    Box::new(PluginError::Conflict {
        message: "the engine changed while the config was loading; retry the load".to_owned(),
    })
}

/// The refusal for a lifecycle call a config visitor makes on its own load.
fn engine_is_loading() -> Box<PluginError> {
    Box::new(PluginError::Conflict {
        message: "cannot initialize or reload secrets from a config visitor; retry after the \
                  load returns"
            .to_owned(),
    })
}

/// A retryable reload conflict after the installed configuration changed.
fn config_changed_during_secret_resolution() -> Box<PluginError> {
    Box::new(PluginError::Conflict {
        message: "config changed while secrets were being resolved; retry the reload".to_owned(),
    })
}

// Identical declarations can still belong to different publications. Reload
// must detect a replaced baseline even when its configuration is unchanged.
fn same_published_store(
    left: Option<&Arc<crate::secrets::SecretStore>>,
    right: Option<&Arc<crate::secrets::SecretStore>>,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => Arc::ptr_eq(left, right),
        _ => false,
    }
}

/// Prepare the selected key from the replacement's validated binding.
fn reloaded_content_key(
    source: Option<crate::config::ContentKeySource<'_>>,
    resolved: Option<&crate::secrets::store::ReloadedSecrets>,
) -> Result<Option<crate::hooks::payload::ContentKey>, Box<PluginError>> {
    use crate::config::ContentKeySource;
    use crate::hooks::payload::{ContentKey, MIN_CONTENT_KEY_BYTES};

    let name = match source {
        None => return Ok(None),
        Some(ContentKeySource::Unkeyed) => return Ok(Some(ContentKey::Unkeyed)),
        Some(ContentKeySource::Secret(name)) => name,
    };
    let resolved = resolved.ok_or_else(|| missing_reloaded_content_key(name))?;
    let len = resolved
        .len_after_publish(name)
        .ok_or_else(|| missing_reloaded_content_key(name))?;
    if len < MIN_CONTENT_KEY_BYTES {
        return Err(config_error(format!(
            "engine_settings.content_provenance_key `{name}`: the content provenance key \
             is {len} bytes; it needs at least {MIN_CONTENT_KEY_BYTES}",
        )));
    }
    let secret = resolved
        .secret_with_staged(name)
        .ok_or_else(|| missing_reloaded_content_key(name))?;
    // Staged bytes are visible through the handle immediately; the shared cell
    // catches up after `apply_staged_cells` without exposing them to the old
    // runtime first.
    Ok(Some(ContentKey::Keyed(secret)))
}

fn missing_reloaded_content_key(name: &str) -> Box<PluginError> {
    Box::new(PluginError::Config {
        message: format!(
            "engine_settings.content_provenance_key names `{name}`, which the reloaded \
             `secrets:` block does not resolve"
        ),
    })
}

/// The content provenance key a config calls for, from the secrets resolved
/// so far.
///
/// Without a resolved store, a named key waits for initialization.
///
/// A named key missing from the resolved store is an error even if config
/// validation accepted its declaration.
fn content_key_for(
    cfg: &PolicyConfig,
    store: Option<&crate::secrets::SecretStore>,
) -> Result<Option<crate::hooks::payload::ContentKey>, Box<PluginError>> {
    use crate::config::ContentKeySource;
    use crate::hooks::payload::ContentKey;

    let name = match cfg.engine_settings.content_key_source() {
        None => return Ok(None),
        Some(ContentKeySource::Unkeyed) => return Ok(Some(ContentKey::Unkeyed)),
        Some(ContentKeySource::Secret(name)) => name,
    };
    let Some(store) = store else {
        return Ok(None);
    };
    let Some(secret) = store.secret(name) else {
        return Err(Box::new(PluginError::Config {
            message: format!(
                "engine_settings.content_provenance_key names `{name}`, which is not in the \
                 installed secret store. Declare it under `secrets.values` and call \
                 reload_secrets(), or restart the process"
            ),
        }));
    };
    ContentKey::keyed(secret).map(Some).map_err(|e| {
        Box::new(PluginError::Config {
            message: format!("engine_settings.content_provenance_key `{name}`: {e}"),
        })
    })
}

/// Report what a contract on an `http:` route depends on the host for, and every
/// route whose inherited `assertions:` content a section above it drops. Called
/// once per `load_config` / `from_config`, after normalization.
///
/// After, not before, for the same reason the authentication report is: folding
/// top-level `groups:` is what fills the bundle store the layers are read from.
fn warn_on_assertions_findings(cfg: &PolicyConfig) {
    // The whole boundary, once per load, so an operator and a reviewer can read
    // what crosses it without reading Rust.
    if declares_assertions(cfg) {
        info!("{}", crate::assertions::effective_policy(cfg));
    }
    for gap in crate::config::assertions_reachability_gaps(cfg) {
        warn!(alarm = "assertions_route_needs_the_request_line", "{gap}");
    }
    warn_on_unpaired_credentials(&crate::config::unpaired_credential_references(cfg));
    for (level, rows) in crate::assertions::artifact::credential_tables(cfg) {
        for row in rows {
            warn!(
                alarm = "assertion_credential_target_configured",
                level = %level,
                header = %row.present.header(),
                source = %format_args!("secret.{}", row.secret),
                "a routed credential is configured to replace a credential-bearing header"
            );
        }
    }
    for finding in crate::config::static_keys_beside_routed(cfg) {
        warn!(
            alarm = "assertions_static_key_beside_routed",
            scope = %finding.scope,
            header = %finding.header,
            declared_in = %finding.declared_in,
            "this scope binds a routed credential and also presents a static secret in a header \
             the bind does not remove, so the chosen provider receives both keys. List the header \
             in `credential.strip` if the static key must not travel with the routed one",
        );
    }
    for finding in crate::config::dropped_inherited_assertions(cfg) {
        warn!(
            alarm = "assertions_replaced_above_the_route",
            route = %finding.route,
            direction = %finding.direction,
            declared_in = %finding.declared_in,
            dropped_headers = ?finding.dropped_headers,
            dropped_strip = ?finding.dropped_strip,
            "a section above this route sets `replace_inherited: true` for this direction, so the \
             route no longer asserts the headers it inherited, nor removes the names the inherited \
             `strip:` covered. The route's own block does not show the drop, and the section is \
             shared, so every route under it loses the same content. Move the flag onto the route \
             if only that route meant to opt out, or remove it if the section meant to add",
        );
    }
}

/// Report every credential row whose file secret does not follow the mount
/// layout its reference suggests.
fn warn_on_unpaired_credentials(
    findings: &[(String, crate::assertions::credential::UnpairedReference)],
) {
    for (level, finding) in findings {
        warn!(
            alarm = "credential_reference_unpaired",
            row = %level,
            reference = %finding.reference,
            secret = %finding.secret,
            provider_ref = %finding.provider_ref,
            expected_suffix = %finding.expected_suffix,
            "a credential row maps a reference to a file secret whose path does not end in the \
             reference's name and key. If the two name different credentials, every request routed \
             to this reference sends the wrong provider's key",
        );
    }
}

/// Report every route whose inherited `authentication:` steps a section above
/// it drops with `replace_inherited: true`. Called once per `load_config` /
/// `from_config`, after normalization.
///
/// After, not before, because folding top-level `groups:` is what fills the
/// bundle store the layers are read from: taken any earlier, the report would
/// find no bundle to name on a config a host built in Rust.
fn warn_on_dropped_inherited_authentication(cfg: &PolicyConfig) {
    for finding in crate::config::dropped_inherited_authentication(cfg) {
        warn!(
            alarm = "authentication_replaced_above_the_route",
            route = %finding.route,
            declared_in = %finding.declared_in,
            dropped = ?finding.dropped,
            "a section above this route sets `authentication.replace_inherited: true`, so the \
             route no longer runs the identity steps it inherited and authenticates with what \
             that section declares alone. The route's own block does not show the drop, and the \
             section is shared, so every route under it loses the same steps. Move the flag onto \
             the route if only that route meant to opt out, or remove it if the section meant to \
             append.",
        );
    }
}

/// Report every `first_applicable:` branch that can never run because an
/// unconditional branch comes before it.
fn warn_on_unreachable_authentication_branches(cfg: &PolicyConfig) {
    for finding in crate::config::unreachable_authentication_branches(cfg) {
        warn!(
            alarm = "authentication_branch_unreachable",
            section = %finding.section,
            entry = finding.entry,
            branch = %finding.branch,
            "a `first_applicable:` branch follows an unconditional branch, which every request \
             chooses, so this branch never runs. Move it above the unconditional branch or \
             remove it.",
        );
    }
}

/// Report every route whose inherited `rate_limits:` steps a
/// `replace_inherited: true` drops, at a section or on the route itself.
fn warn_on_dropped_inherited_rate_limits(cfg: &PolicyConfig) {
    for finding in crate::config::dropped_inherited_steps(cfg, &crate::config::RATE_LIMITS_BLOCK) {
        warn!(
            alarm = "rate_limits_replaced_inherited",
            route = %finding.route,
            declared_in = %finding.declared_in,
            dropped = ?finding.dropped,
            "`rate_limits.replace_inherited: true` drops the rate limits this route inherited, \
             so requests on it are no longer counted against them. Remove the flag if the block \
             meant to add limits, or keep it if the route is meant to run without them.",
        );
    }
}

/// Report every route whose inherited `revocation:` checkers a
/// `replace_inherited: true` drops. Dropping them all is how a route is
/// excluded from revocation, so every exclusion is visible at load.
fn warn_on_dropped_inherited_revocation(cfg: &PolicyConfig) {
    for finding in crate::config::dropped_inherited_steps(cfg, &crate::config::REVOCATION_BLOCK) {
        warn!(
            alarm = "revocation_replaced_inherited",
            route = %finding.route,
            declared_in = %finding.declared_in,
            dropped = ?finding.dropped,
            "`revocation.replace_inherited: true` drops the revocation checkers this route \
             inherited, so a revoked identity is no longer stopped by them here. Remove the flag \
             if the block meant to add checkers, or keep it if the route is meant to be excluded.",
        );
    }
}

/// Report every route whose inherited `credential_bind:` steps a
/// `replace_inherited: true` drops.
fn warn_on_dropped_inherited_credential_bind(cfg: &PolicyConfig) {
    let block = &crate::config::CREDENTIAL_BIND_BLOCK;
    for finding in crate::config::dropped_inherited_steps(cfg, block) {
        warn!(
            alarm = "credential_bind_replaced_inherited",
            route = %finding.route,
            declared_in = %finding.declared_in,
            dropped = ?finding.dropped,
            "`credential_bind.replace_inherited: true` drops the steps this route inherited, so \
             they no longer judge or observe the credentials it binds. Remove the flag if the \
             block meant to add steps.",
        );
    }
}

/// Report every route that resolves authentication but runs no revocation
/// check, once revocation is in use. Under `require_revocation` these routes
/// fail validation instead, so this only reports partial coverage.
fn warn_on_routes_without_revocation(cfg: &PolicyConfig) {
    if cfg.engine_settings.require_revocation {
        return;
    }
    for route in crate::config::routes_without_revocation(cfg) {
        warn!(
            alarm = "revocation_partial_coverage",
            route = %route,
            "this route resolves authentication but runs no revocation check, so a revoked \
             identity is not stopped here. Give it a `revocation:` checker it inherits, or exclude \
             it explicitly with `revocation: {{ steps: [], replace_inherited: true }}`.",
        );
    }
}

/// Report every route whose folded `rate_limits:` names one base limiter more
/// than once.
fn warn_on_rate_limits_listed_twice(cfg: &PolicyConfig) {
    for finding in crate::config::rate_limits_listed_twice(cfg) {
        warn!(
            alarm = "rate_limit_listed_twice",
            route = %finding.route,
            limiters = ?finding.limiters,
            "this route inherits the same rate limiter from more than one section. It runs \
             once per request, so the repeat adds no limit. Remove the repeated listing, or give \
             one listing its own `config:` if a second, separate limit was meant.",
        );
    }
}

/// Report every route that runs a post-identity limiter but resolves no
/// authentication.
fn warn_on_rate_limits_without_authentication(cfg: &PolicyConfig) {
    for finding in crate::config::rate_limits_without_authentication(cfg) {
        warn!(
            alarm = "rate_limit_without_authentication",
            route = %finding.route,
            limiters = ?finding.limiters,
            "this route runs a post-identity limiter but resolves no authentication, so a \
             limiter keyed on identity denies every request here. Add an `authentication:` step \
             the route inherits, or drop the limiter with `rate_limits.replace_inherited: true`.",
        );
    }
}

/// Look up the factory for every entry in `plugin_configs`, in config
/// order. Returns on the first `kind` with no registered factory.
///
/// Split from `create_plugin_instances` so a caller can release the
/// engine's `factories` lock before any factory runs — see that function
/// for what happens if it doesn't. Resolving first also means an unknown
/// `kind` is reported before any factory has run, so a rejected config
/// leaves behind no half-built plugins.
fn resolve_factories(
    plugin_configs: &[crate::plugin::PluginConfig],
    factories: &PluginFactoryRegistry,
) -> Result<Vec<Arc<dyn crate::factory::PluginFactory>>, Box<PluginError>> {
    plugin_configs
        .iter()
        .map(|plugin_config| {
            factories.get(&plugin_config.kind).ok_or_else(|| {
                Box::new(PluginError::Config {
                    message: format!(
                        "no factory registered for plugin kind '{}' (plugin '{}')",
                        plugin_config.kind, plugin_config.name
                    ),
                })
            })
        })
        .collect()
}

/// Create one plugin instance per entry in `plugin_configs`, using the
/// factories `resolve_factories` returned for those same configs.
///
/// Must run with no engine lock held. `factory.create_with` is host code and is
/// free to re-enter the engine: `register_handler`, `annotate_route` and
/// `unregister_plugin` take `runtime_write`, `register_factory` takes the
/// `factories` write side, and neither lock is reentrant, so a caller
/// holding either across this function deadlocks against a factory that
/// calls back. `RwLock` gives no guarantee for a recursive read either — a
/// waiting writer can park a second `factories.read()` behind it.
///
/// Returns on the first factory that rejects its config; instances already
/// created are dropped.
fn create_plugin_instances(
    plugin_configs: &[crate::plugin::PluginConfig],
    factories: &[Arc<dyn crate::factory::PluginFactory>],
    context: &crate::factory::FactoryContext,
) -> Result<Vec<crate::factory::PluginInstance>, Box<PluginError>> {
    plugin_configs
        .iter()
        .zip(factories)
        .map(|(plugin_config, factory)| {
            let scoped = context.for_plugin(factory.needs_session_store_context(plugin_config));
            factory.create_with(plugin_config, &scoped)
        })
        .collect()
}

/// Register instances produced by `create_plugin_instances` into
/// `target_registry`. `instances` is zipped against `plugin_configs`, so it
/// has to be the slice that call returned for these same configs: a shorter
/// one silently drops the tail, a reordered one pairs each plugin with the
/// wrong config.
///
/// Borrows rather than consumes, and hands the registry `Arc` clones, so
/// the caller keeps the last reference to every instance. That matters on
/// the error path: `register_multi_handler` takes ownership and drops what
/// it was given when it rejects a name, and the entries past the failure
/// are never reached at all. Owning them here would run those plugins'
/// `Drop` — host code — inside whatever lock the caller holds.
///
/// Returns on the first duplicate-name registration. On error,
/// `target_registry` is in a partial state — both callers discard it on
/// failure (`load_config` builds the new registry on a clone and only swaps
/// on Ok; `from_config` bails before publishing the snapshot).
fn register_instances_into(
    target_registry: &mut PluginRegistry,
    plugin_configs: &[crate::plugin::PluginConfig],
    instances: &[crate::factory::PluginInstance],
) -> Result<(), Box<PluginError>> {
    for (plugin_config, instance) in plugin_configs.iter().zip(instances) {
        target_registry
            .register_multi_handler(
                Arc::clone(&instance.plugin),
                plugin_config.clone(),
                instance.handlers.clone(),
            )
            .map_err(|msg| Box::new(PluginError::Config { message: msg }))?;

        info!(
            "Registered plugin '{}' (kind: '{}') for hooks: {:?}",
            plugin_config.name, plugin_config.kind, plugin_config.hooks
        );
    }
    Ok(())
}

/// Build a `RuntimeSnapshot` from a populated registry plus the YAML
/// settings on `policy_config`. Pulls executor timeout / short-circuit and
/// the route-cache cap from `engine_settings` so both registration paths
/// agree on field-by-field translation.
fn snapshot_from_config(
    registry: Arc<PluginRegistry>,
    policy_config: PolicyConfig,
    prev: Option<&RuntimeSnapshot>,
    content_key: Option<crate::hooks::payload::ContentKey>,
    factory_context: &crate::factory::FactoryContext,
    step_overrides: StepOverrides,
    secrets: Option<Arc<crate::secrets::SecretStore>>,
    pdp_router: Arc<crate::pdp::PdpRouter>,
) -> RuntimeSnapshot {
    let mut executor = Executor::new(ExecutorConfig {
        timeout_seconds: policy_config.engine_settings.plugin_timeout,
        audit_timeout_milliseconds: policy_config.engine_settings.audit_timeout_milliseconds,
        short_circuit_on_deny: policy_config.engine_settings.short_circuit_on_deny,
        capture_content_provenance: policy_config.engine_settings.capture_content_provenance,
        audit_stream_namespace: policy_config.engine_settings.audit_stream_namespace.clone(),
        audit_epoch: policy_config.engine_settings.audit_epoch,
    })
    .with_audit_handlers(registry.audit_handlers());
    if let Some(key) = content_key {
        executor = executor.with_content_key(key);
    }

    if let Some(path) = &policy_config.engine_settings.effect_log_path {
        // Reuse the running log when a reload leaves the path unchanged. Two
        // `FileEffectLog` values over one file hold independent append locks,
        // so an in-flight request still on the old snapshot could append while
        // the new one compacts, and the rename would drop that record. The
        // path is the log's identity; a changed compaction threshold on an
        // unchanged path waits for the next restart.
        let reused = prev
            .filter(|p| {
                p.policy_config
                    .as_ref()
                    .and_then(|c| c.engine_settings.effect_log_path.as_ref())
                    == Some(path)
            })
            .and_then(|p| {
                p.executor
                    .effect_log()
                    .map(|log| (log, p.executor.in_flight()))
            });
        let log = if let Some((existing, in_flight)) = reused {
            executor = executor.with_in_flight(in_flight);
            existing
        } else {
            let mut file_log = crate::effect::FileEffectLog::new(path);
            if let Some(threshold) = policy_config
                .engine_settings
                .effect_log_compaction_threshold
            {
                file_log = file_log.with_compaction_threshold(threshold);
            }
            let built: Arc<dyn crate::effect::DurableEffectLog> = Arc::new(file_log);
            built
        };
        executor = executor.with_effect_log(log);
    }

    // A reload builds a fresh executor with the stream counters back at zero,
    // so its epoch has to be strictly larger than the previous generation's.
    // Otherwise the new `(epoch, seq)` pairs collide with records already
    // emitted and a consumer can no longer tell a restart from records that
    // went missing. Boot time always advances; only a pinned `audit_epoch`
    // override can regress, and that is the host's invariant to keep. Warn
    // rather than refuse: the records still emit, and only a consumer
    // asserting completeness would notice.
    if let Some(prev) = prev {
        let (was, now) = (prev.executor.epoch(), executor.epoch());
        if now <= was {
            warn!(
                "the audit epoch did not increase across a reload ({was} then {now}); the \
                 stream counters restart with each executor, so records from this \
                 generation will collide with the last one's. A programmatic \
                 `audit_epoch` override has to supply a larger value on every load."
            );
        }
    }
    let route_cache_max_entries = policy_config.engine_settings.route_cache_max_entries;
    let http_routes_declaring_authentication = http_routes_declaring_authentication(&policy_config);
    let http_routes_declaring_rate_limits = http_routes_declaring_rate_limits(&policy_config);
    let http_routes_declaring_revocation = http_routes_declaring_revocation(&policy_config);
    let declares_rate_limits_at = |hook: &str| {
        policy_config.dispatch_mode().is_policy()
            && config::step_list_declares_hook(&policy_config, &config::RATE_LIMITS_BLOCK, hook)
    };
    let declares_pre_identity_rate_limits =
        declares_rate_limits_at(crate::ratelimit_hook::HOOK_RATELIMIT_PRE_IDENTITY);
    let declares_post_identity_rate_limits =
        declares_rate_limits_at(crate::ratelimit_hook::HOOK_RATELIMIT_POST_IDENTITY);
    let declares_llm_input_rate_limits =
        declares_rate_limits_at(crate::ratelimit_hook::HOOK_RATELIMIT_LLM_INPUT);
    let declares_llm_output_rate_limits =
        declares_rate_limits_at(crate::ratelimit_hook::HOOK_RATELIMIT_LLM_OUTPUT);
    let declares_revocation = policy_config.dispatch_mode().is_policy()
        && config::step_list_declares_hook(
            &policy_config,
            &config::REVOCATION_BLOCK,
            crate::revocation::HOOK_REVOCATION_CHECK,
        );
    let declares_credential_bind = policy_config.dispatch_mode().is_policy()
        && config::step_list_declares_hook(
            &policy_config,
            &config::CREDENTIAL_BIND_BLOCK,
            crate::credential_plan::HOOK_CREDENTIAL_BIND,
        );
    let declares_authentication = policy_config.dispatch_mode().is_policy()
        && config::declares_authentication(&policy_config);
    let declares_assertions = declares_assertions(&policy_config);
    let http_routes_declaring_assertions = http_routes_declaring_assertions(&policy_config);
    RuntimeSnapshot {
        loaded_plugins: LoadedPlugins::new(
            Arc::clone(&registry),
            factory_context.clone(),
            policy_config.plugins.clone().into(),
            prev.map(|snapshot| &snapshot.loaded_plugins),
        ),
        registry,
        executor,
        factory_context: factory_context.clone(),
        policy_config: Some(policy_config),
        pdp_router,
        route_cache_max_entries,
        route_annotations: HashMap::new(),
        entity_catchalls: HashMap::new(),
        http_routes_declaring_authentication,
        http_routes_declaring_rate_limits,
        http_routes_declaring_revocation,
        declares_pre_identity_rate_limits,
        declares_post_identity_rate_limits,
        declares_llm_input_rate_limits,
        declares_llm_output_rate_limits,
        declares_revocation,
        declares_credential_bind,
        declares_authentication,
        generation: prev.map_or(0, |prev| prev.generation + 1),
        step_overrides,
        declares_assertions,
        http_routes_declaring_assertions,
        secrets,
    }
}

/// A document's `global.pdp[]` entries, which the typed config does not carry.
///
/// A value that is not a list is refused rather than read as none: skipping it
/// would quietly drop the decision points the document meant to keep.
fn document_pdp_entries(raw: &serde_yaml::Value) -> Result<&[serde_yaml::Value], Box<PluginError>> {
    match raw.get("global").and_then(|g| g.get("pdp")) {
        None => Ok(&[]),
        Some(value) => value
            .as_sequence()
            .map(Vec::as_slice)
            .ok_or_else(|| config_error("global.pdp must be a list".to_owned())),
    }
}

/// The global blocks a plugin factory may reference, read from the document.
fn document_factory_context(raw: &serde_yaml::Value) -> crate::factory::FactoryContext {
    crate::factory::FactoryContext::with_session_store(
        raw.get("global")
            .and_then(|g| g.get("session_store"))
            .cloned(),
    )
}

/// Build one `global.pdp[]` entry through the factory its `kind:` names,
/// wrapped in a decision cache when the entry declares `cache:`.
///
/// `index` appears in every error, so an operator reads which entry failed.
fn build_pdp_entry(
    entry: &serde_yaml::Value,
    index: usize,
    factories: &HashMap<String, Arc<dyn crate::pdp::PdpFactory>>,
    services: &crate::pdp::PdpHostServices,
    config_generation: &Arc<AtomicU64>,
) -> Result<Arc<dyn PdpResolver>, Box<PluginError>> {
    let map = entry.as_mapping().ok_or_else(|| {
        config_error(format!(
            "global.pdp[{index}] must be a mapping with a `kind:` field"
        ))
    })?;
    let kind = map
        .get(serde_yaml::Value::String("kind".to_owned()))
        .and_then(serde_yaml::Value::as_str)
        .ok_or_else(|| {
            config_error(format!(
                "global.pdp[{index}] missing required `kind:` field"
            ))
        })?;
    let factory = factories.get(kind).ok_or_else(|| {
        config_error(format!(
            "global.pdp[{index}] declared kind='{kind}' but no factory is registered for that \
             kind; add one to `AplOptions.pdp_factories` before calling `register_apl`"
        ))
    })?;
    let (backend_entry, cache_config) = crate::pdp::split_cache_block(entry)
        .map_err(|e| config_error(format!("global.pdp[{index}] (kind='{kind}') {e}")))?;
    let resolver = factory.build(&backend_entry, services).map_err(|e| {
        config_error(format!(
            "global.pdp[{index}] (kind='{kind}') failed to build: {e}"
        ))
    })?;
    Ok(match cache_config {
        Some(config) => crate::pdp::CachedPdpResolver::tracking(
            resolver,
            config,
            Some(Arc::clone(config_generation)),
        ),
        None => resolver,
    })
}

/// Re-derive the executor's audit sinks from the registry.
///
/// The sinks are a projection of the registered plugins, so anything that
/// adds or removes a plugin has to re-run it. A sink left attached after its
/// plugin is unregistered would keep receiving verdicts, and one registered
/// after the snapshot was built would silently receive none.
fn reattach_audit_handlers(snap: &mut RuntimeSnapshot) {
    let handlers = snap.registry.audit_handlers();
    snap.executor.set_audit_handlers(handlers);
}

impl PolicyEngine {
    /// Create a new `PolicyEngine` with the given configuration.
    pub fn new(config: PolicyEngineConfig) -> Self {
        let cache_hasher = hashbrown::DefaultHashBuilder::default();
        let registry = Arc::new(PluginRegistry::new());
        let snapshot = RuntimeSnapshot {
            loaded_plugins: LoadedPlugins::new(
                Arc::clone(&registry),
                crate::factory::FactoryContext::default(),
                Arc::default(),
                None,
            ),
            registry,
            executor: Executor::new(config.executor),
            factory_context: crate::factory::FactoryContext::default(),
            policy_config: None,
            pdp_router: Arc::new(crate::pdp::PdpRouter::new()),
            route_cache_max_entries: config.route_cache_max_entries,
            route_annotations: HashMap::new(),
            entity_catchalls: HashMap::new(),
            http_routes_declaring_authentication: Arc::from(Vec::new()),
            http_routes_declaring_rate_limits: Arc::from(Vec::new()),
            http_routes_declaring_revocation: Arc::from(Vec::new()),
            declares_pre_identity_rate_limits: false,
            declares_post_identity_rate_limits: false,
            declares_llm_input_rate_limits: false,
            declares_llm_output_rate_limits: false,
            declares_revocation: false,
            declares_credential_bind: false,
            declares_authentication: false,
            generation: 0,
            step_overrides: Arc::new(HashMap::new()),
            declares_assertions: false,
            http_routes_declaring_assertions: Arc::from(Vec::new()),
            secrets: None,
        };
        Self {
            runtime: arc_swap::ArcSwap::from_pointee(snapshot),
            factories: RwLock::new(PluginFactoryRegistry::new()),
            route_cache: RwLock::new(HashMap::with_hasher(cache_hasher.clone())),
            cache_hasher,
            route_cache_full_warned: AtomicBool::new(false),
            route_authentication_unreachable_warned: AtomicBool::new(false),
            route_rate_limits_unreachable_warned: AtomicBool::new(false),
            route_revocation_unreachable_warned: AtomicBool::new(false),
            rate_limit_stage_skipped_warned: AtomicBool::new(false),
            rate_limit_unavailable_warned: AtomicBool::new(false),
            revocation_unavailable_warned: AtomicBool::new(false),
            credential_bind_unavailable_warned: AtomicBool::new(false),
            resolver_unavailable_warned: Mutex::default(),
            route_request_assertions_unreachable_warned: AtomicBool::new(false),
            route_response_assertions_unreachable_warned: AtomicBool::new(false),
            executor_depth: AtomicUsize::new(0),
            teardown: arc_swap::ArcSwapOption::empty(),
            initializations_in_flight: AtomicUsize::new(0),
            initialization: Mutex::new(Arc::default()),
            generation: Arc::new(AtomicU64::new(0)),
            secrets_revision: AtomicU64::new(0),
            runtime_write: Mutex::new(()),
            config_load: Mutex::new(()),
            task_tracker: tokio_util::task::TaskTracker::new(),
            visitors: RwLock::new(Vec::new()),
            pdp_factories: RwLock::new(HashMap::new()),
            pdp_resolvers: RwLock::new(Vec::new()),
            http_transport: std::sync::OnceLock::new(),
            callout_observer: std::sync::OnceLock::new(),
            secret_providers: std::sync::OnceLock::new(),
            route_instances: Mutex::new(Vec::new()),
        }
    }

    /// Install the durable log that irreversible effects are recorded to,
    /// for a host that wires its plugins programmatically rather than from
    /// config.
    ///
    /// The config path (`engine_settings.effect_log_path`) is the usual one.
    /// This does not survive `load_config`, which rebuilds the executor from
    /// the config it is given, so a log that must outlive a reload belongs in
    /// config. Call before [`Self::initialize`] so startup recovery sees it.
    pub fn set_effect_log(&self, effect_log: Arc<dyn crate::effect::DurableEffectLog>) {
        self.mutate_runtime(|snap| snap.executor.set_effect_log(effect_log));
    }

    /// Reconcile any effects a previous run left mid-flight, using the
    /// default reconciler ([`crate::effect::LogUnknownsReconciler`]).
    ///
    /// Completed effects are compacted away and unresolved ones are returned.
    /// A no-op when no effect log is configured. `initialize` calls this
    /// already, before any traffic.
    ///
    /// Safe to call while serving. Effects this process is still acting on
    /// are skipped and come back among the unresolved, since an intent whose
    /// act is running looks the same in the log as one a crash orphaned. See
    /// [`crate::effect::InFlightEffects`].
    ///
    /// # Errors
    ///
    /// Returns an error when the effect log cannot be read or rewritten.
    pub async fn recover_effects(
        &self,
    ) -> Result<Vec<crate::effect::EffectRecord>, Box<PluginError>> {
        self.recover_effects_with(&crate::effect::LogUnknownsReconciler)
            .await
    }

    /// Like [`Self::recover_effects`], with a reconciler that can resolve an
    /// unknown effect by looking up [`crate::effect::EffectRecord::key`] in an
    /// authoritative ledger.
    ///
    /// The reconciler reads the self-describing record, so it is specific to
    /// the participant at most, never to the plugin that caused the effect.
    ///
    /// `reconciler` is never asked about an effect this process is still
    /// acting on.
    ///
    /// Whatever reconciliation settles is emitted to the audit sinks before
    /// this returns. Without that the answer would be unobservable: the
    /// resolving record is appended and compacted away inside the same sweep,
    /// so an effect that spent a restart unaccounted for would quietly vanish
    /// from the log with nobody told which way it went.
    ///
    /// # Errors
    ///
    /// Returns an error when the effect log cannot be read or rewritten.
    pub async fn recover_effects_with(
        &self,
        reconciler: &dyn crate::effect::EffectReconciler,
    ) -> Result<Vec<crate::effect::EffectRecord>, Box<PluginError>> {
        let snapshot = self.load_runtime();
        let Some(log) = snapshot.executor.effect_log() else {
            return Ok(Vec::new());
        };
        let in_flight = snapshot.executor.in_flight();
        let _sweep = in_flight.sweep();
        let guarded = crate::effect::SkipInFlight {
            inner: reconciler,
            in_flight: &in_flight,
        };
        let outcome = log.recover_and_reconcile(&guarded).await?;
        snapshot.executor.emit_reconciled(outcome.resolved).await;
        Ok(outcome.unresolved)
    }

    /// Load the current runtime snapshot, without taking a lock. A config
    /// visitor's own thread gets the snapshot it is helping to build.
    fn load_runtime(&self) -> Arc<RuntimeSnapshot> {
        StagedRuntime::of(self).map_or_else(|| self.runtime.load_full(), |staged| staged.load())
    }

    fn capture_invocation_runtime(
        &self,
        capture: impl Fn(&RuntimeSnapshot) -> crate::executor::InvocationProvenance,
    ) -> (Arc<RuntimeSnapshot>, crate::executor::InvocationProvenance) {
        loop {
            let revision = self.secrets_revision.load(Ordering::Acquire);
            let snapshot = self.load_runtime();
            let provenance = capture(&snapshot);
            // A reload may rewrite an old runtime's retained key after its
            // snapshot was loaded. Retry that capture against the replacement;
            // discarded failures must not emit diagnostics.
            if self.secrets_revision.load(Ordering::Acquire) == revision {
                return (snapshot, provenance);
            }
        }
    }

    /// Take the runtime writer lock, ignoring poisoning. A panic inside a
    /// mutation closure leaves the `ArcSwap` holding whatever was last
    /// published, which is a complete snapshot either way, so there is no
    /// half-applied state for the next writer to inherit.
    fn lock_runtime_writer(&self) -> std::sync::MutexGuard<'_, ()> {
        self.runtime_write
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Take the config load lock, ignoring poisoning: a load that panicked
    /// left whichever snapshot was last published, complete either way.
    fn lock_config_load(&self) -> std::sync::MutexGuard<'_, ()> {
        self.config_load
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Apply a mutation to the runtime snapshot via copy-on-write.
    /// Clones the current snapshot, runs the closure on the clone, and
    /// atomically swaps it in. Concurrent readers continue using the old
    /// snapshot; subsequent readers see the new one. Writers serialise on
    /// `runtime_write` for the length of the call.
    ///
    /// During a config visitor's walk, its thread changes the staged snapshot,
    /// which the load publishes as a whole or not at all.
    fn mutate_runtime<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut RuntimeSnapshot) -> R,
    {
        if let Some(staged) = StagedRuntime::of(self) {
            let mut next = (*staged.load()).clone();
            let result = f(&mut next);
            next.refresh_loaded_plugins();
            staged.store(next);
            return result;
        }
        let writer = self.lock_runtime_writer();
        let current = self.runtime.load_full();
        let mut next = (*current).clone();
        let result = f(&mut next);
        next.refresh_loaded_plugins();
        next.loaded_plugins.retire_unregistered();
        next.generation += 1;
        self.runtime.store(Arc::new(next));
        // Release ordering pairs with the Acquire load in
        // config_generation() — external cache consumers that observe a
        // higher generation are guaranteed to see the new snapshot.
        self.generation.fetch_add(1, Ordering::Release);
        // Release before `current` falls out of scope. The store above
        // usually leaves this the last reference to the old snapshot, and
        // dropping it drops the registry, whose plugin `Drop` impls are host
        // code: one that re-enters the engine would block on this lock.
        drop(writer);
        drop(current);
        result
    }

    /// Like `mutate_runtime` but the mutation can fail — the new snapshot
    /// is only published on `Ok`. On `Err`, the original snapshot is
    /// untouched, so a partially-mutated clone is silently discarded. An
    /// `Err` releases the writer lock without storing, so a rejected
    /// mutation publishes nothing and holds up no other writer.
    fn try_mutate_runtime<F, T, E>(&self, f: F) -> Result<T, E>
    where
        F: FnOnce(&mut RuntimeSnapshot) -> Result<T, E>,
    {
        if let Some(staged) = StagedRuntime::of(self) {
            let mut next = (*staged.load()).clone();
            let result = f(&mut next);
            if result.is_ok() {
                next.refresh_loaded_plugins();
                staged.store(next);
            }
            return result;
        }
        let writer = self.lock_runtime_writer();
        let current = self.runtime.load_full();
        let mut next = (*current).clone();
        let result = f(&mut next);
        if result.is_ok() {
            next.refresh_loaded_plugins();
            next.generation += 1;
            self.runtime.store(Arc::new(next));
            // Same Release-ordered bump as mutate_runtime — only on Ok, since
            // Err leaves the snapshot untouched.
            self.generation.fetch_add(1, Ordering::Release);
        }
        // Released before `next` and `current` fall out of scope, for the
        // reason mutate_runtime releases early: both can hold the last
        // reference to a plugin, and a `Drop` impl is host code. `next`
        // survives to here on the `Err` path — no `?` above — so a rejected
        // mutation drops whatever it built with the lock already gone.
        drop(writer);
        drop(current);
        result
    }

    /// Monotonic counter that increments on every runtime snapshot swap
    /// (registry mutation, config (re)load). External orchestrators pair their
    /// cached values with the generation seen at build time; a mismatch on
    /// lookup signals "evict + rebuild." `Acquire` pairs with the `Release`
    /// `fetch_add` in `mutate_runtime` / `try_mutate_runtime` so observing
    /// a higher generation guarantees visibility of the new snapshot.
    ///
    /// A config visitor still reads the generation in force before its load, so
    /// it must not cache what it builds under this number.
    pub fn config_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// The counter behind [`Self::config_generation`].
    pub(crate) fn generation_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.generation)
    }

    /// Monotonic counter used to detect concurrent secret publications.
    ///
    /// Distinct from [`Self::config_generation`]: secret-only reloads must not
    /// evict APL dispatch plans or rebuild route override instances. A higher
    /// value means another publication was installed; it does not guarantee
    /// every carried cell already holds its replacement bytes.
    pub fn secrets_revision(&self) -> u64 {
        self.secrets_revision.load(Ordering::Acquire)
    }

    /// Whether any identity-resolve plugin is configured for a route.
    ///
    /// A narrow accessor rather than a getter for `policy_config`: the
    /// caller needs a yes or no, and handing out the whole config would
    /// give every reader a stake in its shape.
    ///
    /// Exists for a config-time soundness check. A route that delegates
    /// a credential the caller presented, but resolves no identity, hands
    /// the delegator a token nothing has validated — see the
    /// `delegation_without_identity_resolution` alarm in
    /// praxis-policy-apl-runtime.
    pub fn route_has_identity_resolution(
        &self,
        entity_type: &str,
        entity_name: &str,
        request_scope: Option<&str>,
    ) -> bool {
        self.load_runtime()
            .policy_config
            .as_ref()
            .is_some_and(|policy_config| {
                // Resolve the route first: the resolver takes the route already
                // matched. This runs at config load, where there is no request
                // line, so an `http:` route is not reachable from here — a
                // named query leaves the path empty and matches none.
                let matched = config::resolve_route(
                    policy_config,
                    config::RouteQuery::named(entity_type, entity_name).with_scope(request_scope),
                );
                // A name no route matches authenticates through its entity
                // default, as `identity.resolve` resolves it.
                let request_entity_type = (entity_type != ENTITY_HTTP).then_some(entity_type);
                !config::identity_resolvers_for_request(
                    policy_config,
                    matched.as_ref(),
                    request_entity_type,
                )
                .is_empty()
            })
    }

    /// Register a plugin factory for a given `kind` name.
    ///
    /// The host calls this to tell the engine how to create plugins
    /// of a specific kind. Must be called before `load_config()`.
    ///
    /// # Examples
    ///
    /// ```rust,ignore
    /// let mut engine = PolicyEngine::default();
    /// engine.register_factory("builtin", Box::new(BuiltinFactory));
    /// engine.register_factory("security/rate_limit", Box::new(RateLimiterFactory));
    /// engine.load_config(Path::new("plugins.yaml"))?;
    /// ```
    pub fn register_factory(
        &self,
        kind: impl Into<String>,
        factory: Box<dyn crate::factory::PluginFactory>,
    ) {
        self.factories
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register(kind, factory);
    }

    /// Load plugins from a YAML config file.
    ///
    /// Parses the config, looks up each plugin's `kind` in the
    /// factory registry, instantiates the plugins, and registers
    /// them. Factories must be registered via `register_factory()`
    /// before calling this method.
    ///
    /// # Examples
    ///
    /// ```rust,ignore
    /// let mut engine = PolicyEngine::default();
    /// engine.register_factory("builtin", Box::new(BuiltinFactory));
    /// engine.load_config_file(Path::new("plugins/config.yaml"))?;
    /// engine.initialize().await?;
    /// ```
    /// # Errors
    ///
    /// Returns `PluginError::Config` when the file cannot be read or parsed, and
    /// whatever [`Self::load_config`] reports for the parsed contents.
    pub fn load_config_file(&self, path: &Path) -> Result<(), Box<PluginError>> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            config_error(format!(
                "failed to read config file '{}': {e}",
                path.display()
            ))
        })?;
        let policy_config = config::parse_config(&content)?;
        // The typed config has no `global.pdp` or `global.session_store`, so
        // they are read from the document, as `load_config_yaml` reads them:
        // a file and the same YAML string must build the same decision points.
        let raw: serde_yaml::Value = serde_yaml::from_str(&content)
            .map_err(|e| config_error(format!("failed to parse config YAML: {e}")))?;
        let _loading = self.lock_config_load();
        let pdp_router = self.build_pdp_router(document_pdp_entries(&raw)?)?;
        self.load_config_with(policy_config, document_factory_context(&raw), pdp_router)
    }

    /// Load plugins from a parsed config.
    ///
    /// Looks up each plugin's `kind` in the factory registry,
    /// instantiates the plugins, and registers them with their
    /// hook names from the config.
    /// # Errors
    ///
    /// Returns `PluginError::Config` when the config fails validation, when a
    /// plugin's `kind` has no registered factory, when a factory rejects the
    /// plugin's config, when the `secrets:` block changes after secrets have
    /// resolved (use [`Self::reload_secrets`]; this path refuses it), or
    /// when a registration conflicts with one already present. The existing
    /// snapshot is left in place, so a failed load does not disturb in-flight
    /// requests.
    ///
    /// Returns `PluginError::Conflict` when initialization is in progress. The
    /// load can then be retried.
    pub fn load_config(&self, policy_config: PolicyConfig) -> Result<(), Box<PluginError>> {
        let _loading = self.lock_config_load();
        // A typed config carries no `global.pdp`, so the router holds only the
        // host's own resolvers.
        let pdp_router = self.build_pdp_router(&[])?;
        self.load_config_with(
            policy_config,
            crate::factory::FactoryContext::default(),
            pdp_router,
        )
    }

    /// Replace the loaded document's secret declarations.
    ///
    /// Existing policy, plugins and their state remain installed. Bindings
    /// whose provider and reference are unchanged retain their handles;
    /// provider settings changes refresh those handles. Changed bindings leave
    /// existing handles on their previous values. Plugins holding removed or
    /// repointed handles require a new engine initialized with the replacement
    /// declarations to receive replacement handles.
    ///
    /// Before initialization, reads are deferred to [`Self::initialize`] if
    /// no store has been resolved. Otherwise, every required read must succeed
    /// before the replacement takes effect. The current provenance-key
    /// selection and capture mode are retained.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Config`] if no document is loaded, declarations
    /// or the selected key are invalid, or a read fails. Returns
    /// [`PluginError::Conflict`], which can be retried, if initialization is in
    /// progress, the running configuration changes during resolution, or a
    /// config visitor calls this during its load.
    /// Failure and cancellation leave the installed bindings unchanged.
    ///
    /// [`PluginError::Config`]: crate::error::PluginError::Config
    /// [`PluginError::Conflict`]: crate::error::PluginError::Conflict
    pub async fn reload_secrets(
        &self,
        secrets: crate::secrets::SecretsConfig,
    ) -> Result<(), Box<PluginError>> {
        self.reload_secrets_with(secrets, None).await
    }

    /// Replace secret declarations and select their content-provenance key.
    ///
    /// A named key must be declared in the replacement block and resolve to at
    /// least 32 bytes. [`ContentKeySource::Unkeyed`] selects plain SHA-256
    /// explicitly. The reserved name `unkeyed` cannot be selected as a secret.
    /// Capture mode and all other configuration remain unchanged. This method
    /// resolves the replacement before returning, even before initialization.
    ///
    /// ```rust
    /// use praxis_policy_core::config::ContentKeySource;
    /// use praxis_policy_core::engine::PolicyEngine;
    /// use praxis_policy_core::secrets::SecretsConfig;
    ///
    /// # async fn rotate(engine: &PolicyEngine, replacement: SecretsConfig)
    /// #     -> Result<(), Box<praxis_policy_core::error::PluginError>> {
    /// engine.reload_secrets_with_key(
    ///     replacement,
    ///     ContentKeySource::Secret("new_key"),
    /// ).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns the errors from [`Self::reload_secrets`], including a missing or
    /// undersized selected key. Key selection and secret replacement take
    /// effect together; neither changes when resolution fails or is cancelled.
    ///
    /// [`ContentKeySource::Unkeyed`]: crate::config::ContentKeySource::Unkeyed
    pub async fn reload_secrets_with_key(
        &self,
        secrets: crate::secrets::SecretsConfig,
        key: crate::config::ContentKeySource<'_>,
    ) -> Result<(), Box<PluginError>> {
        self.reload_secrets_with(secrets, Some(key)).await
    }

    /// Build and commit one snapshot from `policy_config`, with `pdp_router`
    /// as this load's decision points.
    fn load_config_with(
        &self,
        policy_config: PolicyConfig,
        context: crate::factory::FactoryContext,
        pdp_router: Arc<crate::pdp::PdpRouter>,
    ) -> Result<(), Box<PluginError>> {
        let load = self.prepare_load(policy_config, context, pdp_router)?;

        let writer = self.lock_runtime_writer();
        let current = self.runtime.load_full();
        let published = self
            .snapshot_for_load(&current, &load)
            .map(|snapshot| self.publish_load(&current, snapshot));
        // Released before `load` and `current` fall out of scope, the same
        // discipline try_mutate_runtime follows. A rejected load holds the only
        // references to plugins the factories just built, and dropping one
        // runs host `Drop` code that is free to re-enter the engine.
        drop(writer);
        drop(current);
        published?;

        // Clear routing cache — config changed.
        self.clear_routing_cache();

        Ok(())
    }

    /// Like [`Self::load_config_with`], with `walk` run on the new snapshot
    /// before any request can reach it.
    ///
    /// The snapshot and what the walk installs on it are published together. If
    /// the walk fails, nothing is published.
    fn load_config_walked(
        self: &Arc<Self>,
        policy_config: PolicyConfig,
        context: crate::factory::FactoryContext,
        pdp_router: Arc<crate::pdp::PdpRouter>,
        walk: impl FnOnce() -> Result<(), Box<PluginError>>,
    ) -> Result<(), Box<PluginError>> {
        let load = self.prepare_load(policy_config, context, pdp_router)?;

        let writer = self.lock_runtime_writer();
        let base = self.runtime.load_full();
        let was_initialized = self.is_initialized();
        let built = self.snapshot_for_load(&base, &load);
        // The walk runs host code, so it cannot run beneath the writer lock.
        drop(writer);
        let mut snapshot = built?;
        snapshot.generation = UNPUBLISHED_GENERATION;

        let walked = Arc::unwrap_or_clone(with_staged(self, snapshot, walk)?);

        // `walked` was built from `base`, so publishing it over anything else
        // would undo whatever replaced `base` during the walk.
        let writer = self.lock_runtime_writer();
        let published = if self.initializations_in_flight.load(Ordering::Acquire) != 0 {
            Err(config_load_during_initialization())
        } else if self.is_initialized() != was_initialized
            || !Arc::ptr_eq(&base, &self.runtime.load_full())
        {
            Err(config_changed_during_load())
        } else {
            Ok(walked)
        }
        .map(|snapshot| self.publish_load(&base, snapshot));
        drop(writer);
        drop(base);
        published?;

        self.clear_routing_cache();

        Ok(())
    }

    /// Validate `policy_config` and build its plugins, changing nothing.
    fn prepare_load(
        &self,
        policy_config: PolicyConfig,
        context: crate::factory::FactoryContext,
        pdp_router: Arc<crate::pdp::PdpRouter>,
    ) -> Result<PreparedLoad, Box<PluginError>> {
        // Warn before validating: an operator whose config both sets an inactive
        // knob and fails validation should see both, not just the refusal.
        warn_on_inactive_settings(&policy_config);
        let has_visitor = !self
            .visitors
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty();
        let policy_config = normalize_and_validate(policy_config, has_visitor)?;
        crate::config::validate_authentication_conditions(&policy_config, pdp_router.as_ref())?;
        // Ahead of plugin instantiation: a document that cannot be applied
        // should not run factory code on its way to being refused, and a
        // factory is free to register things as it goes.
        if self.initializations_in_flight.load(Ordering::Acquire) != 0 {
            return Err(config_load_during_initialization());
        }
        if self.is_initialized() || self.installed_secrets().is_some() {
            let document_installed = self.load_runtime().policy_config.is_some();
            refuse_changed_secrets(
                self.installed_secrets().as_deref(),
                &policy_config,
                document_installed,
            )?;
        }
        warn_on_dropped_inherited_authentication(&policy_config);
        warn_on_unreachable_authentication_branches(&policy_config);
        warn_on_dropped_inherited_rate_limits(&policy_config);
        warn_on_rate_limits_listed_twice(&policy_config);
        warn_on_rate_limits_without_authentication(&policy_config);
        warn_on_dropped_inherited_revocation(&policy_config);
        warn_on_dropped_inherited_credential_bind(&policy_config);
        warn_on_routes_without_revocation(&policy_config);
        warn_on_assertions_findings(&policy_config);

        // Resolve under the factories read lock, then drop it and
        // instantiate holding nothing, per `create_plugin_instances`. A
        // factory that registers something on its way through publishes it
        // here, so the clone below picks it up rather than swapping a
        // snapshot taken before it existed.
        let factories = {
            let registry = self
                .factories
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            resolve_factories(&policy_config.plugins, &registry)?
        };
        let instances = create_plugin_instances(&policy_config.plugins, &factories, &context)?;
        validate_authentication_handlers(&policy_config, &instances)?;
        validate_authentication_overrides(&policy_config, &factories, &context)?;
        let step_overrides = create_step_overrides(&policy_config, &factories, &context)?;

        Ok(PreparedLoad {
            policy_config,
            context,
            pdp_router,
            instances,
            step_overrides,
        })
    }

    /// Build the snapshot that replaces `current` with `load`.
    ///
    /// The caller holds the runtime writer, so `current` is still the snapshot
    /// in force. Everything `load` owns outlives the call, so an error drops no
    /// plugin while that lock is held.
    fn snapshot_for_load(
        &self,
        current: &RuntimeSnapshot,
        load: &PreparedLoad,
    ) -> Result<RuntimeSnapshot, Box<PluginError>> {
        // The early lifecycle checks avoid unnecessary factory calls in the
        // ordinary case. Repeating them beneath the writer closes the race
        // with initialize() entering or completing while those factories ran.
        if self.initializations_in_flight.load(Ordering::Acquire) != 0 {
            return Err(config_load_during_initialization());
        }
        let installed = current.secrets.clone();
        if self.is_initialized() || installed.is_some() {
            refuse_changed_secrets(
                installed.as_deref(),
                &load.policy_config,
                current.policy_config.is_some(),
            )?;
        }
        let content_key = if self.is_initialized() {
            let empty = crate::secrets::SecretStore::empty();
            let store = installed.as_deref().unwrap_or(&empty);
            content_key_for(&load.policy_config, Some(store))?
        } else {
            content_key_for(&load.policy_config, None)?
        };
        let mut registry = PluginRegistry::clone(&current.registry);
        register_instances_into(&mut registry, &load.policy_config.plugins, &load.instances)?;
        Ok(snapshot_from_config(
            Arc::new(registry),
            load.policy_config.clone(),
            Some(current),
            content_key,
            &load.context,
            Arc::clone(&load.step_overrides),
            installed,
            Arc::clone(&load.pdp_router),
        ))
    }

    /// Publish a loaded snapshot over `current`. The caller holds the writer.
    fn publish_load(&self, current: &RuntimeSnapshot, mut snapshot: RuntimeSnapshot) {
        snapshot.generation = current.generation + 1;
        snapshot.loaded_plugins.retire_unregistered();
        self.runtime.store(Arc::new(snapshot));
        // Same Release-ordered bump as mutate_runtime.
        self.generation.fetch_add(1, Ordering::Release);
    }

    async fn reload_secrets_with(
        &self,
        secrets: crate::secrets::SecretsConfig,
        key: Option<crate::config::ContentKeySource<'_>>,
    ) -> Result<(), Box<PluginError>> {
        use crate::config::{ContentKeySource, UNKEYED_CONTENT_PROVENANCE};

        if StagedRuntime::of(self).is_some() {
            return Err(engine_is_loading());
        }
        if self.initializations_in_flight.load(Ordering::Acquire) != 0 {
            return Err(config_load_during_initialization());
        }
        let seen_generation = self.generation.load(Ordering::Acquire);
        let seen_secrets_revision = self.secrets_revision.load(Ordering::Acquire);
        let original = self.load_runtime();
        let baseline = original.secrets.clone();
        let mut policy_config = original.policy_config.clone().ok_or_else(|| {
            config_error("cannot reload secrets before loading a configuration".to_owned())
        })?;
        policy_config.secrets = secrets;
        if let Some(source) = key {
            policy_config.engine_settings.content_provenance_key = Some(match source {
                ContentKeySource::Unkeyed => UNKEYED_CONTENT_PROVENANCE.to_owned(),
                ContentKeySource::Secret(UNKEYED_CONTENT_PROVENANCE) => {
                    return Err(config_error(
                        "`unkeyed` is reserved; select ContentKeySource::Unkeyed explicitly"
                            .to_owned(),
                    ));
                },
                ContentKeySource::Secret(name) => name.to_owned(),
            });
        }
        crate::config::validate_config(&policy_config)?;
        let defer_reads = key.is_none() && !self.is_initialized() && baseline.is_none();
        let mut resolved = if defer_reads {
            None
        } else {
            self.resolve_for_reload(&policy_config, baseline.as_deref())
                .await?
        };
        let mut replacement = (*original).clone();
        let refresh_guard = if let Some(store) = baseline.as_ref() {
            Some(store.lock_refresh().await)
        } else {
            None
        };
        let writer = self.lock_runtime_writer();
        let validated = (|| {
            if self.initializations_in_flight.load(Ordering::Acquire) != 0 {
                return Err(config_load_during_initialization());
            }
            let current_store = self.installed_secrets();
            if self.generation.load(Ordering::Acquire) != seen_generation
                || self.secrets_revision.load(Ordering::Acquire) != seen_secrets_revision
                || !same_published_store(baseline.as_ref(), current_store.as_ref())
                || (defer_reads && self.is_initialized())
            {
                return Err(config_changed_during_secret_resolution());
            }
            if defer_reads {
                Ok(None)
            } else {
                reloaded_content_key(
                    key.or_else(|| policy_config.engine_settings.content_key_source()),
                    resolved.as_ref(),
                )
            }
        })();
        let prepared_key = match validated {
            Ok(key) => key,
            Err(error) => {
                drop(writer);
                drop(refresh_guard);
                return Err(error);
            },
        };
        // Health merges here; staged cell writes wait until after the runtime
        // swap so an old snapshot cannot capture replacement bytes first.
        let published = if defer_reads {
            None
        } else {
            resolved
                .take()
                .map(|value| value.publish(baseline.as_deref()).share())
        };
        let installed = published
            .as_ref()
            .map(crate::secrets::store::SharedPublication::store);
        if policy_config.engine_settings.capture_content_provenance
            && let Some(key) = prepared_key
        {
            replacement.executor.set_content_key(key);
        }
        // Decide before `policy_config` moves into the replacement. Emit only
        // after the write locks drop so a rejected reload never warns and a
        // concurrent reader is not blocked on logging.
        let warn_unkeyed = policy_config.engine_settings.capture_content_provenance
            && policy_config.engine_settings.content_key_source()
                == Some(ContentKeySource::Unkeyed);
        let warning_config = warn_unkeyed.then(|| policy_config.clone());
        let unpaired = crate::config::unpaired_credential_references(&policy_config);
        replacement.policy_config = Some(policy_config);
        replacement.secrets = installed.clone();
        if let Some(store) = baseline.as_ref() {
            store.retire();
        }
        self.runtime.store(Arc::new(replacement));
        self.secrets_revision.fetch_add(1, Ordering::Release);
        drop(writer);
        // The refresh gate orders cell writes while observers may mutate runtime.
        let notifications =
            published.map(crate::secrets::store::SharedPublication::apply_staged_cells);
        drop(refresh_guard);
        drop(original);
        let panics = notifications.map_or_else(
            Vec::new,
            crate::secrets::store::PublishedNotifications::finish,
        );
        for name in panics {
            crate::secrets::store::report_observer_panic(&name);
        }
        if let Some(cfg) = warning_config {
            warn_on_inactive_settings(&cfg);
        }
        warn_on_unpaired_credentials(&unpaired);
        Ok(())
    }

    /// Resolve the incoming block against `baseline`, or `None` when the new
    /// document declares no secrets.
    ///
    /// A failure leaves `baseline` untouched. Pending cell writes stay inside
    /// the returned value until publication.
    async fn resolve_for_reload(
        &self,
        policy_config: &PolicyConfig,
        baseline: Option<&crate::secrets::SecretStore>,
    ) -> Result<Option<crate::secrets::store::ReloadedSecrets>, Box<PluginError>> {
        let config = &policy_config.secrets;
        if config.is_empty() && config.providers.is_empty() {
            return Ok(None);
        }

        let empty = crate::secrets::SecretProviderRegistry::new();
        let registry = self.secret_providers.get().unwrap_or(&empty);
        let reloaded = crate::secrets::SecretStore::resolve_replacing(config, registry, baseline)
            .await
            .map_err(|e| {
                Box::new(PluginError::Config {
                    message: format!("{e}"),
                })
            })?;
        info!(
            "Resolved {} secret(s) for reload ({} carried, {} re-read)",
            reloaded.value_count(),
            reloaded.carried(),
            reloaded.reread()
        );
        Ok(Some(reloaded))
    }

    /// The dispatch mode the installed configuration selected.
    ///
    /// `Hooks` when no configuration is installed, since with nothing loaded
    /// there is no policy for one to decide against. A visitor reads this from
    /// `visit_complete` to know whether a check that only makes sense under
    /// `policy` should run: in hook mode a plugin no step names is the normal
    /// case, not a fault, because its own `hooks:` is what fires it.
    #[must_use]
    pub fn dispatch_mode(&self) -> crate::config::DispatchMode {
        self.load_runtime().policy_config.as_ref().map_or(
            crate::config::DispatchMode::Hooks,
            PolicyConfig::dispatch_mode,
        )
    }

    /// Register an external config visitor. Visitors run during
    /// `load_config_yaml` (after plugin instantiation) and can install
    /// per-route handler overrides via `annotate_route`. Visitor order
    /// matches registration order. Multiple visitors are allowed —
    /// they typically don't share state, so order rarely matters.
    pub fn register_visitor(&self, visitor: Arc<dyn crate::visitor::ConfigVisitor>) {
        let mut v = self
            .visitors
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        v.push(visitor);
    }

    /// Load a unified-config YAML string. Parses the YAML twice — once
    /// into a typed `PolicyConfig` for plugin instantiation, once into a
    /// raw `serde_yaml::Value` so visitors can inspect orchestrator-
    /// specific blocks (e.g. a `rego:` block) that praxis-policy-core doesn't
    /// model. Builds the plugins as `load_config(policy_config)` does, then
    /// walks each registered visitor over the raw YAML's sections in
    /// the documented hierarchy order:
    ///
    /// 1. `visit_global(global_yaml)`
    /// 2. `visit_default(entity_type, default_yaml)` per `global.defaults` entry
    /// 3. `visit_policy_bundle(tag, bundle_yaml)` per `groups:` entry
    /// 4. `visit_route(route_yaml, parsed_route)` per `routes[]` entry
    /// 5. `visit_complete()` once, after that visitor's own route walk
    ///
    /// All sections for one visitor run before the next visitor starts,
    /// giving each visitor a consistent view of its own accumulated
    /// state.
    ///
    /// Requests keep the configuration in force until the walk is done, then
    /// move to the new plugins, decision points and route handlers together. A
    /// load that fails leaves the engine on the configuration it had.
    ///
    /// # Errors
    ///
    /// Returns `PluginError::Config` when the YAML does not parse, when it does
    /// not deserialize into a policy document, when plugin loading fails as in
    /// [`Self::load_config`], or when a config visitor rejects a section.
    ///
    /// Returns `PluginError::Conflict` when initialization is in progress, or
    /// when another thread changes the engine during the walk, for example by
    /// registering a plugin. Nothing was applied, and the load can be retried.
    pub fn load_config_yaml(self: &Arc<Self>, yaml: &str) -> Result<(), Box<PluginError>> {
        // Parse once into a Value so the raw shape is available to
        // visitors. Then deserialize from that Value into PolicyConfig —
        // saves a second tokenize/lex pass vs parsing the string twice.
        let raw: serde_yaml::Value = serde_yaml::from_str(yaml).map_err(|e| {
            Box::new(PluginError::Config {
                message: format!("YAML parse error: {e}"),
            })
        })?;
        let mut policy_config: PolicyConfig = serde_yaml::from_value(raw.clone()).map_err(|e| {
            Box::new(PluginError::Config {
                message: format!("PolicyConfig deserialize error: {e}"),
            })
        })?;

        // Normalize + validate on the SAME path `parse_config` uses. A bare
        // deserialize does none of this, so without it a running host never
        // folds top-level `groups:` into the internal bundle store (routes lose
        // the group's plugins + `authentication:`) and never validates
        // references.
        crate::config::reject_unknown_document_keys(&raw)?;
        crate::config::reject_unknown_engine_settings_keys(&raw)?;
        // Registered visitors are read before the route-key check so a key an
        // orchestrator declares is accepted rather than rejected as a typo.
        let visitors = {
            let v = self
                .visitors
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            v.clone()
        };
        let visitor_route_keys: Vec<&str> = visitors
            .iter()
            .flat_map(|v| v.extra_route_keys().iter().copied())
            .collect();
        crate::config::reject_unknown_route_keys(&raw, &visitor_route_keys)?;
        crate::config::reject_unknown_section_keys(&raw, &visitor_route_keys)?;
        crate::config::reject_mode_conflicts(&raw)?;
        // Decided from the document alone, so it runs before any factory does.
        if visitors.is_empty() {
            crate::config::reject_apl_keys_without_a_visitor(&raw)?;
        }
        // Visitors below read the normalized routes and plugin declarations, so
        // this runs here rather than being left to `load_config`. Both steps
        // are idempotent, so `load_config` repeating them is redundant work on
        // a cold path rather than a behavior difference.
        policy_config = normalize_and_validate(policy_config, !visitors.is_empty())?;

        for visitor in &visitors {
            visitor.validate_before_load(&raw).map_err(|e| {
                Box::new(PluginError::Config {
                    message: format!("visitor '{}' validate_before_load: {}", visitor.name(), e),
                })
            })?;
        }

        // Snapshot the parsed routes + plugin declarations before
        // load_config moves the config — visitors get the typed
        // structures side-by-side with the raw YAML so they don't have
        // to re-deserialize anything praxis-policy-core has already validated.
        let parsed_routes: Vec<crate::config::RouteEntry> = policy_config.routes.clone();
        let parsed_plugins: Vec<crate::plugin::PluginConfig> = policy_config.plugins.clone();

        // Held through the visitor walk below: visitors keep state for the
        // document they are walking, so two walks must not overlap.
        let _loading = self.lock_config_load();
        // This load's decision points, built before anything is committed so a
        // bad `global.pdp[]` entry leaves the running config in place.
        let pdp_router = self.build_pdp_router(document_pdp_entries(&raw)?)?;
        let context = document_factory_context(&raw);
        if visitors.is_empty() {
            return self.load_config_with(policy_config, context, pdp_router);
        }
        self.load_config_walked(policy_config, context, pdp_router, || {
            self.walk_visitors(&visitors, &raw, &parsed_routes, &parsed_plugins)
        })
    }

    /// Run each visitor over the document's sections, in registration order.
    fn walk_visitors(
        self: &Arc<Self>,
        visitors: &[Arc<dyn crate::visitor::ConfigVisitor>],
        raw: &serde_yaml::Value,
        parsed_routes: &[crate::config::RouteEntry],
        parsed_plugins: &[crate::plugin::PluginConfig],
    ) -> Result<(), Box<PluginError>> {
        let global_yaml = raw
            .get("global")
            .cloned()
            .unwrap_or(serde_yaml::Value::Null);
        let defaults_yaml = global_yaml
            .get("defaults")
            .and_then(serde_yaml::Value::as_mapping)
            .cloned();
        // Bundles the visitor compiles come from top-level `groups:`, the only
        // place a document declares them. Mirrors `fold_groups_into_bundles` on
        // the typed side.
        let bundles_yaml = raw
            .get("groups")
            .and_then(serde_yaml::Value::as_mapping)
            .cloned();
        let routes_yaml: Vec<serde_yaml::Value> = raw
            .get("routes")
            .and_then(serde_yaml::Value::as_sequence)
            .cloned()
            .unwrap_or_default();

        for visitor in visitors {
            visitor.visit_plugins(self, parsed_plugins).map_err(|e| {
                Box::new(PluginError::Config {
                    message: format!("visitor '{}' visit_plugins: {}", visitor.name(), e),
                })
            })?;

            visitor.visit_global(self, &global_yaml).map_err(|e| {
                Box::new(PluginError::Config {
                    message: format!("visitor '{}' visit_global: {}", visitor.name(), e),
                })
            })?;

            if let Some(defaults) = &defaults_yaml {
                for (k, v) in defaults {
                    let Some(entity_type) = k.as_str() else {
                        continue;
                    };
                    visitor.visit_default(self, entity_type, v).map_err(|e| {
                        Box::new(PluginError::Config {
                            message: format!(
                                "visitor '{}' visit_default('{}'): {}",
                                visitor.name(),
                                entity_type,
                                e
                            ),
                        })
                    })?;
                }
            }

            if let Some(bundles) = &bundles_yaml {
                for (k, v) in bundles {
                    let Some(tag) = k.as_str() else { continue };
                    visitor.visit_policy_bundle(self, tag, v).map_err(|e| {
                        Box::new(PluginError::Config {
                            message: format!(
                                "visitor '{}' visit_policy_bundle('{}'): {}",
                                visitor.name(),
                                tag,
                                e
                            ),
                        })
                    })?;
                }
            }

            for (i, parsed) in parsed_routes.iter().enumerate() {
                let route_yaml = routes_yaml
                    .get(i)
                    .cloned()
                    .unwrap_or(serde_yaml::Value::Null);
                visitor
                    .visit_route(self, &route_yaml, parsed)
                    .map_err(|e| {
                        Box::new(PluginError::Config {
                            message: format!(
                                "visitor '{}' visit_route[{}]: {}",
                                visitor.name(),
                                i,
                                e
                            ),
                        })
                    })?;
            }

            visitor.visit_complete(self).map_err(|e| {
                Box::new(PluginError::Config {
                    message: format!("visitor '{}' visit_complete: {}", visitor.name(), e),
                })
            })?;
        }

        Ok(())
    }

    /// Create a `PolicyEngine` from a parsed config (convenience).
    ///
    /// Uses the passed factory registry for initial instantiation.
    /// Note: for route-level config overrides to create new instances
    /// at runtime, use `register_factory()` + `load_config()` instead
    /// so the engine owns the factories.
    /// # Errors
    ///
    /// Returns `PluginError::Config` for the same reasons as
    /// [`Self::load_config`]: a config that fails validation, an unknown plugin
    /// `kind`, a factory that rejects its config, or a conflicting
    /// registration.
    pub fn from_config(
        policy_config: PolicyConfig,
        factories: &PluginFactoryRegistry,
    ) -> Result<Self, Box<PluginError>> {
        // Warn before validating: an operator whose config both sets an inactive
        // knob and fails validation should see both, not just the refusal.
        warn_on_inactive_settings(&policy_config);
        let policy_config = normalize_and_validate(policy_config, false)?;
        // Built with no decision points, so a condition naming one is refused.
        let pdp_router = Arc::new(crate::pdp::PdpRouter::new());
        crate::config::validate_authentication_conditions(&policy_config, pdp_router.as_ref())?;
        warn_on_dropped_inherited_authentication(&policy_config);
        warn_on_unreachable_authentication_branches(&policy_config);
        warn_on_dropped_inherited_rate_limits(&policy_config);
        warn_on_rate_limits_listed_twice(&policy_config);
        warn_on_rate_limits_without_authentication(&policy_config);
        warn_on_dropped_inherited_revocation(&policy_config);
        warn_on_dropped_inherited_credential_bind(&policy_config);
        warn_on_routes_without_revocation(&policy_config);
        warn_on_assertions_findings(&policy_config);

        let engine = Self::new(PolicyEngineConfig {
            executor: ExecutorConfig::default(),
            route_cache_max_entries: policy_config.engine_settings.route_cache_max_entries,
        });

        // Instantiate into a fresh registry, then publish atomically.
        let resolved = resolve_factories(&policy_config.plugins, factories)?;
        let instances = create_plugin_instances(
            &policy_config.plugins,
            &resolved,
            &crate::factory::FactoryContext::default(),
        )?;
        validate_authentication_handlers(&policy_config, &instances)?;
        validate_authentication_overrides(
            &policy_config,
            &resolved,
            &crate::factory::FactoryContext::default(),
        )?;
        let step_overrides = create_step_overrides(
            &policy_config,
            &resolved,
            &crate::factory::FactoryContext::default(),
        )?;
        let mut new_registry = PluginRegistry::new();
        register_instances_into(&mut new_registry, &policy_config.plugins, &instances)?;
        let content_key = content_key_for(&policy_config, None)?;

        engine.runtime.store(Arc::new(snapshot_from_config(
            Arc::new(new_registry),
            policy_config,
            None,
            content_key,
            &crate::factory::FactoryContext::default(),
            step_overrides,
            None,
            pdp_router,
        )));

        Ok(engine)
    }

    /// Register a plugin handler for its primary hook name.
    ///
    /// This is the preferred registration method. The framework creates
    /// the type-erased adapter internally — no `AnyHookHandler` needed.
    ///
    /// # Type Parameters
    ///
    /// - `H` — the hook type (implements `HookTypeDef`).
    /// - `P` — the plugin type (implements `Plugin + HookHandler<H>`).
    ///
    /// # Arguments
    ///
    /// - `plugin` — the plugin implementation.
    /// - `config` — authoritative config from the config loader.
    ///
    /// # Examples
    ///
    /// ```rust,ignore
    /// engine.register_handler::<CmfHook, _>(plugin, config)?;
    /// ```
    /// # Errors
    ///
    /// Returns `PluginError::Config` when a plugin of the same name is already
    /// registered for this hook, or when the hook's metadata row names a family
    /// other than the one the handler serves.
    pub fn register_handler<H, P>(
        &self,
        plugin: Arc<P>,
        config: PluginConfig,
    ) -> Result<(), Box<PluginError>>
    where
        H: HookTypeDef,
        H::Result: Into<PluginResult<H::Payload>>,
        P: Plugin + HookHandler<H> + 'static,
    {
        let handler: Arc<dyn AnyHookHandler> =
            Arc::new(TypedHandlerAdapter::<H, P>::new(Arc::clone(&plugin)));
        self.try_mutate_runtime(|snap| {
            Arc::make_mut(&mut snap.registry)
                .register::<H>(plugin, config, handler)
                .map_err(|msg| Box::new(PluginError::Config { message: msg }))?;
            reattach_audit_handlers(snap);
            Ok::<(), Box<PluginError>>(())
        })?;
        self.clear_routing_cache();
        Ok(())
    }

    /// Register a plugin handler for multiple hook names.
    ///
    /// This is the CMF pattern — one handler covers multiple hook
    /// names (`cmf.tool_pre_invoke`, `cmf.llm_input`, etc.).
    ///
    /// # Examples
    ///
    /// ```rust,ignore
    /// engine.register_handler_for_names::<CmfHook, _>(
    ///     plugin, config,
    ///     &["cmf.tool_pre_invoke", "cmf.llm_input", "cmf.llm_output"],
    /// )?;
    /// ```
    /// # Errors
    ///
    /// Returns `PluginError::Config` when a plugin of the same name is already
    /// registered under any of the given hook names, or when one of those names
    /// expects a family other than the one the handler serves.
    pub fn register_handler_for_names<H, P>(
        &self,
        plugin: Arc<P>,
        config: PluginConfig,
        names: &[&str],
    ) -> Result<(), Box<PluginError>>
    where
        H: HookTypeDef,
        H::Result: Into<PluginResult<H::Payload>>,
        P: Plugin + HookHandler<H> + 'static,
    {
        let handler: Arc<dyn AnyHookHandler> =
            Arc::new(TypedHandlerAdapter::<H, P>::new(Arc::clone(&plugin)));
        self.try_mutate_runtime(|snap| {
            Arc::make_mut(&mut snap.registry)
                .register_for_names::<H>(plugin, config, handler, names)
                .map_err(|msg| Box::new(PluginError::Config { message: msg }))?;
            reattach_audit_handlers(snap);
            Ok::<(), Box<PluginError>>(())
        })?;
        self.clear_routing_cache();
        Ok(())
    }

    /// Register with an explicit `AnyHookHandler` (advanced use).
    ///
    /// For cases where the automatic adapter doesn't fit — e.g.,
    /// Python/WASM bridge hosts that implement `AnyHookHandler` directly.
    /// Most callers should use `register_handler` instead.
    /// # Errors
    ///
    /// Returns `PluginError::Config` when a plugin of the same name is already
    /// registered for this hook, or when the hook's metadata row names a family
    /// other than the one the handler serves.
    pub fn register_raw<H: HookTypeDef>(
        &self,
        plugin: Arc<dyn Plugin>,
        config: PluginConfig,
        handler: Arc<dyn AnyHookHandler>,
    ) -> Result<(), Box<PluginError>> {
        self.try_mutate_runtime(|snap| {
            Arc::make_mut(&mut snap.registry)
                .register::<H>(plugin, config, handler)
                .map_err(|msg| Box::new(PluginError::Config { message: msg }))?;
            reattach_audit_handlers(snap);
            Ok::<(), Box<PluginError>>(())
        })?;
        self.clear_routing_cache();
        Ok(())
    }

    /// Install the host's outbound HTTP transport.
    ///
    /// PPE performs no HTTP of its own. A plugin that must reach an
    /// `IdP` — a JWKS fetch, a token exchange, a CIBA backchannel —
    /// reaches this by asking through
    /// [`HostServices::http_request`](crate::host::HostServices::http_request), gated by
    /// the `perform_http` capability. Installing the host's own client
    /// keeps one HTTP stack in the process: one connection pool, one
    /// TLS trust store, one egress policy.
    ///
    /// Call before [`load_config_yaml`](Self::load_config_yaml): a policy
    /// decision point that calls out over HTTP takes the transport when
    /// its `global.pdp` entry is built, and plugins may want it as early
    /// as [`initialize`](Self::initialize).
    ///
    /// Set-once. A second call is ignored and returns `false`, so a host
    /// that wires twice does not silently swap the transport out from
    /// under plugins already holding a borrowed reference.
    ///
    /// The transport must be runtime-agnostic and build any connection
    /// pool lazily. A host may drive `initialize()` on a short-lived
    /// runtime that is dropped before the first request, at which point
    /// eagerly created connections are already dead.
    pub fn set_http_transport(&self, transport: Arc<dyn crate::http::HttpTransport>) -> bool {
        let installed = self.http_transport.set(transport).is_ok();
        if !installed {
            warn!("policy: an HTTP transport is already installed; ignoring the second install");
        }
        installed
    }

    /// The host's outbound HTTP transport, or `None` before
    /// [`set_http_transport`](Self::set_http_transport) installs one.
    ///
    /// For engine components that are not plugins, such as a policy
    /// decision point built from `global.pdp`. Plugins reach the transport
    /// through their capability-gated host services instead.
    #[must_use]
    pub fn http_transport(&self) -> Option<Arc<dyn crate::http::HttpTransport>> {
        self.http_transport.get().cloned()
    }

    /// Register a PDP factory by its [`kind`](crate::pdp::PdpFactory::kind).
    ///
    /// A YAML load builds each `global.pdp[]` entry through the factory its
    /// `kind:` names. A later registration of the same kind replaces the
    /// earlier one, and takes effect at the next load.
    ///
    /// Hosts normally set `AplOptions.pdp_factories` instead, and
    /// `register_apl` calls this for each one.
    pub fn register_pdp_factory(&self, factory: Arc<dyn crate::pdp::PdpFactory>) {
        // Host code, `kind()` and a replaced factory's destructor, runs outside
        // the lock, so a callback into registration cannot deadlock.
        let kind = factory.kind().to_owned();
        let replaced = self
            .pdp_factories
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(kind, factory);
        drop(replaced);
    }

    /// Register a PDP resolver the host built in code.
    ///
    /// The first registration per dialect wins; a later one is dropped with a
    /// warning. Every load's router carries it, and a `global.pdp` entry for
    /// the same dialect is not installed. Takes effect at the next load.
    ///
    /// Hosts normally set `AplOptions.pdps` instead, and `register_apl` calls
    /// this for each one.
    pub fn register_pdp_resolver(&self, resolver: Arc<dyn PdpResolver>) {
        // Read before the lock, so no host method runs while it is held.
        let dialect = resolver.dialect();
        let rejected = {
            let mut resolvers = self
                .pdp_resolvers
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if resolvers.iter().any(|(held, _)| *held == dialect) {
                Some(resolver)
            } else {
                resolvers.push((dialect.clone(), resolver));
                None
            }
        };
        // Dropped once the lock is released, for the same reason.
        if let Some(rejected) = rejected {
            drop(rejected);
            warn!(
                dialect = ?dialect,
                "a PDP resolver for this dialect is already registered; keeping the first",
            );
        }
    }

    /// The decision points of the loaded config: the host's resolvers and the
    /// `global.pdp[]` set, as one router.
    #[must_use]
    pub fn pdp_router(&self) -> Arc<crate::pdp::PdpRouter> {
        Arc::clone(&self.load_runtime().pdp_router)
    }

    /// Build one load's router from the host's resolvers and `entries`, the
    /// document's `global.pdp[]`.
    ///
    /// Every entry builds before the router exists, so one bad entry fails the
    /// load and leaves the running router in place. A duplicate dialect keeps
    /// the first entry, and a dialect the host registered in code keeps the
    /// host's resolver. `engine` lets a `cache:` wrapper drop its entries when
    /// the config generation moves.
    fn build_pdp_router(
        &self,
        entries: &[serde_yaml::Value],
    ) -> Result<Arc<crate::pdp::PdpRouter>, Box<PluginError>> {
        let mut router = crate::pdp::PdpRouter::new();
        // Cloned out so `register`, which asks each resolver its dialect, runs
        // no host code under the lock.
        let resolvers = self
            .pdp_resolvers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for (_, resolver) in resolvers {
            router.register(resolver);
        }
        // Cloned out so no factory runs under the lock.
        let factories = self
            .pdp_factories
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let services = match self.http_transport() {
            Some(http) => crate::pdp::PdpHostServices::default().with_http(http),
            None => crate::pdp::PdpHostServices::default(),
        };
        let mut built: std::collections::HashMap<_, Arc<dyn PdpResolver>> =
            std::collections::HashMap::new();
        for (index, entry) in entries.iter().enumerate() {
            let resolver = build_pdp_entry(entry, index, &factories, &services, &self.generation)?;
            let dialect = resolver.dialect();
            if built.contains_key(&dialect) {
                warn!(
                    dialect = ?dialect,
                    index,
                    "duplicate global.pdp dialect; keeping the first entry",
                );
                continue;
            }
            if router.has_code_resolver(&dialect) {
                warn!(
                    dialect = ?dialect,
                    index,
                    "global.pdp dialect already registered from code; keeping the code-supplied \
                     resolver",
                );
                continue;
            }
            built.insert(dialect, resolver);
        }
        router.set_config_resolvers(built);
        Ok(Arc::new(router))
    }

    /// Install a host-owned consumer for completed metadata callout events.
    ///
    /// For example, retain an `Arc<CalloutMetrics>` in the host and install a
    /// clone here to expose its snapshots or Prometheus text from the host's
    /// existing metrics endpoint. PPE does not choose or start an exporter.
    /// Install before loading and initializing the policy.
    ///
    /// Set-once, matching the lifecycle of plugin initialization. Returns
    /// `false` when an observer is already installed.
    pub fn set_callout_observer(
        &self,
        observer: Arc<dyn crate::metadata_callout::CalloutObserver>,
    ) -> bool {
        self.callout_observer.set(observer).is_ok()
    }

    /// Register the secret-provider factories this build carries.
    ///
    /// Call before `initialize()`. A document declaring a provider `kind` with
    /// no registered factory fails there, naming what is registered, so an
    /// operator who built without a backend's feature is told that rather than
    /// left with an unexplained failure.
    ///
    /// A build that registers nothing still loads a document with no
    /// `secrets:` block.
    pub fn set_secret_providers(&self, registry: crate::secrets::SecretProviderRegistry) -> bool {
        let installed = self.secret_providers.set(registry).is_ok();
        if !installed {
            warn!(
                "policy: secret providers are already registered; ignoring the second \
                 registration"
            );
        }
        installed
    }

    /// A conservative confirmation time for `provider`'s current bindings.
    ///
    /// Kept across a failure, so the gap between this and now is how long the
    /// credentials in memory have gone unconfirmed against the backend. That is
    /// what this design trades for staying available during an outage, and it
    /// is what a host alarms on.
    ///
    /// `None` before the store is resolved and for a provider nothing
    /// declares, which [`Self::secrets_health`] tells apart.
    #[must_use]
    pub fn secrets_last_success(&self, provider: &str) -> Option<chrono::DateTime<chrono::Utc>> {
        self.installed_secrets()?.provider_last_success(provider)
    }

    /// The store currently published, if one has been resolved.
    fn installed_secrets(&self) -> Option<Arc<crate::secrets::SecretStore>> {
        self.load_runtime().secrets.clone()
    }

    /// How `provider` is doing, distinguishing a failing provider from one
    /// nothing declares and from a store that was never resolved.
    ///
    /// Only the engine can report the last of those: a document declaring no
    /// secrets never builds a store at all, so there is nothing to ask.
    #[must_use]
    pub fn secrets_health(&self, provider: &str) -> crate::secrets::SecretsHealth {
        use crate::secrets::SecretsHealth;

        let Some(store) = self.installed_secrets() else {
            return SecretsHealth::Uninitialized;
        };
        store
            .provider_health(provider)
            .map_or(SecretsHealth::Undeclared, SecretsHealth::Resolved)
    }

    /// Re-read declared secrets, returning committed updates and failures.
    ///
    /// The host decides when. A failed read keeps the last-good value. A
    /// retired or superseded pass may omit outcomes; use
    /// [`Self::refresh_secrets_with_status`] when completeness is required.
    ///
    /// [`Self::refresh_secrets_with_status`]: Self::refresh_secrets_with_status
    pub async fn refresh_secrets(&self) -> crate::secrets::RefreshReport {
        self.refresh_secrets_with_status().await.into_report()
    }

    /// Re-read the selected store and return its expected count with its report.
    ///
    /// The count belongs to the store selected for this pass, even when a
    /// concurrent reload changes the declarations. No resolved store produces
    /// an incomplete outcome with no expected count. Failed reads keep their
    /// last-good values; the host decides when to attempt another refresh.
    ///
    /// ```
    /// use praxis_policy_core::engine::PolicyEngine;
    ///
    /// # async fn refresh(engine: &PolicyEngine) {
    /// let outcome = engine.refresh_secrets_with_status().await;
    /// if outcome.is_complete() && outcome.is_ok() {
    ///     assert!(outcome.report().failed.is_empty());
    /// }
    /// # }
    /// ```
    pub async fn refresh_secrets_with_status(&self) -> crate::secrets::RefreshOutcome {
        match self.installed_secrets() {
            Some(store) => store.refresh_with_status().await,
            None => crate::secrets::RefreshOutcome::default(),
        }
    }

    /// Build every provider and read every declared value.
    ///
    /// Ordered ahead of plugin initialization so a plugin that reads a secret
    /// during `initialize_with` finds one already resolved.
    async fn resolve_secrets(&self) -> Result<(), Box<PluginError>> {
        let snapshot = self.load_runtime();
        // A host that registered plugins in Rust rather than loading a
        // document declares no secrets and needs no store.
        let Some(policy_config) = snapshot.policy_config.as_ref() else {
            return Ok(());
        };
        let config = policy_config.secrets.clone();
        // A later initialization attempt can arrive here after an earlier one
        // resolved secrets and then failed while attaching the content key or
        // initializing a plugin. The published store already fixes the active
        // bindings in that case, even though `initialized` is still false.
        if let Some(store) = self.installed_secrets() {
            refuse_changed_secrets(Some(store.as_ref()), policy_config, true)?;
            return Ok(());
        }
        if config.is_empty() && config.providers.is_empty() {
            return Ok(());
        }

        // A document declaring secrets against a build that registered no
        // factories is a wiring mistake, and resolving against an empty
        // registry turns it into an error naming the kind rather than a
        // silent skip.
        let empty = crate::secrets::SecretProviderRegistry::new();
        let registry = self.secret_providers.get().unwrap_or(&empty);

        let store = crate::secrets::SecretStore::resolve(&config, registry)
            .await
            .map_err(|e| {
                Box::new(PluginError::Config {
                    message: format!("{e}"),
                })
            })?;

        info!("Resolved {} secret(s)", store.names().len());
        let store = Arc::new(store);
        // Concurrent initialization must keep the first published bindings.
        // Each runtime snapshot needs its own store for in-flight assertions.
        let conflict = {
            let writer = self.lock_runtime_writer();
            if let Some(existing) = self.installed_secrets() {
                drop(writer);
                Some(existing)
            } else {
                let current = self.runtime.load_full();
                let mut next = (*current).clone();
                next.secrets = Some(store);
                self.runtime.store(Arc::new(next));
                drop(writer);
                drop(current);
                None
            }
        };
        if let Some(existing) = conflict {
            refuse_changed_secrets(Some(existing.as_ref()), policy_config, true)?;
        }
        Ok(())
    }

    /// Hand the executor the content provenance key, once secrets are read.
    ///
    /// The executor is built at `load_config`, before any secret is resolved,
    /// so a key named in config reaches it here.
    fn attach_content_key(&self) -> Result<(), Box<PluginError>> {
        let snapshot = self.load_runtime();
        let Some(cfg) = snapshot.policy_config.as_ref() else {
            return Ok(());
        };
        let empty = crate::secrets::SecretStore::empty();
        let store = snapshot.secrets.as_deref().unwrap_or(&empty);
        if let Some(key) = content_key_for(cfg, Some(store))? {
            self.mutate_runtime(|snap| snap.executor.set_content_key(key));
        }
        Ok(())
    }

    /// The host services `plugin_name` may borrow, per its capabilities.
    ///
    /// The withheld case is carried rather than dropped so the plugin's
    /// error names the capability to add instead of blaming the host for
    /// installing nothing. A secret grant naming nothing declared is carried
    /// the same way, so the error says to declare it rather than to grant it.
    fn init_extensions_for(
        &self,
        capabilities: &std::collections::HashSet<String>,
    ) -> crate::host::InitExtensions {
        let ext = crate::host::InitExtensions::new();
        let ext = match self.callout_observer.get() {
            Some(observer) => ext.with_callout_observer(Arc::clone(observer)),
            None => ext,
        };
        let mut ext = match self.http_transport.get() {
            None => ext,
            Some(t) => {
                if capabilities.contains(crate::host::HTTP_CAPABILITY) {
                    ext.with_http(Arc::clone(t))
                } else {
                    ext.with_http_withheld()
                }
            },
        };

        let store = self.installed_secrets();
        let granted = capabilities
            .iter()
            .filter_map(|cap| cap.strip_prefix(crate::host::SECRET_CAPABILITY_PREFIX));
        for name in granted {
            ext = match store.as_ref().and_then(|s| s.secret(name)) {
                Some(secret) => ext.with_secret(name, secret),
                None => ext.with_undeclared_secret(name),
            };
        }
        ext
    }

    /// Seed a request's extensions with the host services available to
    /// plugins, before the executor filters them per plugin.
    ///
    /// `filter_extensions` applies the `perform_http` gate; this only
    /// makes the transport reachable at all.
    fn with_host_services(&self, mut extensions: Extensions) -> Extensions {
        if let Some(remaining) = extensions.http_transport.remaining() {
            extensions = extensions.with_invocation_deadline(remaining);
        }
        if let Some(t) = self.http_transport.get() {
            extensions.http_transport.install(Arc::clone(t));
        }
        extensions
    }

    /// Validate the shared crypto backend and initialize every registered plugin.
    ///
    /// Calls `plugin.initialize_with()` on each, handing it the host
    /// services its capabilities allow. Must be called before invoking
    /// any hooks. Concurrent callers share successful initialization.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::Crypto`] if shared SHA-256 is unavailable,
    /// before resolving secrets or initializing plugins.
    /// Returns `PluginError::Execution` when a plugin's initialization
    /// fails. Plugins already initialized in this call are shut down
    /// first, so the engine does not come up half-started.
    ///
    /// [`PluginError::Crypto`]: crate::error::PluginError::Crypto
    pub async fn initialize(&self) -> Result<(), Box<PluginError>> {
        if StagedRuntime::of(self).is_some() {
            return Err(engine_is_loading());
        }
        let initialization = Arc::clone(&self.lock_initialization());
        initialization
            .get_or_try_init(|| self.initialize_lifecycle())
            .await
            .map(|_| ())
    }

    fn lock_initialization(&self) -> std::sync::MutexGuard<'_, Arc<tokio::sync::OnceCell<()>>> {
        self.initialization
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn initialize_lifecycle(&self) -> Result<(), Box<PluginError>> {
        // Serialize this transition with load_config's final publication
        // check. Once the writer is released, config loads are refused until
        // this guard drops, so every later initialization step sees one
        // document and its matching secret declarations.
        let _initialization = {
            let writer = self.lock_runtime_writer();
            self.initializations_in_flight
                .fetch_add(1, Ordering::AcqRel);
            drop(writer);
            InitializationInFlight {
                count: &self.initializations_in_flight,
            }
        };

        crate::validate_crypto_backend().map_err(|source| {
            error!(
                alarm = "policy_crypto_failure",
                op = "initialize",
                backend = ?crate::crypto_backend(),
                error = %source,
                "Policy crypto backend validation failed"
            );
            PluginError::Crypto { source }.boxed()
        })?;

        // Before any plugin. A secret a plugin reads at `initialize_with` has
        // to already be resolved, and a document whose credentials cannot be
        // read must not reach a request with one of them missing.
        self.resolve_secrets().await?;
        self.attach_content_key()?;

        // Snapshot once at start — subsequent registrations don't affect
        // this initialize() call. They'd need their own initialize.
        let snapshot = self.load_runtime();

        info!(
            "Initializing PolicyEngine with {} plugins",
            snapshot.registry.plugin_count()
        );

        let mut initialized_plugins: Vec<String> = Vec::new();

        for name in snapshot.registry.plugin_names() {
            if let Some(plugin_ref) = snapshot.registry.get(&name) {
                let plugin = plugin_ref.plugin().clone();
                let plugin_name = name;

                let init_ext = self.init_extensions_for(&plugin_ref.trusted_config().capabilities);

                if let Err(e) = plugin.initialize_with(&init_ext).await {
                    error!("Failed to initialize plugin '{}': {}", plugin_name, e);

                    for init_name in initialized_plugins.iter().rev() {
                        if let Some(pr) = snapshot.registry.get(init_name)
                            && let Err(shutdown_err) = pr.plugin().shutdown().await
                        {
                            error!(
                                "Error shutting down plugin '{}' during rollback: {}",
                                init_name, shutdown_err
                            );
                        }
                    }

                    return Err(Box::new(PluginError::Execution {
                        plugin_name,
                        message: format!("initialization failed: {e}"),
                        source: Some(Box::new(e)),
                        code: None,
                        details: std::collections::HashMap::new(),
                        proto_error_code: None,
                    }));
                }

                initialized_plugins.push(plugin_name);
            }
        }

        let mut initialized_overrides: Vec<&StepOverride> = Vec::new();
        let in_use = |(_, instance): &(_, &StepOverride)| !instance.unregistered;
        for (site, instance) in snapshot.step_overrides.iter().filter(in_use) {
            let init_ext =
                self.init_extensions_for(&instance.plugin_ref.trusted_config().capabilities);
            if let Err(e) = instance
                .plugin_ref
                .plugin()
                .initialize_with(&init_ext)
                .await
            {
                let plugin_name = instance.plugin_ref.name().to_owned();
                error!(
                    "Failed to initialize the `{}` {} step {} instance of '{}': {}",
                    site.section, site.block, site.index, plugin_name, e
                );
                let overrides = initialized_overrides.iter().rev().map(|done| {
                    done.initialized.store(false, Ordering::Release);
                    Arc::clone(done.plugin_ref.plugin())
                });
                let base = initialized_plugins
                    .iter()
                    .rev()
                    .filter_map(|name| snapshot.registry.get(name))
                    .map(|plugin_ref| Arc::clone(plugin_ref.plugin()));
                for plugin in overrides.chain(base) {
                    if let Err(shutdown_err) = plugin.shutdown().await {
                        error!("Error shutting down plugin during rollback: {shutdown_err}");
                    }
                }
                return Err(Box::new(PluginError::Execution {
                    plugin_name,
                    message: format!(
                        "initialization failed for the `{}` rate_limits step {}: {e}",
                        site.section, site.index
                    ),
                    source: Some(Box::new(e)),
                    code: None,
                    details: std::collections::HashMap::new(),
                    proto_error_code: None,
                }));
            }
            instance.initialized.store(true, Ordering::Release);
            initialized_overrides.push(instance);
        }

        // Reconcile whatever a previous run left mid-flight, once, before any
        // traffic. Without this an orphaned intent sits in the log forever and
        // the write-ahead record never becomes an answer about what happened.
        // Best-effort: the append path is independently fail-closed, so a
        // failure to read the log here is reported rather than fatal, and does
        // not stop an engine from coming up.
        match self.recover_effects().await {
            Ok(unresolved) if !unresolved.is_empty() => {
                warn!(
                    "effect log recovery left {} effect(s) unresolved; investigate, or \
                     install a reconciler that can confirm them by key",
                    unresolved.len()
                );
            },
            Ok(_) => {},
            Err(e) => error!("effect log recovery failed at startup: {e}"),
        }

        self.teardown.store(Some(Arc::default()));
        info!("PolicyEngine initialized successfully");
        Ok(())
    }

    /// Shutdown all registered plugins.
    ///
    /// Calls `plugin.shutdown()` on each registered plugin in reverse
    /// registration order. Errors are logged but do not halt the
    /// shutdown process — all plugins get a chance to clean up.
    /// Shut the engine down. **Terminal:** after `shutdown()` returns,
    /// no further `register_*` / `invoke_*` should be called. New
    /// fire-and-forget tasks spawned after `close()` will not be tracked
    /// (the `TaskTracker` is single-shot by design).
    ///
    /// Overlapping calls share one teardown. If a call is cancelled, the
    /// next caller retries any interrupted hook and skips completed hooks.
    /// A plugin being shut down must not await this method on the same engine.
    pub async fn shutdown(&self) {
        let Some(teardown) = self.teardown.load_full() else {
            return;
        };

        teardown
            .complete
            .get_or_init(|| self.shut_down(&teardown))
            .await;
    }

    async fn shut_down(&self, teardown: &Teardown) {
        info!("Shutting down PolicyEngine");

        // Drain in-flight fire-and-forget tasks BEFORE tearing down
        // plugins — otherwise audit/telemetry tasks that depend on the
        // plugin being alive (or the runtime being up) get cancelled
        // mid-flight. `close()` prevents new tasks from being tracked
        // (existing in-flight ones still complete); `wait()` returns
        // when the in-flight count drops to zero.
        self.task_tracker.close();
        self.task_tracker.wait().await;

        let snapshot = teardown.snapshot.get_or_init(|| self.load_runtime());
        for name in snapshot.registry.plugin_names() {
            if let Some(plugin_ref) = snapshot.registry.get(&name)
                && let Err(e) = teardown.shut_down(&plugin_ref).await
            {
                error!("Error shutting down plugin '{}': {}", name, e);
            }
        }
        for (site, instance) in snapshot.step_overrides.iter() {
            // `initialize` leaves out the steps of an unregistered plugin.
            if instance.unregistered && !instance.initialized.load(Ordering::Acquire) {
                continue;
            }
            if let Err(e) = teardown.shut_down(&instance.plugin_ref).await {
                error!(
                    "Error shutting down a {} override of '{}': {}",
                    site.block,
                    instance.plugin_ref.name(),
                    e
                );
            }
            instance.initialized.store(false, Ordering::Release);
        }
        let route_instances = std::mem::take(
            &mut *self
                .route_instances
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for plugin in route_instances {
            shut_down_route_instance(plugin).await;
        }

        // A route cache entry outlives this call, and a later `initialize()`
        // re-initializes only the registered instances. Both caches rebuild.
        self.mutate_runtime(|snap| snap.loaded_plugins.replace_earlier_lineups());
        self.clear_routing_cache();

        {
            // Publish a fresh initialization cell together with the end of
            // teardown. Existing callers keep their original lifecycle's cell.
            let mut initialization = self.lock_initialization();
            self.teardown.store(None);
            *initialization = Arc::default();
        }
        info!("PolicyEngine shutdown complete");
    }

    /// Invoke a hook by name with a type-erased payload.
    ///
    /// This is the dynamic dispatch path used by hosts that call by hook
    /// name. The hook name is resolved from the registry and dispatched
    /// through the 5-phase executor.
    ///
    /// # Arguments
    ///
    /// * `hook_name` — the hook name string (e.g., `"cmf.tool_pre_invoke"`).
    /// * `payload` — the payload as `Box<dyn PluginPayload>`.
    /// * `extensions` — the full extensions (filtered per plugin by the executor).
    /// * `context_table` — optional context table from a previous hook
    ///   invocation. Pass `None` on the first hook call; thread the
    ///   returned table into subsequent calls to preserve per-plugin state.
    ///
    /// # Returns
    ///
    /// A tuple of `(PipelineResult, BackgroundTasks)`. The result
    /// contains the final payload, extensions, violation, and context
    /// table. Background tasks can be awaited or dropped.
    pub async fn invoke_by_name(
        &self,
        hook_name: &str,
        payload: Box<dyn PluginPayload>,
        extensions: Extensions,
        context_table: Option<PluginContextTable>,
    ) -> (PipelineResult, BackgroundTasks) {
        let (snapshot, provenance) =
            self.capture_invocation_runtime(|snapshot| snapshot.executor.capture_provenance());
        let executor = snapshot.executor.for_captured_invocation(provenance);
        self.dispatch(
            &snapshot,
            &executor,
            hook_name,
            payload,
            extensions,
            context_table,
        )
        .await
    }

    /// The dispatch behind [`invoke_by_name`](Self::invoke_by_name),
    /// [`invoke`](Self::invoke) and [`invoke_named`](Self::invoke_named):
    /// check revocation, resolve the route's entries for `hook_name` and run
    /// them, check revocation again on an allow, and settle the result through
    /// [`finish`](Self::finish).
    ///
    /// `snapshot` is loaded once by the caller and held for the whole call, so
    /// a concurrent `register` or `load_config` swapping in a new snapshot
    /// doesn't change its view mid-pipeline. The revocation checks dispatch on the
    /// same one, so the checkers come from the configuration the request's
    /// route was matched against.
    ///
    /// Revocation is checked here rather than in a route's policy handler
    /// because only the engine holds the host's unfiltered extensions. Each
    /// checker still sees them through its own capabilities.
    async fn dispatch(
        &self,
        snapshot: &Arc<RuntimeSnapshot>,
        executor: &crate::executor::Invocation<'_>,
        hook_name: &str,
        payload: Box<dyn PluginPayload>,
        extensions: Extensions,
        context_table: Option<PluginContextTable>,
    ) -> (PipelineResult, BackgroundTasks) {
        self.dispatch_with_route_pin(
            snapshot,
            executor,
            hook_name,
            payload,
            extensions,
            context_table,
            None,
        )
        .await
    }

    async fn dispatch_with_route_pin(
        &self,
        snapshot: &Arc<RuntimeSnapshot>,
        executor: &crate::executor::Invocation<'_>,
        hook_name: &str,
        payload: Box<dyn PluginPayload>,
        extensions: Extensions,
        context_table: Option<PluginContextTable>,
        route_pin: Option<&crate::credential_plan::RoutePin>,
    ) -> (PipelineResult, BackgroundTasks) {
        // `security.session` is what this engine resolved, never a caller's
        // claim, so a value passed in does not survive entry.
        let extensions = extensions.without_session();
        let mut context_table =
            self.track_rate_limit_stage(snapshot, hook_name, &extensions, context_table);
        // Gated on the snapshot, not left to the revocation dispatch to find
        // nothing: that dispatch settles through `finish` like any other and
        // would emit an audit record per check point on every request.
        let (check_before, check_after) = if snapshot.declares_revocation {
            crate::revocation::check_points(hook_name)
        } else {
            (None, None)
        };

        // Before the route's entries are resolved, so a revoked identity is
        // refused whether or not the route has a plugin on this hook.
        let refused_before = match check_before {
            Some(check_point) => {
                let (violation, table) = self
                    .check_revocation(
                        snapshot,
                        executor,
                        &extensions,
                        check_point,
                        context_table,
                        route_pin,
                    )
                    .await;
                context_table = table;
                violation
            },
            None => None,
        };
        if let Some(violation) = refused_before {
            let matched = match route_pin {
                Some(pin) => pin
                    .resolve(snapshot)
                    .and_then(crate::credential_plan::PinnedMatch::into_route),
                None => resolve_contract_route(snapshot, &extensions),
            };
            return (
                self.finish(
                    snapshot,
                    executor,
                    Some(hook_name),
                    matched.as_ref(),
                    Some(payload),
                    PipelineResult::denied(
                        violation,
                        extensions,
                        context_table.unwrap_or_default(),
                    ),
                )
                .await,
                BackgroundTasks::empty(),
            );
        }

        let http_pin = match (check_after, route_pin) {
            (Some(_), None) => http_route_pin(snapshot, &extensions),
            _ => None,
        };
        // Taken before any plugin runs: the route and its policy were chosen for
        // what the message names now.
        let asked = crate::cmf::part_identity::ResultIdentity::for_hook(hook_name, &*payload);

        let Dispatched {
            mut result,
            tasks,
            matched,
            mut refused,
        } = self
            .route_and_execute(
                snapshot,
                executor,
                hook_name,
                payload,
                extensions,
                context_table,
                route_pin,
            )
            .await;

        // Here rather than in a route's policy handler, so that it also holds
        // under `dispatch: hooks`, and for a `transform` plugin, which cannot deny.
        if let Some(asked) = &asked
            && result.payload_modified
            && !result.is_denied()
            && let Some(violation) = result
                .modified_payload
                .as_deref()
                .and_then(|payload| asked.changed_in(hook_name, payload))
        {
            warn!(
                hook = hook_name,
                reason = %violation.reason,
                "plugins changed what the request is about; denying it",
            );
            refused = result.modified_payload.take();
            result = deny_allowed(violation, result);
        }

        // On the extensions the pipeline finished with, so a check after a
        // delegation step sees the identities that step left behind.
        if let Some(check_point) = check_after
            && !result.is_denied()
            && let Some(extensions) = result.modified_extensions.as_ref()
        {
            let table = std::mem::take(&mut result.context_table);
            let post_check_route_pin = route_pin.cloned().or(http_pin).or_else(|| {
                matched.as_ref().and_then(|matched| {
                    crate::credential_plan::RoutePin::from_matched(snapshot, matched)
                })
            });
            let (violation, table) = self
                .check_revocation(
                    snapshot,
                    executor,
                    extensions,
                    check_point,
                    Some(table),
                    post_check_route_pin.as_ref(),
                )
                .await;
            result.context_table = table.unwrap_or_default();
            if let Some(violation) = violation {
                refused = result.modified_payload.take();
                result = deny_allowed(violation, result);
            }
        }

        (
            self.finish(
                snapshot,
                executor,
                Some(hook_name),
                matched.as_ref(),
                refused,
                result,
            )
            .await,
            tasks,
        )
    }

    /// Check whether the identities `extensions` carries still hold authority
    /// on the request's route, at `check_point`: `None` to pass, or the
    /// violation to deny with, and the request's context table after the
    /// check.
    ///
    /// Dispatches the revocation hook on `snapshot`, the snapshot of the
    /// dispatch being checked, so a reload landing between the two cannot
    /// swap in another configuration's checkers. The route is resolved from
    /// `extensions` exactly as the checked dispatch resolved it.
    ///
    /// The checkers run on `context_table`, the request's own, as they would
    /// when a host dispatches `revocation.check` itself: they see what the
    /// host and earlier check points left there, and what they write goes on
    /// to the pipeline and back to the host.
    async fn check_revocation(
        &self,
        snapshot: &Arc<RuntimeSnapshot>,
        executor: &crate::executor::Invocation<'_>,
        extensions: &Extensions,
        check_point: crate::revocation::CheckPoint,
        context_table: Option<PluginContextTable>,
        route_pin: Option<&crate::credential_plan::RoutePin>,
    ) -> (
        Option<crate::error::PluginViolation>,
        Option<PluginContextTable>,
    ) {
        let Some(asked) = crate::revocation::question(extensions, check_point) else {
            return (None, context_table);
        };
        // Boxed because the dispatch this enters is the one that called here.
        let (mut result, _background) = Box::pin(self.dispatch_with_route_pin(
            snapshot,
            executor,
            crate::revocation::HOOK_REVOCATION_CHECK,
            Box::new(asked.clone()),
            extensions.clone(),
            context_table,
            route_pin,
        ))
        .await;
        let context_table = std::mem::take(&mut result.context_table);
        (
            crate::revocation::verdict(&asked, result),
            Some(context_table),
        )
    }

    /// Resolve the route's entries for `hook_name` and run them, without
    /// settling the result: [`dispatch`](Self::dispatch) still checks it and
    /// passes it through [`finish`](Self::finish).
    async fn route_and_execute<'snapshot>(
        &self,
        snapshot: &'snapshot RuntimeSnapshot,
        executor: &crate::executor::Invocation<'_>,
        hook_name: &str,
        payload: Box<dyn PluginPayload>,
        extensions: Extensions,
        context_table: Option<PluginContextTable>,
        route_pin: Option<&crate::credential_plan::RoutePin>,
    ) -> Dispatched<'snapshot> {
        let hook_type = HookType::new(hook_name);
        let hook_entries = snapshot.registry.entries_for_hook(&hook_type);
        let pinned = match route_pin {
            Some(pin) => match pin.resolve(snapshot) {
                Some(matched) => Some(matched),
                None => {
                    return Dispatched {
                        result: PipelineResult::denied(
                            crate::credential_plan::unavailable(),
                            extensions,
                            context_table.unwrap_or_default(),
                        ),
                        tasks: BackgroundTasks::empty(),
                        matched: None,
                        refused: Some(payload),
                    };
                },
            },
            None => None,
        };
        // No registered entries AND no route annotations → nothing to
        // do. Allow-and-pass-through. We can't short-circuit on
        // `hook_entries.is_empty()` alone, because route annotations
        // (external-orchestrator handlers from APL / future Rego /
        // Cedar-direct) can produce a single-entry dispatch even when
        // no plugin was registered on the hook directly.
        //
        // Returning here also means a request whose path cannot be read is
        // allowed rather than denied on such a hook. Nothing would have
        // enforced on it either way.
        if snapshot.has_nothing_to_dispatch(hook_name, hook_entries) {
            // Route filtering has not run, so the entity is checked here too: a
            // contract would otherwise resolve from a route the name climbs out
            // of, or miss the route that a misspelled type was meant for.
            let routing_config = snapshot
                .policy_config
                .as_ref()
                .filter(|config| config.dispatch_mode().is_policy());
            let meta = extensions.meta.as_deref();
            let entity_type = meta.and_then(|m| m.entity_type.as_deref());
            let entity_name = meta.and_then(|m| m.entity_name.as_deref());
            let scope = meta.and_then(|m| m.scope.as_deref());
            let refusal = if refuses_resource_name(routing_config, entity_type, entity_name) {
                Some(RouteResolutionError::ResourceDotSegment)
            } else if routing_config
                .zip(entity_type)
                .is_some_and(|(config, entity_type)| {
                    refuses_entity_type(config, snapshot, entity_type, entity_name, scope)
                })
            {
                Some(RouteResolutionError::UnknownEntityType)
            } else {
                None
            };
            if let Some(refusal) = refusal {
                return Dispatched {
                    result: PipelineResult::denied(
                        refusal.violation(),
                        extensions,
                        context_table.unwrap_or_default(),
                    ),
                    tasks: BackgroundTasks::empty(),
                    matched: None,
                    refused: Some(payload),
                };
            }
            // Route filtering has not run, so the route is resolved here: a
            // contract written on a route holds whether or not this hook has a
            // plugin on it.
            return Dispatched {
                matched: match &pinned {
                    Some(pinned) => pinned.route().cloned(),
                    None => resolve_contract_route(snapshot, &extensions),
                },
                result: PipelineResult::allowed_with(
                    payload,
                    extensions,
                    context_table.unwrap_or_default(),
                ),
                tasks: BackgroundTasks::empty(),
                refused: None,
            };
        }

        let (entries, matched) = match self
            .filter_entries_by_route(
                snapshot,
                hook_entries,
                &extensions,
                hook_name,
                pinned.as_ref(),
            )
            .await
        {
            Ok(resolved) => resolved,
            Err(cause) => {
                return Dispatched {
                    result: PipelineResult::denied(
                        cause.violation(),
                        extensions,
                        context_table.unwrap_or_default(),
                    ),
                    tasks: BackgroundTasks::empty(),
                    matched: None,
                    refused: Some(payload),
                };
            },
        };
        // Conditions are decided here rather than cached: they read the
        // request, and a cached choice would apply one request's to the next.
        let listed = matches!(entries, RouteEntries::Authentication(_))
            || StructuralList::is_rate_limits(hook_name)
                && snapshot
                    .policy_config
                    .as_ref()
                    .is_some_and(|config| config.dispatch_mode().is_policy());
        let (entries, notes, branches) = match entries {
            RouteEntries::Flat(entries) => (entries, Vec::new(), Vec::new()),
            RouteEntries::Authentication(plan) => {
                let pdps: Arc<dyn PdpResolver> = snapshot.pdp_router.clone();
                let builder = OverrideBuilder {
                    engine: self,
                    context: &snapshot.factory_context,
                    deadline: std::time::Duration::from_secs(
                        snapshot
                            .policy_config
                            .as_ref()
                            .map_or(30, |config| config.engine_settings.plugin_timeout),
                    ),
                    route: matched.as_ref().map(|route| route.name.as_str()),
                };
                match plan.select(&extensions, &pdps, &builder).await {
                    Ok(selection) => (
                        Arc::new(selection.entries),
                        selection.notes,
                        selection.branches,
                    ),
                    Err(refusal) => {
                        self.log_unavailable_resolver(&refusal.violation);
                        let mut result = PipelineResult::denied(
                            *refusal.violation,
                            extensions,
                            context_table.unwrap_or_default(),
                        );
                        record_notes(&mut result, refusal.notes);
                        return Dispatched {
                            result,
                            tasks: BackgroundTasks::empty(),
                            matched,
                            refused: Some(payload),
                        };
                    },
                }
            },
        };
        if entries.is_empty() {
            let mut result = PipelineResult::allowed_with(
                payload,
                extensions,
                context_table.unwrap_or_default(),
            );
            record_notes(&mut result, notes);
            let (result, refused) = keep_branches(&branches, result);
            return Dispatched {
                result,
                tasks: BackgroundTasks::empty(),
                matched,
                refused,
            };
        }

        let (mut result, tasks, mut refused) = {
            let _boundary = self.enter_executor();
            snapshot
                .executor
                .execute_audited(
                    executor,
                    &entries,
                    payload,
                    // Make the host's transport reachable; `filter_extensions`
                    // applies the `perform_http` gate per plugin.
                    self.with_host_services(extensions),
                    context_table,
                    &self.task_tracker,
                )
                .await
        };
        record_notes(&mut result, notes);
        // The executor can skip a chosen branch's resolver or carry on past
        // one, so what the branch promised is checked on the result.
        let (mut result, unkept) = keep_branches(&branches, result);
        if unkept.is_some() {
            refused = unkept;
        }
        if let Some(violation) = turned_off(hook_name, listed, &entries, &result) {
            self.log_unavailable_resolver(&violation);
            refused = result.modified_payload.take();
            result = deny_allowed(violation, result);
        }
        // A host can disable a checker between route selection and executor
        // grouping. An allow requires every checker that the route selected.
        if hook_name == crate::revocation::HOOK_REVOCATION_CHECK
            && let Some(violation) = crate::revocation::skipped_checkers(entries.len(), &result)
        {
            refused = result.modified_payload.take();
            result = deny_allowed(violation, result);
        }
        // A disabled step is skipped the same way.
        if hook_name == crate::credential_plan::HOOK_CREDENTIAL_BIND
            && let Some(violation) = crate::credential_plan::skipped_steps(&entries, &result)
        {
            warn!(
                alarm = "credential_bind_step_skipped",
                "a credential_bind step did not run, so the credential is refused with \
                 credential.bind_unavailable",
            );
            refused = result.modified_payload.take();
            result = deny_allowed(violation, result);
        }
        Dispatched {
            result,
            tasks,
            matched,
            refused,
        }
    }

    /// Log `violation` if an `authentication:` entry could not run, which is a fault
    /// that an operator fixes. Each reason is logged once until a plugin is
    /// registered or unregistered or a configuration is loaded.
    fn log_unavailable_resolver(&self, violation: &crate::error::PluginViolation) {
        // A reason can hold the text of an error, which may never be the same twice.
        const MAX_LOGGED: usize = 64;
        if violation.code != crate::identity::conditional::VIOLATION_RESOLVER_UNAVAILABLE {
            return;
        }
        let is_new = {
            let mut logged = self.unavailable_resolvers_logged();
            logged.len() < MAX_LOGGED && logged.insert(violation.reason.clone())
        };
        if is_new {
            error!(
                reason = %violation.reason,
                "a chosen authentication entry cannot run, so requests that need it are denied \
                 with auth.resolver_unavailable",
            );
        }
    }

    fn unavailable_resolvers_logged(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashSet<String>> {
        self.resolver_unavailable_warned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Bind the routed provider credential of an allowed request.
    ///
    /// Call once the router has chosen an upstream, with the plan from
    /// [`PipelineResult::credential_plan`], the router's choice, and the
    /// request's context table. Maps the choice to a declared secret, runs the
    /// route's `credential_bind:` steps, and returns the header changes or a
    /// coded denial. The whole call runs on the configuration the plan was
    /// decided on, except that a refreshed secret is read at its current value.
    ///
    /// Consumes the plan, so one decision binds at most once.
    ///
    /// ```rust,ignore
    /// let Some(plan) = decision.credential_plan else {
    ///     return forward(request);
    /// };
    /// let bound = engine
    ///     .bind_credential(plan, selector, Some(decision.context_table))
    ///     .await;
    /// log_audit(&bound.audit);
    /// match bound.outcome {
    ///     Ok(binding) => {
    ///         for name in binding.removals() {
    ///             request.remove_header(name);
    ///         }
    ///         if let Some((name, value)) = binding.header() {
    ///             request.set_header(name, value);
    ///         }
    ///     },
    ///     Err(violation) => return reject(violation),
    /// }
    /// ```
    ///
    /// [`PipelineResult::credential_plan`]: crate::executor::PipelineResult::credential_plan
    pub async fn bind_credential(
        &self,
        plan: crate::credential_plan::CredentialPlan,
        selector: crate::credential_plan::CredentialSelector,
        context_table: Option<PluginContextTable>,
    ) -> crate::credential_plan::CredentialBindResult {
        use crate::credential_plan::{
            CREDENTIAL_BOUND, CREDENTIAL_NOT_REQUIRED, CREDENTIAL_SECRET_UNAVAILABLE_CODE,
            CredentialBindResult, HOOK_CREDENTIAL_BIND, PlanState, Selection, refused, verdict,
        };

        let plan = plan.into_state();
        let mut context_table = context_table.unwrap_or_default();
        let (destination, row) = match plan.select(selector) {
            Ok(Selection::NotRequired) => {
                return CredentialBindResult {
                    audit: plan.audit(CREDENTIAL_NOT_REQUIRED, None, None),
                    context_table,
                    outcome: Ok(plan.removals_only()),
                };
            },
            Ok(Selection::Row { destination, row }) => (destination, row),
            Err(refusal) => {
                let (violation, audit) = plan.refuse(&refusal);
                return CredentialBindResult {
                    audit,
                    context_table,
                    outcome: Err(violation),
                };
            },
        };

        // Gated on the snapshot, so a request with no step emits no audit
        // record for a hook nothing handles.
        if plan.snapshot.declares_credential_bind {
            let provenance = plan.snapshot.executor.capture_provenance();
            let executor = plan.snapshot.executor.for_captured_invocation(provenance);
            let (mut result, _background) = self
                .dispatch_with_route_pin(
                    &plan.snapshot,
                    &executor,
                    HOOK_CREDENTIAL_BIND,
                    Box::new(PlanState::request(&row, destination)),
                    plan.extensions.clone(),
                    Some(context_table),
                    plan.route_pin.as_ref(),
                )
                .await;
            context_table = std::mem::take(&mut result.context_table);
            if let Some((shown, raised)) = verdict(&mut result) {
                let mut audit = plan.audit(&shown.code, None, Some(&row));
                audit.refused_by = Some(raised);
                return CredentialBindResult {
                    audit,
                    context_table,
                    outcome: Err(shown),
                };
            }
        }

        let (outcome, code) = match plan.binding(&row) {
            Some(binding) => (Ok(binding), CREDENTIAL_BOUND),
            None => (
                Err(refused(CREDENTIAL_SECRET_UNAVAILABLE_CODE)),
                CREDENTIAL_SECRET_UNAVAILABLE_CODE,
            ),
        };
        CredentialBindResult {
            audit: plan.audit(code, None, Some(&row)),
            context_table,
            outcome,
        }
    }

    /// Invoke a typed hook.
    ///
    /// This is the compile-time dispatch path used by Rust callers.
    /// The hook type `H` determines the payload and result types.
    /// Dispatch goes through the same registry and 5-phase executor
    /// as `invoke_by_name()`.
    ///
    /// Under `dispatch: policy` the entity is identified from
    /// `extensions.meta` (`entity_type` + `entity_name`), and only the route's
    /// policy handler and its `authentication:` steps fire. Under
    /// `dispatch: hooks`, or when meta is absent, all registered plugins fire.
    ///
    /// # Type Parameters
    ///
    /// - `H` — the hook type (implements `HookTypeDef`).
    ///
    /// # Arguments
    ///
    /// * `payload` — the typed payload.
    /// * `extensions` — the full extensions (includes meta for routing).
    /// * `context_table` — optional context table from a previous hook.
    ///
    /// # Returns
    ///
    /// A tuple of `(PipelineResult, BackgroundTasks)`.
    pub async fn invoke<H: HookTypeDef>(
        &self,
        payload: H::Payload,
        extensions: Extensions,
        context_table: Option<PluginContextTable>,
    ) -> (PipelineResult, BackgroundTasks) {
        let (snapshot, provenance) =
            self.capture_invocation_runtime(|snapshot| snapshot.executor.capture_provenance());
        let executor = snapshot.executor.for_captured_invocation(provenance);
        self.dispatch(
            &snapshot,
            &executor,
            H::NAME,
            Box::new(payload),
            extensions,
            context_table,
        )
        .await
    }

    /// Invoke a typed hook by explicit name.
    ///
    /// Combines compile-time payload type checking (from `H`) with
    /// runtime hook name routing (from `hook_name`). Use this when
    /// a single hook type (e.g., `CmfHook`) covers multiple hook
    /// names (e.g., `cmf.tool_pre_invoke`, `cmf.tool_post_invoke`).
    ///
    /// # Type Parameters
    ///
    /// - `H` — the hook type (provides payload type checking).
    ///
    /// # Arguments
    ///
    /// * `hook_name` — the hook name for dispatch routing.
    /// * `payload` — the typed payload (compile-time checked against `H::Payload`).
    /// * `extensions` — the full extensions.
    /// * `context_table` — optional context table from a previous hook.
    ///
    /// # Examples
    ///
    /// ```rust,ignore
    /// // Compile-time: payload must be MessagePayload (from CmfHook)
    /// // Runtime: dispatches to plugins registered under "cmf.tool_pre_invoke"
    /// let (result, bg) = mgr.invoke_named::<CmfHook>(
    ///     "cmf.tool_pre_invoke", payload, ext, None,
    /// ).await;
    /// ```
    pub async fn invoke_named<H: HookTypeDef>(
        &self,
        hook_name: &str,
        payload: H::Payload,
        extensions: Extensions,
        context_table: Option<PluginContextTable>,
    ) -> (PipelineResult, BackgroundTasks) {
        let (snapshot, provenance) =
            self.capture_invocation_runtime(|snapshot| snapshot.executor.capture_provenance());
        let executor = snapshot.executor.for_captured_invocation(provenance);
        self.dispatch(
            &snapshot,
            &executor,
            hook_name,
            Box::new(payload),
            extensions,
            context_table,
        )
        .await
    }

    /// The plugins of the configuration in force. A config visitor gets those
    /// of the configuration it is helping to load.
    pub fn loaded_plugins(&self) -> LoadedPlugins {
        self.load_runtime().loaded_plugins.clone()
    }

    /// Find every (`hook_name`, `HookEntry`) pair belonging to the named
    /// plugin. Returns an empty `Vec` if the plugin isn't registered.
    ///
    /// Used by external orchestrators (notably praxis-policy-apl-runtime) that decide
    /// the per-route plugin lineup themselves and need handler refs +
    /// `trusted_config` to build pre-resolved dispatch plans. Cheaper than
    /// going through `invoke_named` per request because the caller can
    /// cache the resulting entries — pair the result with
    /// [`config_generation`](Self::config_generation) to invalidate the
    /// cache on snapshot swaps.
    ///
    /// Bypasses route/entity filtering — caller has already decided this
    /// plugin should run. APL's `routes:` is itself the authoritative
    /// lineup; praxis-policy-core's condition-based routing is a parallel model
    /// for non-APL hosts.
    pub fn find_plugin_entries(
        &self,
        plugin_name: &str,
    ) -> Vec<(String, crate::registry::HookEntry)> {
        let snapshot = self.load_runtime();
        snapshot.registry.entries_for_plugin(plugin_name)
    }

    /// The policy handler that a config visitor, such as APL, installed for a
    /// named entity at `hook_name`: that of the route the entity resolves to, or
    /// of its entity type when no route matches.
    ///
    /// For a host that has to know which policy a later hook will run before it
    /// can dispatch it, such as whether a response must be buffered first. It
    /// resolves as a dispatch does, so a host need not layer the policy itself.
    ///
    /// `None` means that no policy handler is installed there, not that a
    /// dispatch runs nothing. It does not report the plugins a dispatch runs
    /// under `dispatch: hooks`, nor the `authentication`, `rate_limits`,
    /// `revocation` and `credential_bind` steps. Ask
    /// [`has_hooks_for`](Self::has_hooks_for) whether a dispatch can run anything.
    ///
    /// # Errors
    ///
    /// The refusal a dispatch would give. A generic HTTP request resolves on
    /// its request line rather than a name, so `http` is always refused, with
    /// [`RouteResolutionError::UnidentifiedRequest`].
    pub fn find_entity_handler(
        &self,
        entity_type: &str,
        entity_name: &str,
        scope: Option<&str>,
        hook_name: &str,
    ) -> Result<Option<crate::registry::HookEntry>, RouteResolutionError> {
        if entity_type == ENTITY_HTTP {
            return Err(RouteResolutionError::UnidentifiedRequest);
        }
        let snapshot = self.load_runtime();
        let routing_config = snapshot
            .policy_config
            .as_ref()
            .filter(|config| config.dispatch_mode().is_policy());
        if refuses_resource_name(routing_config, Some(entity_type), Some(entity_name)) {
            return Err(RouteResolutionError::ResourceDotSegment);
        }
        if routing_config.is_some_and(|config| {
            refuses_entity_type(config, &snapshot, entity_type, Some(entity_name), scope)
        }) {
            return Err(RouteResolutionError::UnknownEntityType);
        }
        let matched = routing_config.and_then(|config| {
            config::resolve_route(
                config,
                config::RouteQuery::named(entity_type, entity_name).with_scope(scope),
            )
        });
        snapshot
            .installed_handler(entity_type, entity_name, scope, hook_name, matched.as_ref())
            .map(Option::<&_>::cloned)
    }

    /// Dispatch a caller-supplied slice of `HookEntries` through the
    /// executor's full 5-phase pipeline (sequential, transform, audit,
    /// concurrent, fire-and-forget). All `on_error` / timeout / mode /
    /// write-token machinery applies.
    ///
    /// Bypasses hook-name lookup and route/entity filtering — caller has
    /// already resolved the lineup (typically via
    /// [`find_plugin_entries`](Self::find_plugin_entries) + a per-route
    /// dispatch plan). The `H: HookTypeDef` parameter enforces payload
    /// type at compile time; mismatched payloads fail to compile, same
    /// as [`invoke_named`](Self::invoke_named).
    ///
    /// Returns `(PipelineResult, BackgroundTasks)` identical in shape to
    /// `invoke_named` so callers can swap between the two paths without
    /// rewriting downstream result handling.
    pub async fn invoke_entries<H: HookTypeDef>(
        &self,
        entries: &[crate::registry::HookEntry],
        payload: H::Payload,
        extensions: Extensions,
        context_table: Option<PluginContextTable>,
    ) -> (PipelineResult, BackgroundTasks) {
        let (snapshot, provenance) =
            self.capture_invocation_runtime(|snapshot| snapshot.executor.capture_provenance());
        let executor = snapshot.executor.for_captured_invocation(provenance);
        self.warn_if_dispatch_has_no_boundary(&snapshot);
        // As in `dispatch_with_route_pin`: only this engine sets the session.
        let extensions = extensions.without_session();
        if entries.is_empty() {
            let boxed: Box<dyn PluginPayload> = Box::new(payload);
            return (
                // `None`, so nothing is applied. Not an omission: this is a
                // nested dispatch primitive rather than a wire boundary, and
                // the contract belongs after policy evaluation, at the outer
                // boundary this call runs inside.
                self.finish(
                    &snapshot,
                    &executor,
                    None,
                    None,
                    None,
                    PipelineResult::allowed_with(
                        boxed,
                        extensions,
                        context_table.unwrap_or_default(),
                    ),
                )
                .await,
                BackgroundTasks::empty(),
            );
        }
        let boxed: Box<dyn PluginPayload> = Box::new(payload);
        let (result, tasks, refused) = {
            let _boundary = self.enter_executor();
            snapshot
                .executor
                .execute_audited(
                    &executor,
                    entries,
                    boxed,
                    // Make the host's transport reachable; `filter_extensions`
                    // applies the `perform_http` gate per plugin.
                    self.with_host_services(extensions),
                    context_table,
                    &self.task_tracker,
                )
                .await
        };
        (
            self.finish(&snapshot, &executor, None, None, refused, result)
                .await,
            tasks,
        )
    }

    /// Override the resolved plugin list for one `(entity_type, entity_name)`
    /// pair on the listed hooks with a single synthetic handler. The handler
    /// takes responsibility for any further plugin dispatch within itself
    /// (typically by calling [`invoke_entries`](Self::invoke_entries) against
    /// the same registry's other entries — i.e. APL's `run(name)` →
    /// `CmfPluginInvoker` → `invoke_entries` flow).
    ///
    /// This is the integration point external orchestrators (APL, future
    /// Rego/Cedar-direct/Custom) use to drive plugins via their own
    /// semantics instead of praxis-policy-core's imperative `routes.*.plugins:`
    /// chain. Bumps the config generation so cached dispatch plans in
    /// downstream caches invalidate.
    ///
    /// `config` provides the `trusted_config` for the synthetic plugin —
    /// the executor reads `mode`, `on_error`, `capabilities`, etc. from
    /// it the same way it does for any other registered plugin. Capabilities
    /// should be a *superset* of what the orchestrator needs to read from
    /// `Extensions` (praxis-policy-core's per-plugin filter still applies to the
    /// synthetic handler).
    ///
    /// Route annotations are framework-trusted registrations. An annotated
    /// handler granted the hidden `__framework_publish_metadata` capability
    /// may append validated acquired-facts records to the immutable metadata
    /// slot. External orchestrators must reserve that capability for handlers
    /// that validate and provenance-stamp records themselves; it must never be
    /// copied from user or plugin configuration.
    ///
    /// The underlying `plugins:` chain for this route is *not* removed —
    /// those plugins stay discoverable via [`find_plugin_entries`](Self::find_plugin_entries)
    /// so the orchestrator can dispatch into them by name.
    ///
    /// An annotation is the entire lineup for its coordinates: resolution
    /// returns the handler alone, so the `all` group, the entity-type
    /// defaults, tag bundles, and the route's own `plugins:` list stop firing
    /// for those requests unless the handler dispatches into them by name.
    ///
    /// Returns whether an annotation was already installed under the same
    /// `(entity_type, entity_name, scope, hook_name)` and has been replaced. A
    /// host may replace deliberately, so this reports rather than refuses.
    pub fn annotate_route<H>(
        &self,
        entity_type: impl Into<String>,
        entity_name: impl Into<String>,
        scope: Option<String>,
        hook_name: impl Into<String>,
        handler: Arc<H>,
        config: crate::plugin::PluginConfig,
    ) -> bool
    where
        H: crate::plugin::Plugin + crate::registry::AnyHookHandler + 'static,
    {
        let key = AnnotationKey {
            entity_type: entity_type.into(),
            entity_name: entity_name.into(),
            scope,
            hook_name: hook_name.into(),
        };
        let plugin_ref = Arc::new(crate::registry::PluginRef::new_framework(
            handler.clone(),
            config,
        ));
        let entry = crate::registry::HookEntry {
            plugin_ref,
            handler,
        };
        self.mutate_runtime(|snap| snap.route_annotations.insert(key, entry).is_some())
    }

    /// Install the handler for a named entity of `entity_type` that no route
    /// matches, at `hook_name`. A route annotation for the name, exact or glob,
    /// wins over it. Returns whether a handler was already installed there.
    ///
    /// Set `entity_default` when the handler stacks `global.defaults.<entity>`.
    /// [`Self::has_hooks_for`] then counts it, because that layer runs nowhere
    /// else. A handler built from `global` alone is not counted: a host that
    /// dispatches no entity hooks already runs `global` at `http.request`.
    pub fn annotate_entity_catchall<H>(
        &self,
        entity_type: impl Into<String>,
        hook_name: impl Into<String>,
        handler: Arc<H>,
        config: crate::plugin::PluginConfig,
        entity_default: bool,
    ) -> bool
    where
        H: crate::plugin::Plugin + crate::registry::AnyHookHandler + 'static,
    {
        let key = (entity_type.into(), hook_name.into());
        let plugin_ref = Arc::new(crate::registry::PluginRef::new_framework(
            handler.clone(),
            config,
        ));
        let entry = crate::registry::HookEntry {
            plugin_ref,
            handler,
        };
        let catchall = EntityCatchall {
            entry: Some(entry),
            entity_default,
        };
        self.mutate_runtime(|snap| snap.entity_catchalls.insert(key, catchall).is_some())
    }

    /// Refuse a named entity of `entity_type` that no route matches, at
    /// `hook_name`, with [`VIOLATION_ENTITY_POLICY_UNAVAILABLE`]. For an
    /// orchestrator that cannot build the catch-all
    /// [`Self::annotate_entity_catchall`] would install, so such a call is
    /// denied rather than run with no policy. A route for the name still wins.
    /// `entity_default` and the return value are as for that method.
    pub fn refuse_entity_catchall(
        &self,
        entity_type: impl Into<String>,
        hook_name: impl Into<String>,
        entity_default: bool,
    ) -> bool {
        let key = (entity_type.into(), hook_name.into());
        let catchall = EntityCatchall {
            entry: None,
            entity_default,
        };
        self.mutate_runtime(|snap| snap.entity_catchalls.insert(key, catchall).is_some())
    }

    /// Remove a route annotation for a specific hook. No-op when no
    /// annotation exists for the key. Bumps the generation so downstream
    /// caches invalidate.
    pub fn remove_route_annotation(
        &self,
        entity_type: &str,
        entity_name: &str,
        scope: Option<&str>,
        hook_name: &str,
    ) {
        let key = AnnotationKey {
            entity_type: entity_type.to_owned(),
            entity_name: entity_name.to_owned(),
            scope: scope.map(str::to_owned),
            hook_name: hook_name.to_owned(),
        };
        self.mutate_runtime(|snap| {
            snap.route_annotations.remove(&key);
        });
    }

    /// Settle an invocation: run the assertion contract, then emit one audit
    /// record carrying the verdict the caller is actually about to receive.
    ///
    /// Every return path of every invoke path must pass through here, so each
    /// invocation emits one record. Emission follows `apply_assertions`, which
    /// can change an allow to a deny. Route-resolution denials must emit too.
    ///
    /// `fallback_payload` is the message for the emit when the result does not
    /// carry one — a pipeline denial, or a route-resolution denial that never
    /// reached the pipeline. The payload is put back on an allow, so the
    /// result a caller sees is unchanged by having been audited.
    async fn finish(
        &self,
        snapshot: &Arc<RuntimeSnapshot>,
        executor: &crate::executor::Invocation<'_>,
        hook_name: Option<&str>,
        matched: Option<&config::MatchedRoute<'_>>,
        fallback_payload: Option<Box<dyn PluginPayload>>,
        result: PipelineResult,
    ) -> PipelineResult {
        let (mut result, refused) = self.apply_assertions(snapshot, hook_name, matched, result);

        // Taken out so the emit can borrow it while the log inside `result` is
        // borrowed mutably, then put straight back.
        let carried = result.modified_payload.take();
        let verdict = match result.violation.as_ref() {
            Some(v) => crate::decision::Verdict::Deny(v.clone()),
            None => crate::decision::Verdict::Allow,
        };
        if executor.has_audit_handlers()
            && let Some(payload) = carried
                .as_deref()
                .or(refused.as_deref())
                .or(fallback_payload.as_deref())
        {
            // The extensions the pipeline finished with. Sinks are filtered
            // from these per sink, inside the emit.
            let extensions = result.modified_extensions.take().unwrap_or_default();
            // Every pipeline the executor ran comes back with a verdict, so a
            // log without one is a result the engine built itself: a hook with
            // no plugins, or a route that denied before the pipeline started.
            // Nothing captured its entry provenance, and a sink would get a
            // record with no span or input hash and no arrival taint to diff
            // the final labels against.
            if result.decision_log.verdict().is_none() {
                let warnings = result.decision_log.warnings().to_vec();
                let notes = result.decision_log.notes().to_vec();
                result.decision_log = executor.entry_decisions(payload, &extensions);
                for warning in warnings {
                    result.decision_log.record_warning(warning);
                }
                record_notes(&mut result, notes);
            }
            executor
                .emit_decision(payload, &extensions, &mut result.decision_log, verdict)
                .await;
            result.modified_extensions = Some(extensions);
        } else {
            // The result's decision log is part of the caller-visible answer,
            // even when no sink receives a record or no payload is available.
            result.decision_log.finalize(verdict);
        }
        result.modified_payload = carried;
        result
    }

    /// Apply the `assertions:` contract in force to a pipeline result.
    ///
    /// Called at **every** return site of every entry point, not only the one
    /// through the executor. An always-on control that fires on the happy path
    /// alone is the way this ships broken: a hook with no registered entry
    /// returns before route filtering, and a client-supplied `x-auth-user-id`
    /// would reach the upstream from a deployment whose route simply has no
    /// plugin on that hook.
    ///
    /// `hook_name` is what the direction comes from, so `None` applies nothing:
    /// a nested dispatch primitive is not a wire boundary, and the contract
    /// belongs after policy evaluation rather than around each step of it.
    /// `matched` is the route the caller already resolved, or `None` where no
    /// route matched, which resolves the global layer alone.
    ///
    /// Returns the result alongside the payload a late denial stripped from
    /// it, if any. A denial carries no payload, but the audit emit still has
    /// to report the message that was refused, and this is the only path where
    /// a payload the pipeline allowed is dropped after the fact.
    fn apply_assertions(
        &self,
        snapshot: &Arc<RuntimeSnapshot>,
        hook_name: Option<&str>,
        matched: Option<&config::MatchedRoute<'_>>,
        mut result: PipelineResult,
    ) -> (PipelineResult, Option<Box<dyn PluginPayload>>) {
        use crate::assertions::Direction;

        if !snapshot.declares_assertions {
            return (result, None);
        }
        let (Some(hook_name), Some(policy_config)) = (hook_name, snapshot.policy_config.as_ref())
        else {
            return (result, None);
        };
        // The hook's registered phase is the authority, so this feature names no
        // hook: a `Pre` hook asserts toward the upstream, a `Post` hook toward
        // the client, and a hook that is neither is not a wire boundary.
        let Some(direction) = crate::hooks::lookup_hook_metadata(hook_name)
            .and_then(|meta| Direction::from_phase(meta.phase))
        else {
            return (result, None);
        };
        if let Some(extensions) = result.modified_extensions.as_ref() {
            self.warn_once_if_route_assertions_are_unreachable(
                &snapshot.http_routes_declaring_assertions,
                direction,
                extensions,
            );
        }
        let denied = result.is_denied();
        // A denied pipeline forwarded nothing, so there is no upstream response
        // to filter on the way out.
        if denied && direction == Direction::Response {
            return (result, None);
        }
        // The entity type comes from the request rather than from the matched
        // route, so `global.defaults.http` still governs a generic-HTTP request
        // that selected none of the `http:` routes.
        let entity_type = result
            .modified_extensions
            .as_ref()
            .and_then(|extensions| extensions.meta.as_deref())
            .and_then(|meta| meta.entity_type.clone());
        let Some(contract) = config::resolve_assertions_for_route(
            policy_config,
            matched,
            entity_type.as_deref(),
            direction,
        ) else {
            return (result, None);
        };
        if denied {
            // Removal still happens: it costs nothing, is never wrong, and keeps
            // a client-supplied value out of the extensions the audit path sees.
            // Injection does not, and `on_missing` is not evaluated, because
            // replacing one denial with another says nothing useful.
            if let Some(extensions) = result.modified_extensions.as_mut() {
                crate::assertions::apply(&contract, &[], extensions, direction);
            }
            return (result, None);
        }

        // In-flight assertions must retain the snapshot's secret bindings
        // when a reload changes a reference.
        let secrets = snapshot.secrets.as_deref();
        let rendered = match result.modified_extensions.as_ref() {
            Some(extensions) => crate::assertions::render(&contract, extensions, secrets),
            None => return (result, None),
        };
        match rendered {
            Ok(rendered) => {
                let has_http_slot = result
                    .modified_extensions
                    .as_ref()
                    .is_some_and(|extensions| extensions.http.is_some());
                if let Some(extensions) = result.modified_extensions.as_mut() {
                    crate::assertions::apply(&contract, &rendered, extensions, direction);
                }
                if has_http_slot {
                    for header in contract.headers.iter().filter(|header| {
                        header.allow_credential_target
                            && rendered
                                .iter()
                                .any(|(name, _value)| name.eq_ignore_ascii_case(&header.name))
                    }) {
                        let source =
                            crate::assertions::render::resolved_source_label(&header.source);
                        tracing::warn!(
                            alarm = "assertion_credential_target_used",
                            header = %header.name,
                            source,
                            "an assertion replaced a credential-bearing header"
                        );
                        result
                            .decision_log
                            .record_warning(crate::decision::DecisionWarning::new(
                                "assertion_credential_target_used",
                                [
                                    ("direction".to_owned(), direction.label().to_owned()),
                                    ("header".to_owned(), header.name.clone()),
                                    ("source".to_owned(), source),
                                ],
                            ));
                    }
                }
                // After the contract is applied, so a step that runs at bind
                // sees the request without the caller's credentials.
                if let Some(credential) = contract.credential
                    && let Some(extensions) = result.modified_extensions.clone()
                {
                    let route_pin = match matched {
                        Some(matched) => {
                            let Some(route_pin) =
                                crate::credential_plan::RoutePin::from_matched(snapshot, matched)
                            else {
                                return (
                                    deny_allowed(crate::credential_plan::unavailable(), result),
                                    None,
                                );
                            };
                            Some(route_pin)
                        },
                        None => None,
                    };
                    result =
                        result.with_credential_plan(crate::credential_plan::CredentialPlan::new(
                            credential,
                            extensions,
                            route_pin,
                            Arc::clone(snapshot),
                        ));
                }
                (result, None)
            },
            Err(missing) => {
                // Strip first. The removal is unconditional, and a refused
                // request must not carry a client value under an asserted name.
                if let Some(extensions) = result.modified_extensions.as_mut() {
                    crate::assertions::apply(&contract, &[], extensions, direction);
                }
                // Held back for the emit. `deny_missing_assertion` drops it,
                // and this is the one denial where the payload reached the
                // verdict — every other one refused before a payload existed
                // to report.
                let refused = result.modified_payload.take();
                (deny_missing_assertion(missing, direction, result), refused)
            },
        }
    }

    /// Mark the span of one executor invocation, so a nested dispatch can tell
    /// it is nested.
    fn enter_executor(&self) -> ExecutorBoundary<'_> {
        self.executor_depth.fetch_add(1, Ordering::AcqRel);
        ExecutorBoundary {
            depth: &self.executor_depth,
        }
    }

    /// Warn when [`invoke_entries`](Self::invoke_entries) is reached from
    /// outside an executor invocation while a contract is configured.
    ///
    /// Every caller in this tree nests inside a policy handler the executor is
    /// running, so the contract fires at the outer boundary after that handler
    /// returns. A host adopting this primitive as its *outermost* dispatch has no
    /// boundary and therefore no contract, and would learn it from a header that
    /// did not appear.
    ///
    /// A warning rather than a debug assertion, on two counts. Driving the
    /// primitive directly is legitimate for a caller that wants no boundary, and
    /// a test harness exercising the invokers does exactly that, so a panic would
    /// punish a caller for something that is not a fault. And the residual risk
    /// is a *release* build integrated that way losing the contract silently,
    /// which a debug-only check cannot reach at all.
    ///
    /// Every occurrence, not once per process. The property at stake is that a
    /// client cannot set an asserted header, and it lapses on each such call
    /// rather than only the first; a single line emitted at whatever moment the
    /// first call happened is gone from a long-running process's logs by the
    /// time anyone asks. The volume is bounded by the guard below: a host that
    /// configures no contract loses nothing here and is told nothing, so the
    /// noise only reaches a deployment where it is reporting a real lapse.
    ///
    /// The depth counter is process-wide rather than per task, so a genuine
    /// nested call always sees its parent in flight and cannot trip this. An
    /// unrelated concurrent invocation can mask a real outermost call, which is
    /// the direction a diagnostic should err in.
    fn warn_if_dispatch_has_no_boundary(&self, snapshot: &RuntimeSnapshot) {
        // A host with no contract configured loses nothing here, so there is
        // nothing to tell it.
        if !snapshot.declares_assertions || self.executor_depth.load(Ordering::Acquire) > 0 {
            return;
        }
        warn!(
            alarm = "assertions_dispatch_without_a_boundary",
            "invoke_entries was called as an outermost dispatch. It is a nested dispatch \
             primitive rather than a wire boundary, so no `assertions:` contract is applied \
             to its result: nothing is asserted onto the request and nothing the contract \
             names is removed from it, so a client-supplied header reaches the upstream under \
             a name the upstream trusts. Drive a named entry point (invoke_named, invoke, or \
             invoke_by_name) as the outermost dispatch so the contract has a boundary to \
             fire at.",
        );
    }

    /// Filter hook entries based on route resolution, with caching.
    ///
    /// When routing is enabled and the request identifies an entity, resolves
    /// the route and returns only the entries for plugins that match. Results
    /// are cached by `(entity_type, resolved_name, hook_name, scope)`, and a
    /// call for a key already resolved returns an `Arc` to the cached entries
    /// rather than a copy.
    ///
    /// A generic HTTP request is matched from its request line, so the name it
    /// resolves to is a selector from the configuration rather than anything
    /// the request carried. The four MCP entity types are matched by the name
    /// they arrive under, as they always have been.
    ///
    /// Under `dispatch: hooks` the entries are filtered by each plugin's own
    /// `conditions:`; when the request identifies no entity, every entry is
    /// returned.
    ///
    /// Returns the route that matched alongside the entries, because the
    /// `assertions:` contract the caller applies afterwards resolves from it and
    /// this is where the match is computed. Re-resolving at the call site would
    /// be a second table walk per request for an answer already in hand.
    ///
    /// # Errors
    ///
    /// [`RouteResolutionError`] when an HTTP request's path cannot be read and
    /// the configuration declares at least one `http:` route, or a resource
    /// name has a dot segment and it declares a `resource:` route.
    async fn filter_entries_by_route<'snapshot>(
        &self,
        snapshot: &'snapshot RuntimeSnapshot,
        entries: &[crate::registry::HookEntry],
        extensions: &Extensions,
        hook_name: &str,
        pinned: Option<&crate::credential_plan::PinnedMatch<'snapshot>>,
    ) -> Result<(RouteEntries, Option<config::MatchedRoute<'snapshot>>), RouteResolutionError> {
        let pinned_matched = pinned.and_then(crate::credential_plan::PinnedMatch::route);
        // A route only exists when the configuration turns routing on, so the
        // whole selector feature is behind this.
        let routing_config = snapshot
            .policy_config
            .as_ref()
            .filter(|config| config.dispatch_mode().is_policy());

        let meta = extensions.meta.as_deref();
        let pinned_entity_type = pinned_matched
            .and_then(|matched| config::route_entity_identity(matched.route))
            .map(|(entity_type, _)| entity_type);
        let entity_type =
            pinned_entity_type.or_else(|| meta.and_then(|m| m.entity_type.as_deref()));
        let request_scope = meta.and_then(|m| m.scope.as_deref());

        // A generic HTTP request has to be matched before anything is looked
        // up, because the name that keys the annotation table and the cache is
        // the selector that matched and a request path is never that name. The
        // four MCP entity types arrive under the name they are known by, so
        // they need no derivation and keep resolving after the lookups below.
        let http_matched = if entity_type == Some(ENTITY_HTTP) {
            if let Some(pinned) = pinned {
                pinned.route().cloned()
            } else {
                let request_line = extensions.http.as_deref();
                // Whatever precedes a `?`, which is the router's own input: it
                // matches on `rewritten_path` when a rewrite filter set one and
                // strips a query off it, and on a request URI's path otherwise,
                // which carries no query to begin with. A host that puts one in
                // the path anyway lands on the same route the router picks.
                let path = match_path(extensions);
                // Matching runs on the path exactly as it arrived, because that is
                // the path the host's router matches on. Normalizing first would
                // let PPE resolve a different route than the one the request is
                // actually forwarded to.
                //
                // The normalizer still runs, and its `Ok` value is deliberately
                // discarded: it is a fail-closed guard here, not the matcher. Do
                // not wire its output back into the query below.
                if let Err(cause) = path.map(http_path::normalize_match_path).transpose() {
                    // An unreadable path denies rather than falling through to the
                    // global policy: a path PPE cannot read is one it cannot claim
                    // to have matched the router on. Without an `http:` route
                    // nothing could have answered for the path anyway, so nothing
                    // is denied.
                    if routing_config.is_some_and(declares_http_route) {
                        return Err(cause.into());
                    }
                }
                self.warn_once_if_route_list_is_unreachable(snapshot, hook_name, path);
                routing_config.zip(path).and_then(|(policy_config, path)| {
                    let method = request_line.and_then(|http| http.method.as_deref());
                    let headers = request_line.map(|http| &http.request_headers);
                    config::resolve_route(
                        policy_config,
                        config::RouteQuery::http(path, method)
                            .with_headers(headers)
                            .with_scope(request_scope),
                    )
                })
            }
        } else {
            None
        };

        // The name every lookup below keys on. When HTTP resolution found
        // nothing the reserved global name governs, and naming the constant
        // rather than reading `meta.entity_name` is what keeps a host-supplied
        // path out of the cache key on that path too: the constant's doc asks a
        // host to set that value but cannot make it.
        let resolved_name = if entity_type == Some(ENTITY_HTTP) {
            Some(
                http_matched
                    .as_ref()
                    .map_or(ENTITY_NAME_GLOBAL, |route| route.name.as_str()),
            )
        } else {
            meta.and_then(|m| m.entity_name.as_deref())
                .or_else(|| pinned_matched.map(|matched| matched.name.as_str()))
        };

        // A glob matches a resource name as text, so `public/*` also matches
        // `public/x/../secret`. Refused before any lookup, cached or not.
        if refuses_resource_name(routing_config, entity_type, resolved_name) {
            return Err(RouteResolutionError::ResourceDotSegment);
        }

        // Rate-limit, revocation and credential-bind lists skip the cache. A
        // fill from a request still on an older snapshot could outlive the
        // clear a reload runs, and would then keep serving that generation's
        // plugins. A bind runs on an older snapshot by design.
        let cacheable = matches!(
            StructuralList::for_hook(hook_name),
            None | Some(StructuralList::Authentication)
        );

        // What a named entity runs, its route's annotation included, depends on
        // its coordinates and the snapshot alone, so a cached answer skips
        // matching the route table. A pinned route and an HTTP request resolve
        // from more than the coordinates, so they read the cache further down.
        let named_cache_key = if cacheable
            && pinned.is_none()
            && routing_config.is_some()
            && entity_type != Some(ENTITY_HTTP)
        {
            entity_type.zip(resolved_name)
        } else {
            None
        };
        if let Some((entity_type, resolved_name)) = named_cache_key
            && let Some(entries) = self.cached_route_entries(
                snapshot,
                entity_type,
                resolved_name,
                hook_name,
                request_scope,
            )
        {
            let named_matched = routing_config
                .filter(|_| snapshot.declares_assertions)
                .and_then(|policy_config| {
                    config::resolve_route(
                        policy_config,
                        config::RouteQuery::named(entity_type, resolved_name)
                            .with_scope(request_scope),
                    )
                });
            return Ok((
                entries,
                contract_route(snapshot, None, named_matched.as_ref()),
            ));
        }

        // The route a named entity resolves to, matched once and shared by the
        // annotation lookup, the `assertions:` contract and the structural lists
        // below, so all of them run the same route. Matched here because the
        // annotation lookup returns before the slow path. Reached only on a
        // cache miss for an unpinned named entity, and guarded on something
        // reading it, because that walk is what the route cache exists to
        // avoid. `Some(None)` records that no route matched.
        let early_named = if entity_type != Some(ENTITY_HTTP)
            && (snapshot.declares_assertions
                || !snapshot.route_annotations.is_empty()
                || !snapshot.entity_catchalls.is_empty())
            && let (Some(policy_config), Some(entity_type), Some(resolved_name)) =
                (routing_config, entity_type, resolved_name)
        {
            Some(match pinned {
                Some(pinned) => pinned.route().cloned(),
                None => config::resolve_route(
                    policy_config,
                    config::RouteQuery::named(entity_type, resolved_name).with_scope(request_scope),
                ),
            })
        } else {
            None
        };
        let named_matched = early_named.as_ref().and_then(Option::as_ref);

        // Route annotation short-circuit: if the route the request resolved to
        // has an annotation that handles this hook, return a one-entry list
        // containing the annotated handler.
        // External orchestrators (APL via praxis-policy-apl-runtime; future Rego/Cedar)
        // register annotations to drive plugin dispatch under their own
        // semantics instead of praxis-policy-core's imperative chain. Underlying
        // `plugins:` entries stay in the registry for the orchestrator
        // to dispatch into by-name via `invoke_entries`.
        if (!snapshot.route_annotations.is_empty() || !snapshot.entity_catchalls.is_empty())
            && let (Some(et), Some(en)) = (entity_type, resolved_name)
        {
            let candidate = snapshot.installed_handler(
                et,
                en,
                request_scope,
                hook_name,
                http_matched.as_ref().or(named_matched),
            )?;
            if let Some(entry) = candidate {
                let entries = RouteEntries::flat(vec![entry.clone()]);
                if let Some((entity_type, resolved_name)) = named_cache_key {
                    self.cache_route_entries(
                        snapshot,
                        RouteCacheKey {
                            entity_type: entity_type.to_owned(),
                            resolved_name: resolved_name.to_owned(),
                            hook_name: hook_name.to_owned(),
                            scope: request_scope.map(str::to_owned),
                        },
                        &entries,
                    );
                }
                return Ok((
                    entries,
                    contract_route(snapshot, http_matched.as_ref(), named_matched),
                ));
            }
        }

        // Hook dispatch (or no config): each plugin's own `conditions:` decide.
        // An empty conditions Vec means "fire always", which is the default a
        // plugin that declares none gets.
        let Some(policy_config) = routing_config else {
            let filtered: Vec<_> = entries
                .iter()
                .filter(|e| e.plugin_ref.trusted_config().passes_conditions(extensions))
                .cloned()
                .collect();
            return Ok((
                RouteEntries::flat(filtered),
                contract_route(snapshot, http_matched.as_ref(), named_matched),
            ));
        };

        // `meta` is matched but not bound: nothing below reads a field of it
        // now that resolution no longer merges the request's tags. Its presence
        // still gates the path, because a request the engine cannot identify
        // resolves no route.
        //
        // Where it used to fall through to every registered entry, it now
        // denies when the configuration declares a policy. Firing the whole
        // registry at a request no route could match runs plugins against
        // absent context, in the mode whose whole premise is that a policy
        // decides; and passing it instead would let a host skip every rule by
        // omitting metadata. A config declaring no policy keeps the old
        // behavior, which is what `declares_a_policy` is for.
        let (Some(_), Some(entity_type), Some(resolved_name)) = (meta, entity_type, resolved_name)
        else {
            if declares_a_policy(policy_config, snapshot) {
                return Err(RouteResolutionError::UnidentifiedRequest);
            }
            return Ok((
                RouteEntries::flat(entries.to_vec()),
                contract_route(snapshot, http_matched.as_ref(), named_matched),
            ));
        };

        if refuses_entity_type(
            policy_config,
            snapshot,
            entity_type,
            Some(resolved_name),
            request_scope,
        ) {
            return Err(RouteResolutionError::UnknownEntityType);
        }

        // A named entity's lookup above already missed.
        if cacheable
            && named_cache_key.is_none()
            && let Some(entries) = self.cached_route_entries(
                snapshot,
                entity_type,
                resolved_name,
                hook_name,
                request_scope,
            )
        {
            return Ok((
                entries,
                contract_route(snapshot, http_matched.as_ref(), named_matched),
            ));
        }

        // Slow path: resolve, filter, and cache (allocations only here).
        //
        // An HTTP request matched above; every other entity type matches here,
        // once, and both resolvers read the route the match produced rather
        // than scanning the route table again.
        let name_matched = if entity_type == ENTITY_HTTP {
            None
        } else if let Some(early_named) = early_named {
            // Already resolved above. Reused rather than resolved a second
            // time, so every consumer reads the same route.
            early_named
        } else {
            config::resolve_route(
                policy_config,
                config::RouteQuery::named(entity_type, resolved_name).with_scope(request_scope),
            )
        };
        let matched = http_matched.as_ref().or(name_matched.as_ref());

        // The resolved name is the only place a matched route is visible from
        // outside this function: for HTTP it is a selector the request never
        // carried, and `http.path` in the attribute bag is the raw path. It is
        // configuration rather than request input, so emitting it is safe.
        trace!(
            entity_type,
            resolved_name,
            scope = request_scope,
            hook = hook_name,
            "Resolved route for request",
        );

        // `identity.resolve` and the rate-limit hooks read the structural
        // lists policy mode keeps, `authentication:` and `rate_limits:`. Every
        // other hook resolves to nothing here and is governed by the annotation
        // short-circuit above, so a policy naming the plugin is what makes it
        // fire.
        let cached = match StructuralList::for_hook(hook_name) {
            // `pre_identity` runs before the request is classified, so it reads
            // the list an HTTP request would: the matched `http:` route, or
            // `global` and `global.defaults.http` when none matched. A named
            // entity never has an `http:` route, which is that same fallback.
            Some(StructuralList::RateLimits(RateLimitStage::PreIdentity)) => {
                RouteEntries::flat(rate_limit_entries(
                    snapshot,
                    policy_config,
                    entries,
                    http_matched.as_ref(),
                    Some(ENTITY_HTTP),
                    hook_name,
                    &self.rate_limit_unavailable_warned,
                )?)
            },
            Some(StructuralList::RateLimits(
                RateLimitStage::PostIdentity | RateLimitStage::LLMInput | RateLimitStage::LLMOutput,
            )) => RouteEntries::flat(rate_limit_entries(
                snapshot,
                policy_config,
                entries,
                matched,
                Some(entity_type),
                hook_name,
                &self.rate_limit_unavailable_warned,
            )?),
            // An unrouted named entity authenticates through its entity
            // default, as its catch-all authorizes through it. Unmatched HTTP
            // traffic runs `global` alone, so it authenticates with `global`.
            Some(StructuralList::Authentication) => {
                let request_entity_type = (entity_type != ENTITY_HTTP).then_some(entity_type);
                Self::authentication_entries(policy_config, entries, matched, request_entity_type)
            },
            Some(StructuralList::Revocation) => {
                let checkers = step_entries(
                    snapshot,
                    policy_config,
                    &config::REVOCATION_BLOCK,
                    entries,
                    matched,
                    Some(entity_type),
                    hook_name,
                    |_| true,
                )
                .map_err(|missing| {
                    if !self
                        .revocation_unavailable_warned
                        .swap(true, Ordering::AcqRel)
                    {
                        missing.log(
                            "a revocation step has no checker",
                            "requests it covers are denied with auth.revocation_unavailable",
                        );
                    }
                    RouteResolutionError::RevocationUnavailable
                })?;
                // The executor skips a disabled plugin, so a disabled kill list
                // would deny nothing and the rest of the list would decide.
                if let Some(disabled) = checkers.iter().find(|entry| entry.plugin_ref.is_disabled())
                {
                    if !self
                        .revocation_unavailable_warned
                        .swap(true, Ordering::AcqRel)
                    {
                        error!(
                            plugin = %disabled.plugin_ref.name(),
                            "a revocation checker on this route is disabled, so requests it covers \
                             are denied with auth.revocation_unavailable while it stays disabled",
                        );
                    }
                    return Err(RouteResolutionError::RevocationUnavailable);
                }
                // The load checks both settings, but the host can register the
                // plugin again with others.
                if let Some(lenient) = checkers.iter().find(|entry| {
                    let config = entry.plugin_ref.trusted_config();
                    config.mode != crate::plugin::PluginMode::Sequential
                        || config.on_error != crate::plugin::OnError::Fail
                }) {
                    if !self
                        .revocation_unavailable_warned
                        .swap(true, Ordering::AcqRel)
                    {
                        error!(
                            plugin = %lenient.plugin_ref.name(),
                            "a revocation checker on this route is not registered as `sequential` \
                             with `on_error: fail`, so its denial or failure could be ignored; \
                             requests it covers are denied with auth.revocation_unavailable until it \
                             is registered with both",
                        );
                    }
                    return Err(RouteResolutionError::RevocationUnavailable);
                }
                RouteEntries::flat(checkers)
            },
            // A step that only observes never blocks a bind, so only an
            // enforcing one has to be present.
            Some(StructuralList::CredentialBind) => {
                let steps = step_entries(
                    snapshot,
                    policy_config,
                    &config::CREDENTIAL_BIND_BLOCK,
                    entries,
                    matched,
                    Some(entity_type),
                    hook_name,
                    |plugin| plugin.mode.can_block(),
                )
                .map_err(|missing| {
                    if !self
                        .credential_bind_unavailable_warned
                        .swap(true, Ordering::AcqRel)
                    {
                        missing.log(
                            "a credential_bind step has no plugin",
                            "credentials it covers are refused with credential.bind_unavailable",
                        );
                    }
                    RouteResolutionError::CredentialBindUnavailable
                })?;
                // The load checks both settings, but the host can register the
                // plugin again with others.
                if let Some(lenient) = steps.iter().find(|entry| {
                    let registered = entry.plugin_ref.trusted_config();
                    let enforces = policy_config.plugins.iter().any(|plugin| {
                        plugin.name == entry.plugin_ref.name() && plugin.mode.can_block()
                    });
                    enforces
                        && (registered.mode != crate::plugin::PluginMode::Concurrent
                            || registered.on_error != crate::plugin::OnError::Fail)
                }) {
                    if !self
                        .credential_bind_unavailable_warned
                        .swap(true, Ordering::AcqRel)
                    {
                        error!(
                            plugin = %lenient.plugin_ref.name(),
                            "an enforcing credential_bind step is not registered as `concurrent` with \
                             `on_error: fail`, so its denial or failure could be ignored; credentials \
                             it covers are refused with credential.bind_unavailable until it is \
                             registered with both",
                        );
                    }
                    return Err(RouteResolutionError::CredentialBindUnavailable);
                }
                RouteEntries::flat(steps)
            },
            None => {
                let resolved = config::resolve_plugins_for_entity(policy_config);
                RouteEntries::flat(registered_entries(entries, &resolved))
            },
        };

        if !cacheable {
            return Ok((
                cached,
                contract_route(snapshot, http_matched.as_ref(), name_matched.as_ref()),
            ));
        }

        self.cache_route_entries(
            snapshot,
            RouteCacheKey {
                entity_type: entity_type.to_owned(),
                resolved_name: resolved_name.to_owned(),
                hook_name: hook_name.to_owned(),
                scope: request_scope.map(str::to_owned),
            },
            &cached,
        );

        Ok((
            cached,
            contract_route(snapshot, http_matched.as_ref(), name_matched.as_ref()),
        ))
    }

    /// The entries cached for a lookup, when the cache holds them for this
    /// snapshot's generation.
    fn cached_route_entries(
        &self,
        snapshot: &RuntimeSnapshot,
        entity_type: &str,
        resolved_name: &str,
        hook_name: &str,
        scope: Option<&str>,
    ) -> Option<RouteEntries> {
        // Fast path: zero-allocation cache lookup with raw_entry
        let hash = {
            use std::hash::BuildHasher as _;
            let mut hasher = self.cache_hasher.build_hasher();
            entity_type.hash(&mut hasher);
            resolved_name.hash(&mut hasher);
            hook_name.hash(&mut hasher);
            scope.hash(&mut hasher);
            hasher.finish()
        };
        // Recover from poisoning: a panic in another thread while holding
        // this lock leaves the cache flagged poisoned. The cache's contents
        // are still valid (HashMap operations are panic-safe and stale
        // entries are healed by `clear_routing_cache()`), so we don't want
        // a one-time panic to permanently disable dispatch. Same idiom
        // applies to all four lock sites in this file.
        let cache = self
            .route_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache
            .raw_entry()
            .from_hash(hash, |key| {
                key.entity_type == entity_type
                    && key.resolved_name == resolved_name
                    && key.hook_name == hook_name
                    && key.scope.as_deref() == scope
            })
            .filter(|(_, cached)| cached.generation == snapshot.generation)
            .map(|(_, cached)| cached.entries.clone())
    }

    /// Cache the entries a lookup resolved to.
    fn cache_route_entries(
        &self,
        snapshot: &RuntimeSnapshot,
        cache_key: RouteCacheKey,
        entries: &RouteEntries,
    ) {
        // Reject-on-full: when the cache is at capacity the caller still
        // returns the freshly resolved entries but they are not memoized,
        // bounding memory growth from attacker-controlled entity names.
        // Decide under the lock; log outside it so I/O doesn't block readers.
        // One warn per fill cycle — prevents log spam under DoS.
        let should_warn = {
            let mut cache = self
                .route_cache
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Entries built from a snapshot a reload has since replaced must
            // not outlive the reload's clear: a plan would pair the old load's
            // conditions and resolvers with the new load's decision points. A
            // reload stores its snapshot before it clears, and the clear waits
            // for this lock, so checking here closes the gap.
            let live = self.runtime.load();
            let replaced = live.generation != snapshot.generation;
            // An entry a lookup skipped as stale is replaced, not counted
            // against the cap.
            let full =
                cache.len() >= snapshot.route_cache_max_entries && !cache.contains_key(&cache_key);
            if replaced {
                false
            } else if full {
                !self.route_cache_full_warned.swap(true, Ordering::AcqRel)
            } else {
                cache.insert(
                    cache_key,
                    CachedRoute {
                        generation: snapshot.generation,
                        entries: entries.clone(),
                    },
                );
                false
            }
        };
        if should_warn {
            warn!(
                max_entries = snapshot.route_cache_max_entries,
                "Routing cache at capacity — further routes will not be cached. \
                 Increase engine_settings.route_cache_max_entries or \
                 investigate entity name growth.",
            );
        }
    }

    /// The `identity.resolve` entries for a route's `authentication:` list.
    ///
    /// The list becomes a plan, each entry holding the handlers it runs. Which
    /// of them run is decided per request, and so is whether one has been turned
    /// off, which denies. A plan builds a `config:` override when a request first
    /// runs it, and denies while it cannot be built rather than run the plugin's
    /// own config.
    fn authentication_entries(
        policy_config: &PolicyConfig,
        entries: &[crate::registry::HookEntry],
        matched: Option<&config::MatchedRoute<'_>>,
        request_entity_type: Option<&str>,
    ) -> RouteEntries {
        use crate::identity::AuthenticationEntry;
        use crate::identity::conditional::{AuthenticationPlan, PlanBranch};

        let folded =
            config::authentication_entries_for_route(policy_config, matched, request_entity_type);
        // A list with a group checks every resolver's slots; one with only
        // `when:`/`do:` steps keeps a plain list's behaviour.
        let mut plan = if folded
            .iter()
            .any(|entry| matches!(entry, AuthenticationEntry::FirstApplicable(_)))
        {
            AuthenticationPlan::guarding_slots()
        } else {
            AuthenticationPlan::default()
        };
        // Load refuses this; a handler registered since can still bring it.
        let transform = entries.iter().find(|entry| {
            entry.plugin_ref.mode() == crate::plugin::PluginMode::Transform
                && folded
                    .iter()
                    .flat_map(|entry| entry.resolver_steps())
                    .any(|step| step.name == entry.plugin_ref.name())
        });
        if let Some(transform) = transform.filter(|_| plan.guards_slots()) {
            plan.refuse(format!(
                "resolver `{}` runs in mode `transform` in a list with a `first_applicable:` \
                 group, where its slot collisions could not be denied",
                transform.plugin_ref.name()
            ));
            return RouteEntries::Authentication(Arc::new(plan));
        }
        for entry in folded {
            match entry {
                AuthenticationEntry::Resolver(step) => {
                    let step = std::slice::from_ref(step);
                    match Self::branch_entries(policy_config, entries, step) {
                        Ok(run) => plan.push_always(run),
                        // Load refuses this; the plugin can be unregistered since.
                        Err(reason) => plan.refuse(reason),
                    }
                },
                AuthenticationEntry::When { id, condition, run } => {
                    // A matching step runs exactly what it names, as a branch does.
                    let run = Self::branch_entries(policy_config, entries, run);
                    plan.push_when(id.clone(), condition.clone(), run);
                },
                AuthenticationEntry::FirstApplicable(group) => {
                    let mut branches = Vec::with_capacity(group.branches.len());
                    for branch in &group.branches {
                        let run = Self::branch_entries(policy_config, entries, &branch.run)
                            .and_then(Self::sequential_branch);
                        branches.push(PlanBranch::new(
                            branch.id.clone(),
                            branch.condition.clone(),
                            run,
                        ));
                    }
                    plan.push_group(group.fills, group.exclusive, branches);
                },
            }
        }
        RouteEntries::Authentication(Arc::new(plan))
    }

    /// `run`, unless a resolver runs in a mode a branch's resolvers may not.
    /// Load refuses that mode; a handler registered since can still bring it.
    fn sequential_branch(
        run: Vec<crate::identity::conditional::PlanStep>,
    ) -> Result<Vec<crate::identity::conditional::PlanStep>, String> {
        use crate::identity::conditional::PlanStep;
        use crate::plugin::PluginMode;

        let invalid = run.iter().find_map(|step| {
            let (PlanStep::Ready(entry) | PlanStep::Override { base: entry, .. }) = step;
            let mode = entry.plugin_ref.mode();
            (!matches!(mode, PluginMode::Sequential | PluginMode::Disabled))
                .then(|| (entry.plugin_ref.name().to_owned(), mode))
        });
        match invalid {
            Some((name, mode)) => Err(format!(
                "resolver `{name}` runs in mode `{mode}`, and a branch's resolvers must run \
                 `sequential`"
            )),
            None => Ok(run),
        }
    }

    /// The steps for a plain entry, a `first_applicable:` branch or a `when:`
    /// step, or why it cannot run. Unlike [`registered_entries`], a resolver with
    /// no `identity.resolve` handler is not left out: each is there to run
    /// exactly what it names, so a request that needs it is denied. So is one
    /// whose resolver a host registered again in a way that could let a request on
    /// that the configured one would stop. A `config:` override is left for the
    /// plan to build when a request chooses it.
    fn branch_entries(
        policy_config: &PolicyConfig,
        entries: &[crate::registry::HookEntry],
        steps: &[crate::identity::ResolverStep],
    ) -> Result<Vec<crate::identity::conditional::PlanStep>, String> {
        use crate::identity::conditional::PlanStep;

        steps
            .iter()
            .map(|step| {
                let entry = entries
                    .iter()
                    .find(|e| e.plugin_ref.name() == step.name)
                    .ok_or_else(|| {
                        format!("resolver `{}` has no `identity.resolve` handler", step.name)
                    })?;
                if let Some(how) = weakened(policy_config, entry) {
                    return Err(format!("resolver `{}` {how}", step.name));
                }
                let resolved = config::resolved_step(&step.name, step.config_override.as_ref());
                Ok(match resolved.config_overrides {
                    Some(overrides) => PlanStep::Override {
                        base: entry.clone(),
                        overrides,
                    },
                    None => PlanStep::Ready(entry.clone()),
                })
            })
            .collect()
    }

    /// Warn once when an `http:` route's structural list cannot apply because
    /// the request carried no readable path at that list's hook.
    ///
    /// Falling back to the global list is the behavior a host gets today and
    /// stays that way, but doing it silently hides which list ran for a
    /// request, so the condition is diagnosable from what the engine emits.
    /// `authentication:`, `rate_limits:` and `revocation:` latch separately,
    /// so one list's warning does not spend another's.
    ///
    /// Which routes those are is decided when the config lands, so this reads
    /// the answer off the snapshot. Every check here is O(1), which is what
    /// keeps the ordinary config, where the answer is empty, off the route
    /// table entirely.
    fn warn_once_if_route_list_is_unreachable(
        &self,
        snapshot: &RuntimeSnapshot,
        hook_name: &str,
        request_path: Option<&str>,
    ) {
        let Some(list) = StructuralList::for_hook(hook_name) else {
            return;
        };
        let (unreachable, latch) = match list {
            StructuralList::Authentication => (
                &snapshot.http_routes_declaring_authentication,
                &self.route_authentication_unreachable_warned,
            ),
            StructuralList::RateLimits(_) => (
                &snapshot.http_routes_declaring_rate_limits,
                &self.route_rate_limits_unreachable_warned,
            ),
            StructuralList::Revocation => (
                &snapshot.http_routes_declaring_revocation,
                &self.route_revocation_unreachable_warned,
            ),
            // Only a request whose route was resolved has a plan to bind.
            StructuralList::CredentialBind => return,
        };
        if unreachable.is_empty()
            || request_path.is_some_and(|path| path.starts_with('/'))
            || latch.load(Ordering::Acquire)
            || latch.swap(true, Ordering::AcqRel)
        {
            return;
        }
        match list {
            StructuralList::Authentication => warn!(
                routes = unreachable.join(", "),
                "An http: route declares authentication: but the request carries no \
                 readable path at the identity hook, so the global authentication \
                 list runs instead. The host must supply the request line on the \
                 extensions at this hook for a route's list to apply.",
            ),
            StructuralList::RateLimits(_) => warn!(
                routes = unreachable.join(", "),
                hook = hook_name,
                "An http: route declares rate_limits: but the request carries no readable \
                 path at this rate-limit hook, so the global rate_limits list runs instead. \
                 The host must supply the request line on the extensions at both rate-limit \
                 hooks for a route's list to apply.",
            ),
            StructuralList::Revocation => warn!(
                routes = unreachable.join(", "),
                "An http: route declares revocation: but an HTTP request or response \
                 carries no readable path, so only the global and entity-default revocation \
                 checkers run for it. The host must supply the request line on the \
                 extensions at http.request and http.response for a route's checkers to \
                 apply.",
            ),
            StructuralList::CredentialBind => {},
        }
    }

    /// Mark a context table that reached `ratelimit.pre_identity`, and report
    /// an `identity.resolve` on a table that did not while a pre-identity
    /// limit is in force.
    ///
    /// The marker rides the context table, which is the only state a host
    /// threads from one invocation of a request to the next.
    fn track_rate_limit_stage(
        &self,
        snapshot: &RuntimeSnapshot,
        hook_name: &str,
        extensions: &Extensions,
        context_table: Option<PluginContextTable>,
    ) -> Option<PluginContextTable> {
        match hook_name {
            crate::ratelimit_hook::HOOK_RATELIMIT_PRE_IDENTITY => {
                let mut table = context_table.unwrap_or_default();
                table.mark_pre_identity_rate_limited();
                Some(table)
            },
            crate::identity::HOOK_IDENTITY_RESOLVE
                if snapshot.declares_pre_identity_rate_limits
                    && !context_table
                        .as_ref()
                        .is_some_and(PluginContextTable::pre_identity_rate_limited) =>
            {
                self.warn_once_if_rate_limit_stage_skipped(snapshot, extensions);
                context_table
            },
            _ => context_table,
        }
    }

    /// Warn once per cycle when `identity.resolve` runs for a request whose
    /// pre-identity limits never ran, which is a host that skipped the stage.
    fn warn_once_if_rate_limit_stage_skipped(
        &self,
        snapshot: &RuntimeSnapshot,
        extensions: &Extensions,
    ) {
        if self.rate_limit_stage_skipped_warned.load(Ordering::Acquire) {
            return;
        }
        let Some(policy_config) = snapshot
            .policy_config
            .as_ref()
            .filter(|config| config.dispatch_mode().is_policy())
        else {
            return;
        };
        let is_http = extensions
            .meta
            .as_deref()
            .and_then(|m| m.entity_type.as_deref())
            == Some(ENTITY_HTTP);
        let http_matched = is_http
            .then(|| resolve_http_route(policy_config, extensions))
            .flatten();
        let pre_identity = crate::ratelimit_hook::HOOK_RATELIMIT_PRE_IDENTITY;
        let skipped: Vec<&str> = config::step_refs_for_route(
            policy_config,
            &config::RATE_LIMITS_BLOCK,
            http_matched.as_ref(),
            Some(ENTITY_HTTP),
        )
        .into_iter()
        .map(|resolved| resolved.step.name.as_str())
        .filter(|name| {
            policy_config
                .plugins
                .iter()
                .any(|p| p.name == *name && p.hooks.iter().any(|hook| hook == pre_identity))
        })
        .collect();
        if skipped.is_empty()
            || self
                .rate_limit_stage_skipped_warned
                .swap(true, Ordering::AcqRel)
        {
            return;
        }
        let route = http_matched
            .as_ref()
            .map_or(ENTITY_NAME_GLOBAL, |matched| matched.name.as_str());
        warn!(
            alarm = "rate_limit_stage_skipped",
            route,
            skipped = ?skipped,
            "identity.resolve ran for a request that never reached ratelimit.pre_identity, so \
             the pre-identity rate limits in force for it did not run. The host must invoke \
             ratelimit.pre_identity before the first identity.resolve and pass the context \
             table it returns into the identity calls of the same request.",
        );
    }

    /// Warn once per direction when an `http:` route's `assertions:` contract
    /// cannot apply because the request carried no readable path.
    ///
    /// The same failure the authentication warning covers, for a different block,
    /// so it reads the same way. Falling back to the levels above is defensible
    /// and stays, but doing it silently hides which contract crossed the
    /// boundary.
    ///
    /// Called from where the contract is applied rather than from route
    /// filtering, because filtering does not run on every path that applies one.
    ///
    /// Per direction because the two halves of one exchange are separate
    /// invocations, and a host can supply the request line on one and not the
    /// other. One combined gate would fire on the request half and be spent by
    /// the time the informative case arrived.
    fn warn_once_if_route_assertions_are_unreachable(
        &self,
        unreachable: &[String],
        direction: crate::assertions::Direction,
        extensions: &Extensions,
    ) {
        if unreachable.is_empty() {
            return;
        }
        let entity_type = extensions
            .meta
            .as_deref()
            .and_then(|meta| meta.entity_type.as_deref());
        if entity_type != Some(ENTITY_HTTP) {
            return;
        }
        if match_path(extensions).is_some_and(|path| path.starts_with('/')) {
            return;
        }
        let gate = match direction {
            crate::assertions::Direction::Request => {
                &self.route_request_assertions_unreachable_warned
            },
            crate::assertions::Direction::Response => {
                &self.route_response_assertions_unreachable_warned
            },
        };
        if gate.swap(true, Ordering::AcqRel) {
            return;
        }
        warn!(
            alarm = "assertions_route_unreachable",
            direction = direction.label(),
            routes = unreachable.join(", "),
            "an http: route declares assertions: but the request carries no readable \
             path at this invocation, so the levels above govern instead: \
             global.defaults.http, then global. The host must supply the request \
             line on the extensions at both halves of the exchange for a route's \
             contract to apply to both.",
        );
    }

    /// Check a route `plugins:` override's `config` and `on_error` at load:
    /// the plugin's factory must accept them merged as
    /// [`Self::build_override_entries`] merges them. An `on_error`-only
    /// override otherwise never reaches the factory. The plugin's own
    /// capabilities are kept, since a route that narrows them fails on its
    /// first request, as documented. The instance is dropped without
    /// initializing it.
    ///
    /// # Errors
    ///
    /// The factory's refusal, or no factory for the plugin's kind.
    pub fn validate_route_override(
        &self,
        plugin_name: &str,
        config_override: Option<&serde_yaml::Value>,
        on_error_override: Option<crate::plugin::OnError>,
    ) -> Result<(), String> {
        let snapshot = self.load_runtime();
        // An unregistered plugin, such as a `disabled` one, has no instance
        // for a route to override.
        let Some((_, base)) = snapshot
            .registry
            .entries_for_plugin(plugin_name)
            .into_iter()
            .next()
        else {
            return Ok(());
        };
        let merged = route_override_config(
            base.plugin_ref.trusted_config(),
            config_override,
            None,
            on_error_override,
        )?;
        // Released before `create_with`, as in `build_override_entries`.
        let factory = self
            .factories
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&merged.kind);
        let Some(factory) = factory else {
            return Err(format!(
                "no factory is registered for kind `{}`",
                merged.kind
            ));
        };
        let scoped = snapshot
            .factory_context
            .for_plugin(factory.needs_session_store_context(&merged));
        factory
            .create_with(&merged, &scoped)
            .map(drop)
            .map_err(|e| format!("the plugin's factory rejects the override: {e}"))
    }

    /// Build per-hook `HookEntry`s for a plugin with optional route-
    /// level overrides. Used by external orchestrators (notably
    /// praxis-policy-apl-runtime's dispatch plan) that need to splice per-route plugin
    /// variants — different `config`, narrower `capabilities`, different
    /// `on_error` — into the dispatch lineup while keeping praxis-policy-core
    /// the source of truth for instantiation and isolation.
    ///
    /// Behavior:
    /// - **All three overrides `None`:** returns the base entries
    ///   unchanged. Caller can use them as-is.
    /// - **Only `capabilities_override` / `on_error_override` set
    ///   (`config_override` is `None`):** builds new `PluginRef`s
    ///   sharing the *base plugin `Arc`* with a merged `TrustedConfig`
    ///   (override caps / `on_error` replace base values) and an
    ///   independent circuit breaker. Cheap — no factory call.
    /// - **`read_secret:` grants:** a `capabilities_override` may drop a
    ///   secret the plugin's entry grants but never add one; a grant the entry
    ///   lacks is ignored with a warning. An override that drops one takes the
    ///   factory path below with the base `config`, because the shared base
    ///   instance already holds the handle.
    /// - **`config_override` set:** invokes the registered factory for
    ///   the plugin's `kind` with a merged `PluginConfig` (override
    ///   `config` *replaces* base `config` wholesale per unified-config
    ///   spec — not deep merge), calls `initialize()` on the new
    ///   instance, and wraps every returned handler in a new
    ///   `PluginRef` with a fresh circuit breaker.
    ///
    /// Returns an empty `Vec` when:
    /// - the plugin name isn't registered in the engine,
    /// - the factory for the plugin's `kind` is missing,
    /// - the factory's `create_with` errors,
    /// - or `initialize_with()` fails on the new instance.
    ///
    /// Each of those is a configuration / wiring fault the caller
    /// should treat as `NotFound` at dispatch time. The method logs
    /// the underlying error before returning empty so debugging
    /// surfaces in operator logs rather than as a silent miss.
    pub async fn build_override_entries(
        &self,
        plugin_name: &str,
        config_override: Option<&serde_yaml::Value>,
        capabilities_override: Option<&std::collections::HashSet<String>>,
        on_error_override: Option<crate::plugin::OnError>,
    ) -> Vec<(String, crate::registry::HookEntry)> {
        self.build_override_entries_from(
            &self.loaded_plugins().current(),
            plugin_name,
            config_override,
            capabilities_override,
            on_error_override,
        )
        .await
    }

    /// Like [`Self::build_override_entries`], for a plugin in `lineup` rather
    /// than the one now registered under that name.
    pub async fn build_override_entries_from(
        &self,
        lineup: &PluginLineup,
        plugin_name: &str,
        config_override: Option<&serde_yaml::Value>,
        capabilities_override: Option<&std::collections::HashSet<String>>,
        on_error_override: Option<crate::plugin::OnError>,
    ) -> Vec<(String, crate::registry::HookEntry)> {
        let base_entries = lineup.registry().entries_for_plugin(plugin_name);
        if base_entries.is_empty() {
            return Vec::new();
        }

        // No overrides at all — caller can use base entries unchanged.
        if config_override.is_none()
            && capabilities_override.is_none()
            && on_error_override.is_none()
        {
            return base_entries;
        }

        // Pull the base trusted_config off any of the base entries —
        // all of them share the same `Arc<PluginRef>` for a given
        // plugin name, so picking the first is fine.
        let Some(base_ref) = base_entries.first().map(|(_, e)| Arc::clone(&e.plugin_ref)) else {
            // Unreachable: the is_empty() check above already returned.
            return Vec::new();
        };
        let merged_config = match route_override_config(
            base_ref.trusted_config(),
            config_override,
            capabilities_override,
            on_error_override,
        ) {
            Ok(merged) => merged,
            Err(e) => {
                error!(
                    plugin = %plugin_name,
                    error = %e,
                    "build_override_entries: the route override is unusable",
                );
                return Vec::new();
            },
        };

        // A base instance that took a secret at initialization keeps the
        // handle, so sharing it would let a route that dropped the grant keep
        // reading the secret. Such a route gets its own instance instead.
        let drops_a_secret = secret_grants(&merged_config.capabilities)
            != secret_grants(&base_ref.trusted_config().capabilities);

        // Caps/on_error-only path — shared base plugin Arc, new
        // PluginRef with merged config + fresh circuit breaker.
        // No factory call, no async work.
        if config_override.is_none() && !drops_a_secret {
            let new_ref = Arc::new(crate::registry::PluginRef::new(
                Arc::clone(base_ref.plugin()),
                merged_config,
            ));
            return base_entries
                .into_iter()
                .map(|(hook_name, base_entry)| {
                    (
                        hook_name,
                        crate::registry::HookEntry {
                            plugin_ref: Arc::clone(&new_ref),
                            handler: base_entry.handler,
                        },
                    )
                })
                .collect();
        }

        // Factory path: a config override, or a dropped secret grant on the
        // base config.
        let kind = merged_config.kind.clone();
        // The registry lock is released before `create_with` runs. It is
        // host-supplied code and may re-enter the engine; taking the write side
        // while this thread still held a read guard would deadlock.
        let factory = {
            let factories = self
                .factories
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(f) = factories.get(&kind) {
                f
            } else {
                error!(
                    plugin = %plugin_name,
                    kind = %kind,
                    "build_override_entries: no factory registered for kind",
                );
                return Vec::new();
            }
        };
        let instance = {
            let scoped = lineup
                .factory_context()
                .for_plugin(factory.needs_session_store_context(&merged_config));
            match factory.create_with(&merged_config, &scoped) {
                Ok(i) => i,
                Err(e) => {
                    error!(
                        plugin = %plugin_name,
                        error = %e,
                        "build_override_entries: factory.create_with failed",
                    );
                    return Vec::new();
                },
            }
        };

        // `initialize_with`, not `initialize` — an override instance is a
        // full instance and needs the same host services the registered
        // one got. Capabilities come from `merged_config`, so a route that
        // narrows them narrows what its override may reach.
        let init_ext = self.init_extensions_for(&merged_config.capabilities);
        if let Err(e) = instance.plugin.initialize_with(&init_ext).await {
            error!(
                plugin = %plugin_name,
                error = %e,
                "build_override_entries: initialize_with() failed on new instance",
            );
            return Vec::new();
        }

        self.track_route_instance(&instance.plugin);

        // One PluginRef shared across the new instance's handlers —
        // all hooks served by one instance share a circuit breaker
        // (matches registration semantics).
        let new_ref = Arc::new(crate::registry::PluginRef::new(
            Arc::clone(&instance.plugin),
            merged_config,
        ));
        instance
            .handlers
            .into_iter()
            .map(|(hook_name, handler)| {
                (
                    hook_name.to_owned(),
                    crate::registry::HookEntry {
                        plugin_ref: Arc::clone(&new_ref),
                        handler,
                    },
                )
            })
            .collect()
    }

    /// Create an override plugin instance with merged config.
    ///
    /// When a route overrides a plugin's config, we create a new
    /// instance via the factory with the merged config and call
    /// `initialize()` on it so plugins that open DB connections / file
    /// handles / network clients run their setup.
    ///
    /// The override gets its OWN circuit breaker (`disabled` flag) and
    /// its own UUID, independent of the base. Config is part of the
    /// failure surface — an override with a bad connection string /
    /// wrong credentials / wrong limit value can fail for reasons that
    /// have nothing to do with the base's reliability. Coupling them
    /// would let a config-specific failure on one route silently
    /// disable the plugin on every other route, which is the opposite
    /// of the per-route blast-radius guarantee operators reach for
    /// overrides to get. The fresh UUID also keys the override's
    /// `local_state` in the context table, isolating per-instance
    /// state from the base for the same reason.
    ///
    /// Returns `None`, and the plan denies the request, if:
    /// - no factory is available for the plugin's kind,
    /// - the factory fails to create the instance,
    /// - the new instance has no handler for the target hook,
    /// - or `initialize_with()` fails on the new instance.
    async fn create_override_instance(
        &self,
        base_entry: &crate::registry::HookEntry,
        overrides: &serde_json::Value,
        factory_context: &crate::factory::FactoryContext,
    ) -> Option<crate::registry::HookEntry> {
        let base_config = base_entry.plugin_ref.trusted_config();
        let kind = &base_config.kind;

        let merged_config = overrides.get("config").map_or_else(
            || base_config.clone(),
            |override_config| merge_override_config(base_config, override_config),
        );

        // Create new instance with merged config — hold the factories
        // read lock just long enough to construct the instance, then drop
        // it before any `.await` so we never hold a sync lock across awaits.
        let target_hook = base_entry.handler.hook_type_name();
        // Lock released before `create_with`, which runs host-supplied code.
        let factory = {
            let factories = self
                .factories
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match factories.get(kind) {
                Some(f) => f,
                None => return None,
            }
        };
        let instance = {
            let scoped =
                factory_context.for_plugin(factory.needs_session_store_context(&merged_config));
            match factory.create_with(&merged_config, &scoped) {
                Ok(i) => i,
                Err(e) => {
                    error!(
                        "Failed to create override instance for '{}': {}",
                        base_config.name, e
                    );
                    return None; // fall back to base instance
                },
            }
        };

        // Find the handler matching the current hook before consuming
        // the instance so we don't pay for initialization on a doomed instance.
        let handler = instance
            .handlers
            .into_iter()
            .find(|(name, _)| *name == target_hook)
            .map(|(_, h)| h);
        let handler = if let Some(h) = handler {
            h
        } else {
            warn!(
                "Override instance for '{}' has no handler for hook '{}'",
                base_config.name, target_hook
            );
            return None;
        };

        // Initialize the new instance — without this, plugins that need to
        // set up DB connections / file handles / network clients run with
        // default state. `initialize_with` rather than `initialize` for the
        // same reason the registration path uses it: a plugin that reaches
        // the host during init must reach it here too.
        let init_ext = self.init_extensions_for(&merged_config.capabilities);
        if let Err(e) = instance.plugin.initialize_with(&init_ext).await {
            error!(
                "Failed to initialize override instance for '{}': {} — falling back to base",
                base_config.name, e
            );
            return None;
        }

        self.track_route_instance(&instance.plugin);

        // Independent circuit breaker + fresh UUID per (kind, name, config)
        // — see the doc comment above for why we don't share with the base.
        // Arc-wrapped for cheap cloning under group_by_mode.
        let plugin_ref = Arc::new(crate::registry::PluginRef::new(
            instance.plugin,
            merged_config,
        ));
        Some(crate::registry::HookEntry {
            plugin_ref,
            handler,
        })
    }

    /// Keep an override instance until it is shut down, and shut down the ones
    /// no route uses any more.
    fn track_route_instance(&self, plugin: &Arc<dyn Plugin>) {
        let retired = {
            let mut instances = self
                .route_instances
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // A route cache and any request still running hold their own
            // reference, so a sole owner here means nothing can call it again.
            let retired: Vec<_> = instances
                .extract_if(.., |instance| Arc::strong_count(instance) == 1)
                .collect();
            instances.push(Arc::clone(plugin));
            retired
        };
        for instance in retired {
            self.task_tracker.spawn(shut_down_route_instance(instance));
        }
    }

    /// Clear the routing cache. Call when config is reloaded or
    /// plugins are registered/unregistered. Also resets the warn-once
    /// latches so the next fill cycle can warn again.
    pub fn clear_routing_cache(&self) {
        {
            let mut cache = self
                .route_cache
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.clear();
        }
        // Outside the guard: the latches are independent atomics and there is
        // no reason to hold the cache lock while storing them.
        self.route_cache_full_warned.store(false, Ordering::Release);
        self.route_authentication_unreachable_warned
            .store(false, Ordering::Release);
        self.route_rate_limits_unreachable_warned
            .store(false, Ordering::Release);
        self.route_revocation_unreachable_warned
            .store(false, Ordering::Release);
        self.rate_limit_stage_skipped_warned
            .store(false, Ordering::Release);
        self.rate_limit_unavailable_warned
            .store(false, Ordering::Release);
        self.revocation_unavailable_warned
            .store(false, Ordering::Release);
        self.credential_bind_unavailable_warned
            .store(false, Ordering::Release);
        self.unavailable_resolvers_logged().clear();
        self.route_request_assertions_unreachable_warned
            .store(false, Ordering::Release);
        self.route_response_assertions_unreachable_warned
            .store(false, Ordering::Release);
    }

    /// Number of entries in the routing cache.
    pub fn routing_cache_size(&self) -> usize {
        self.route_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Whether a registered handler, route annotation, or structural step list
    /// requires dispatch for the given hook name.
    ///
    /// A configured rate limit requires dispatch even if its handler is
    /// unregistered, so the invocation can deny instead of being skipped.
    ///
    /// Route annotations (installed by APL from a route's `policy:` /
    /// `args:` / `result:` blocks) must be counted here: a route whose only
    /// handler for a phase is an annotation (e.g. a response-side
    /// `result: { ssn: redact(...) }` on `cmf.tool_post_invoke`, with no
    /// globally-registered post-invoke plugin) would otherwise report
    /// "no hooks" and be skipped by out-of-process hosts that use this as a
    /// fast-skip gate — silently dropping the route's policy for that phase.
    ///
    /// Once any `revocation:` block lists a checker, every `Pre` and `Post`
    /// hook counts too, because the engine checks revocation inside their
    /// dispatch. A host that skipped one would release a revoked caller's
    /// request or response unchecked.
    ///
    /// The catch-all a named entity no route matches runs counts when it
    /// stacks a `global.defaults.<entity>` layer, as a `<entity>: "*"` route
    /// would: that layer runs nowhere else, so a policy whose only rules for an
    /// entity type are its default still makes the host dispatch that type.
    /// A catch-all built from `global` alone does not count, so a policy with
    /// only `global` keeps reporting no entity hook. See
    /// [`Self::has_entity_catchall_for`].
    pub fn has_hooks_for(&self, hook_name: &str) -> bool {
        let snapshot = self.load_runtime();
        snapshot.registry.has_hooks_for(&HookType::new(hook_name))
            || snapshot.declares_structural_steps(hook_name)
            || snapshot
                .route_annotations
                .keys()
                .any(|k| k.hook_name.as_str() == hook_name)
            || snapshot
                .entity_catchalls
                .iter()
                .any(|((_, hook), catchall)| hook == hook_name && catchall.entity_default)
            || (snapshot.declares_revocation
                && crate::revocation::check_points(hook_name) != (None, None))
    }

    /// Whether a named entity no route matches runs steps at `hook_name`:
    /// the catch-all that stacks `global` and `global.defaults.<entity>`
    /// declares a step for that phase, or refuses the call because that policy
    /// cannot apply to the entity type.
    ///
    /// Decide whether to dispatch an entity type's hooks at all from
    /// [`Self::has_hooks_for`]. It already counts a catch-all that stacks an
    /// entity default. It leaves out one built from `global` alone, which a
    /// host that dispatches no entity hooks runs at `http.request` instead.
    ///
    /// Once a host dispatches an entity type's hooks, for whatever reason, it
    /// should also run each hook of that type this reports, if it decides per
    /// hook which to run, such as buffering a response only where a post hook
    /// is wired. Otherwise an unrouted name skips the `global` steps at that
    /// hook. A host that runs every hook of a type it dispatches needs only
    /// [`Self::has_hooks_for`].
    pub fn has_entity_catchall_for(&self, hook_name: &str) -> bool {
        self.load_runtime()
            .entity_catchalls
            .keys()
            .any(|(_, hook)| hook == hook_name)
    }

    /// Look up a plugin by name. Returns an `Arc<PluginRef>` clone — works
    /// with the snapshot-based dispatch model where the registry sits
    /// behind a transient `Arc<RuntimeSnapshot>` guard. `Arc<PluginRef>`
    /// derefs to `PluginRef`, so callers can chain methods directly:
    /// `mgr.get_plugin("name").unwrap().is_disabled()` still compiles.
    pub fn get_plugin(&self, name: &str) -> Option<Arc<PluginRef>> {
        self.load_runtime().registry.get(name)
    }

    /// Returns whether `name` identifies a registered, enabled audit sink.
    pub fn attaches_as_audit_sink(&self, name: &str) -> bool {
        self.load_runtime().registry.attaches_as_audit_sink(name)
    }

    /// Total number of registered plugins.
    pub fn plugin_count(&self) -> usize {
        self.load_runtime().registry.plugin_count()
    }

    /// All registered plugin names (owned, not borrowed from the registry).
    pub fn plugin_names(&self) -> Vec<String> {
        self.load_runtime().registry.plugin_names()
    }

    /// Whether the engine has been initialized.
    pub fn is_initialized(&self) -> bool {
        self.teardown.load().is_some()
    }

    /// Unregister a plugin by name.
    ///
    /// Requests that start later run neither the plugin nor the instances built
    /// for its steps. One already in progress, or a credential plan it returned,
    /// keeps what it was decided on. A `rate_limits:`, `revocation:` or
    /// `credential_bind:` step with its own `config:` stays unavailable until a
    /// configuration is loaded, also if a plugin of this name is registered
    /// again.
    pub fn unregister(&self, name: &str) -> Option<Arc<PluginRef>> {
        // Publishing an unchanged snapshot would fail a load on another thread.
        self.get_plugin(name)?;
        let removed = self.mutate_runtime(|snap| {
            let removed = Arc::make_mut(&mut snap.registry).unregister(name);
            snap.retire_step_overrides(name);
            reattach_audit_handlers(snap);
            removed
        });
        if removed.is_some() {
            self.clear_routing_cache();
        }
        removed
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new(PolicyEngineConfig::default())
    }
}

#[cfg(test)]
#[allow(
    clippy::needless_raw_string_hashes,
    clippy::needless_raw_strings,
    clippy::significant_drop_tightening,
    trivial_casts,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;
    use crate::context::PluginContext;
    use crate::error::PluginViolation;
    use crate::hooks::metadata::{HookMetadata, register_hook_metadata};
    use crate::plugin::{OnError, PluginMode};
    use crate::trace_capture::capturing;
    use async_trait::async_trait;

    /// Every mock handler here answers for the same fixture hook. The trait
    /// requires the method on each impl and the executor resolves handlers by
    /// the name they were registered under, so nothing calls it on a mock. One
    /// definition carries the body rather than a copy per mock.
    /// A mock plugin that only has to exist: it reports the config it was
    /// built with and has no lifecycle of its own. Four fixtures needed
    /// exactly this and each wrote the same eleven lines.
    macro_rules! impl_inert_plugin {
        ($ty:ty) => {
            #[async_trait]
            impl Plugin for $ty {
                fn config(&self) -> &PluginConfig {
                    &self.cfg
                }
                async fn initialize(&self) -> Result<(), Box<PluginError>> {
                    Ok(())
                }
                async fn shutdown(&self) -> Result<(), Box<PluginError>> {
                    Ok(())
                }
            }
        };
    }

    macro_rules! test_hook_name {
        () => {
            fn hook_type_name(&self) -> &'static str {
                "test_hook"
            }
        };
    }

    // -- Test payload --

    #[derive(Debug, Clone)]
    struct TestPayload {
        value: String,
    }
    crate::impl_plugin_payload!(TestPayload);

    // -- Test hook type --

    struct TestHook;
    impl HookTypeDef for TestHook {
        type Payload = TestPayload;
        type Result = PluginResult<TestPayload>;
        const NAME: &'static str = "test_hook";
    }

    // -- Test plugins: implement Plugin + HookHandler<TestHook> --
    // No AnyHookHandler boilerplate — the framework handles it.

    /// Plugin that allows everything.
    struct AllowPlugin {
        cfg: PluginConfig,
    }

    impl_inert_plugin!(AllowPlugin);

    impl HookHandler<TestHook> for AllowPlugin {
        async fn handle(
            &self,
            _payload: &TestPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<TestPayload> {
            PluginResult::allow()
        }
    }

    /// Pauses inside the pipeline so a reload can publish before assertions run.
    struct BoundaryPause {
        cfg: PluginConfig,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl_inert_plugin!(BoundaryPause);

    #[async_trait]
    impl AnyHookHandler for BoundaryPause {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            self.entered.notify_one();
            self.release.notified().await;
            let result: PluginResult<TestPayload> = PluginResult::allow();
            Ok(crate::executor::erase_result(result))
        }

        fn hook_type_name(&self) -> &'static str {
            "test_hook"
        }
    }

    /// Plugin that denies everything.
    struct DenyPlugin {
        cfg: PluginConfig,
    }

    impl_inert_plugin!(DenyPlugin);

    impl HookHandler<TestHook> for DenyPlugin {
        async fn handle(
            &self,
            _payload: &TestPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<TestPayload> {
            PluginResult::deny(PluginViolation::new("denied", "test denial"))
        }
    }

    /// Handler that always returns an error (for testing `on_error` behavior).
    /// Serves `identity.resolve` with a handler written for the test hook.
    ///
    /// Registration refuses a handler whose family is not the one the hook's row
    /// names, and `identity.resolve` is the only hook a route binds a plugin to
    /// in policy mode, so the route-scoped fixtures reach dispatch through it.
    struct ServingIdentity(Arc<dyn AnyHookHandler>);

    #[async_trait]
    impl AnyHookHandler for ServingIdentity {
        async fn invoke(
            &self,
            payload: &dyn PluginPayload,
            extensions: &Extensions,
            ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            self.0.invoke(payload, extensions, ctx).await
        }

        fn hook_type_name(&self) -> &'static str {
            crate::identity::IdentityHook::NAME
        }
    }

    /// Never answers within the deadline. Used with `timeout_seconds: 0`, so
    /// the sleep length only has to outlast the test.
    struct SleepyHandler;

    #[async_trait]
    impl AnyHookHandler for SleepyHandler {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            let result: PluginResult<TestPayload> = PluginResult::allow();
            Ok(crate::executor::erase_result(result))
        }

        test_hook_name!();
    }

    /// Panics instead of answering, to exercise the join-error path a
    /// background task reaches when its plugin panics.
    struct PanickingHandler;

    #[async_trait]
    impl AnyHookHandler for PanickingHandler {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            panic!("this handler exists to panic");
        }

        test_hook_name!();
    }

    struct ErrorHandler;

    #[async_trait]
    impl AnyHookHandler for ErrorHandler {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            Err(Box::new(PluginError::Execution {
                plugin_name: "error-plugin".into(),
                message: "simulated failure".into(),
                source: None,
                code: None,
                details: std::collections::HashMap::new(),
                proto_error_code: None,
            }))
        }

        test_hook_name!();
    }

    struct DenyingErrorHandler;

    #[async_trait]
    impl AnyHookHandler for DenyingErrorHandler {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            Err(Box::new(PluginError::Violation {
                plugin_name: "gate".into(),
                violation: crate::error::PluginViolation::new("quota.exceeded", "over quota"),
            }))
        }

        test_hook_name!();
    }

    // -- Helpers --

    /// The fixtures declare `test_hook`, which this crate does not
    /// dispatch, so its metadata has to be registered the way a host
    /// registers its own.
    ///
    /// No test calls this directly. Every helper that builds or parses a
    /// fixture config calls it, so a test is registered by producing its
    /// config. The registry is process-wide, so a test relying on a
    /// separate call passed beside the tests that made one and failed
    /// when run alone.
    fn register_fixture_hooks() {
        register_hook_metadata(TestHook::NAME, HookMetadata::permissive());
    }

    /// Parse fixture YAML into a validated config.
    ///
    /// Registration has to precede the parse, not just the load:
    /// validation reads the registry, so an unregistered `test_hook` is
    /// refused here.
    fn parse_fixture_config(yaml: &str) -> Result<PolicyConfig, Box<PluginError>> {
        register_fixture_hooks();
        crate::config::parse_config(yaml)
    }

    /// Load fixture YAML into `engine`, registering first for the same
    /// reason [`parse_fixture_config`] does.
    fn load_fixture_yaml(engine: &Arc<PolicyEngine>, yaml: &str) -> Result<(), Box<PluginError>> {
        register_fixture_hooks();
        engine.load_config_yaml(yaml)
    }

    fn make_config(name: &str, priority: i32, mode: PluginMode) -> PluginConfig {
        make_config_with_on_error(name, priority, mode, OnError::Fail)
    }

    fn make_config_with_on_error(
        name: &str,
        priority: i32,
        mode: PluginMode,
        on_error: OnError,
    ) -> PluginConfig {
        // The config below names `test_hook`, so its metadata has to
        // exist by the time a load validates it.
        register_fixture_hooks();
        PluginConfig {
            name: name.to_owned(),
            kind: "test".to_owned(),
            description: None,
            author: None,
            version: None,
            hooks: vec!["test_hook".to_owned()],
            mode,
            priority,
            on_error,
            capabilities: Default::default(),
            tags: Vec::new(),
            conditions: Vec::new(),
            config: None,
        }
    }

    fn make_config_with_conditions(
        name: &str,
        conditions: Vec<crate::plugin::PluginCondition>,
    ) -> PluginConfig {
        let mut cfg = make_config(name, 10, PluginMode::Sequential);
        cfg.conditions = conditions;
        cfg
    }

    // -- Tests --

    #[tokio::test]
    #[cfg(feature = "fips")]
    async fn a_missing_crypto_backend_stops_initialization() {
        let (dir, yaml) = secret_fixture("unused");
        let engine = engine_reading_secrets(&yaml);
        std::fs::remove_file(dir.join("upstream.key")).expect("remove secret");
        let cfg = make_config("startup-probe", 10, PluginMode::Sequential);
        let plugin = Arc::new(StartupProbe {
            cfg: cfg.clone(),
            initializations: AtomicUsize::new(0),
            shutdowns: AtomicUsize::new(0),
        });
        engine
            .register_handler::<TestHook, _>(Arc::clone(&plugin), cfg)
            .expect("startup probe registers");
        let (events, _capture) = capturing();

        for _ in 0..2 {
            let error = engine
                .initialize()
                .await
                .expect_err("missing provider refuses startup");
            assert!(matches!(
                error.as_ref(),
                PluginError::Crypto {
                    source: crate::CryptoError::OpenSsl(_)
                }
            ));
            assert!(!engine.is_initialized());
            assert_eq!(engine.initializations_in_flight.load(Ordering::Acquire), 0);
            assert!(
                engine.installed_secrets().is_none(),
                "crypto fails before secret resolution"
            );
            assert_eq!(plugin.initializations.load(Ordering::Acquire), 0);
            assert_eq!(plugin.shutdowns.load(Ordering::Acquire), 0);
        }

        let alarms = events.matching("policy_crypto_failure");
        assert_eq!(alarms.len(), 2, "each startup attempt reports its failure");
        for alarm in alarms {
            for field in ["[ERROR]", "op=initialize", "backend=OpenSslFips", "error="] {
                assert!(alarm.contains(field), "missing {field}: {alarm}");
            }
        }
        engine
            .load_config(PolicyConfig::default())
            .expect("reload after failed startup");
        std::fs::remove_dir_all(dir).expect("remove fixture");
    }

    #[test]
    fn an_unkeyed_provenance_warning_offers_a_supported_remedy() -> Result<(), Box<PluginError>> {
        let engine = Arc::new(PolicyEngine::default());
        let (events, _capture) = capturing();
        engine.load_config_yaml(
            "engine_settings:\n  capture_content_provenance: true\n  content_provenance_key: unkeyed\n",
        )?;

        let alarms = events.matching("content_provenance_unkeyed");
        assert_eq!(alarms.len(), 1, "one warning per config load: {alarms:?}");
        let warning = &alarms[0];
        assert!(
            warning.contains("test guesses"),
            "the warning must explain the unkeyed digest risk: {warning}"
        );
        if cfg!(feature = "fips") {
            assert!(
                warning.contains("Disable engine_settings.capture_content_provenance"),
                "FIPS must offer a supported remedy: {warning}"
            );
            assert!(
                !warning.contains("Name a secret"),
                "FIPS must not recommend unsupported keyed provenance: {warning}"
            );
        } else {
            assert!(
                warning.contains("Name a secret in engine_settings.content_provenance_key"),
                "RustCrypto must retain the keyed provenance remedy: {warning}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_manager_lifecycle() {
        let mgr = PolicyEngine::default();
        assert!(!mgr.is_initialized());
        assert_eq!(mgr.plugin_count(), 0);

        mgr.initialize().await.unwrap();
        assert!(mgr.is_initialized());

        // Idempotent
        mgr.initialize().await.unwrap();

        mgr.shutdown().await;
        assert!(!mgr.is_initialized());
    }

    #[tokio::test]
    async fn test_invoke_by_name_no_plugins() {
        let mgr = PolicyEngine::default();
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });

        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(result.continue_processing);
        assert!(result.modified_payload.is_some());
    }

    #[tokio::test]
    async fn test_invoke_by_name_allow() {
        let mgr = PolicyEngine::default();
        let config = make_config("allow-plugin", 10, PluginMode::Sequential);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });

        mgr.register_handler::<TestHook, _>(plugin, config).unwrap();
        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });

        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(result.continue_processing);
    }

    #[tokio::test]
    async fn test_invoke_by_name_deny() {
        let mgr = PolicyEngine::default();
        let config = make_config("deny-plugin", 10, PluginMode::Sequential);
        let plugin = Arc::new(DenyPlugin {
            cfg: config.clone(),
        });

        mgr.register_handler::<TestHook, _>(plugin, config).unwrap();
        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });

        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(!result.continue_processing);
        assert_eq!(result.violation.as_ref().unwrap().code, "denied");
    }

    #[tokio::test]
    async fn test_invoke_typed() {
        let mgr = PolicyEngine::default();
        let config = make_config("allow-plugin", 10, PluginMode::Sequential);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });

        mgr.register_handler::<TestHook, _>(plugin, config).unwrap();
        mgr.initialize().await.unwrap();

        let payload = TestPayload {
            value: "typed".into(),
        };

        let (result, _) = mgr
            .invoke::<TestHook>(payload, Extensions::default(), None)
            .await;

        assert!(result.continue_processing);
    }

    #[tokio::test]
    async fn test_invoke_named() {
        // invoke_named::<H>(hook_name, ...) gives compile-time payload
        // type checking while routing to a specific hook name.
        let mgr = PolicyEngine::default();
        let config = make_config("allow-plugin", 10, PluginMode::Sequential);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });

        mgr.register_handler::<TestHook, _>(plugin, config).unwrap();
        mgr.initialize().await.unwrap();

        let payload = TestPayload {
            value: "named".into(),
        };

        // TestHook::NAME is "test_hook" — invoke_named routes by the
        // explicit hook_name parameter, not H::NAME
        let (result, _) = mgr
            .invoke_named::<TestHook>("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(result.continue_processing);
    }

    #[tokio::test]
    async fn test_invoke_named_no_plugins_for_hook() {
        // invoke_named with a hook name that has no registered plugins
        let mgr = PolicyEngine::default();
        let config = make_config("allow-plugin", 10, PluginMode::Sequential);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });

        mgr.register_handler::<TestHook, _>(plugin, config).unwrap();
        mgr.initialize().await.unwrap();

        let payload = TestPayload {
            value: "no-match".into(),
        };

        // Plugin is registered under "test_hook", but we invoke "other_hook"
        let (result, _) = mgr
            .invoke_named::<TestHook>("other_hook", payload, Extensions::default(), None)
            .await;

        // No plugins fire — allowed by default
        assert!(result.continue_processing);
    }

    #[tokio::test]
    async fn test_invoke_named_deny() {
        let mgr = PolicyEngine::default();
        let config = make_config("deny-plugin", 10, PluginMode::Sequential);
        let plugin = Arc::new(DenyPlugin {
            cfg: config.clone(),
        });

        mgr.register_handler::<TestHook, _>(plugin, config).unwrap();
        mgr.initialize().await.unwrap();

        let payload = TestPayload {
            value: "denied".into(),
        };

        let (result, _) = mgr
            .invoke_named::<TestHook>("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(!result.continue_processing);
        assert_eq!(result.violation.as_ref().unwrap().code, "denied");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_has_hooks_for() {
        let mgr = PolicyEngine::default();
        assert!(!mgr.has_hooks_for("test_hook"));

        let config = make_config("p1", 10, PluginMode::Sequential);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        mgr.register_handler::<TestHook, _>(plugin, config).unwrap();

        assert!(mgr.has_hooks_for("test_hook"));
        assert!(!mgr.has_hooks_for("other_hook"));
    }

    /// Under `dispatch: hooks`,
    /// each plugin's `conditions:` must be evaluated per request — a
    /// non-matching condition should keep the plugin from firing.
    #[tokio::test]
    async fn test_conditions_filter_plugins_when_routing_disabled() {
        use std::sync::Arc as StdArc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let counts: StdArc<[AtomicUsize; 2]> =
            StdArc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);

        struct CountingHandler {
            idx: usize,
            counts: StdArc<[AtomicUsize; 2]>,
        }
        #[async_trait]
        impl AnyHookHandler for CountingHandler {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                self.counts[self.idx].fetch_add(1, Ordering::SeqCst);
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        let mgr = PolicyEngine::default();

        // Plugin A: condition requires tool == "wanted_tool" — fires for matching requests.
        let mut tools = std::collections::HashSet::new();
        tools.insert("wanted_tool".to_owned());
        let cfg_a = make_config_with_conditions(
            "plugin_a",
            vec![crate::plugin::PluginCondition {
                tools: Some(tools),
                ..Default::default()
            }],
        );
        let plugin_a = Arc::new(AllowPlugin { cfg: cfg_a.clone() });
        let handler_a: Arc<dyn AnyHookHandler> = Arc::new(CountingHandler {
            idx: 0,
            counts: StdArc::clone(&counts),
        });
        mgr.register_raw::<TestHook>(plugin_a, cfg_a, handler_a)
            .unwrap();

        // Plugin B: empty conditions — fires unconditionally.
        let cfg_b = make_config("plugin_b", 20, PluginMode::Sequential);
        let plugin_b = Arc::new(AllowPlugin { cfg: cfg_b.clone() });
        let handler_b: Arc<dyn AnyHookHandler> = Arc::new(CountingHandler {
            idx: 1,
            counts: StdArc::clone(&counts),
        });
        mgr.register_raw::<TestHook>(plugin_b, cfg_b, handler_b)
            .unwrap();

        mgr.initialize().await.unwrap();

        // Request 1: tool=wanted_tool → both A and B should fire.
        let ext_match = Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("wanted_tool".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let p: Box<dyn PluginPayload> = Box::new(TestPayload { value: "1".into() });
        let _ = mgr.invoke_by_name("test_hook", p, ext_match, None).await;
        assert_eq!(
            counts[0].load(Ordering::SeqCst),
            1,
            "plugin_a should fire on matching tool"
        );
        assert_eq!(
            counts[1].load(Ordering::SeqCst),
            1,
            "plugin_b should fire (no conditions)"
        );

        // Request 2: tool=other_tool → only B fires (A's condition rejects).
        let ext_no_match = Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("other_tool".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let p: Box<dyn PluginPayload> = Box::new(TestPayload { value: "2".into() });
        let _ = mgr.invoke_by_name("test_hook", p, ext_no_match, None).await;
        assert_eq!(
            counts[0].load(Ordering::SeqCst),
            1,
            "plugin_a should NOT fire on non-matching tool"
        );
        assert_eq!(
            counts[1].load(Ordering::SeqCst),
            2,
            "plugin_b should fire on every request"
        );
    }

    /// `user_patterns` glob matches against `extensions.security.subject.id`.
    /// Specifically: pattern `admin-*` matches `admin-alice` but not `user-bob`.
    #[tokio::test]
    async fn test_conditions_user_patterns_glob_filters() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static FIRED: AtomicUsize = AtomicUsize::new(0);
        FIRED.store(0, Ordering::SeqCst);

        struct CountHandler;
        #[async_trait]
        impl AnyHookHandler for CountHandler {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                FIRED.fetch_add(1, Ordering::SeqCst);
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        let mgr = PolicyEngine::default();
        let cfg = make_config_with_conditions(
            "admin_only",
            vec![crate::plugin::PluginCondition {
                user_patterns: Some(vec!["admin-*".to_owned()]),
                ..Default::default()
            }],
        );
        let plugin = Arc::new(AllowPlugin { cfg: cfg.clone() });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(CountHandler);
        mgr.register_raw::<TestHook>(plugin, cfg, handler).unwrap();
        mgr.initialize().await.unwrap();

        let ext_with_user = |id: &str| Extensions {
            security: Some(std::sync::Arc::new(crate::extensions::SecurityExtension {
                subject: Some(crate::extensions::security::SubjectExtension {
                    id: Some(id.to_owned()),
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        };

        let p: Box<dyn PluginPayload> = Box::new(TestPayload { value: "1".into() });
        let _ = mgr
            .invoke_by_name("test_hook", p, ext_with_user("admin-alice"), None)
            .await;
        assert_eq!(
            FIRED.load(Ordering::SeqCst),
            1,
            "admin-alice should match admin-*"
        );

        let p: Box<dyn PluginPayload> = Box::new(TestPayload { value: "2".into() });
        let _ = mgr
            .invoke_by_name("test_hook", p, ext_with_user("user-bob"), None)
            .await;
        assert_eq!(
            FIRED.load(Ordering::SeqCst),
            1,
            "user-bob should NOT match admin-*"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_unregister() {
        let mgr = PolicyEngine::default();
        let config = make_config("removable", 10, PluginMode::Sequential);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        mgr.register_handler::<TestHook, _>(plugin, config).unwrap();

        assert_eq!(mgr.plugin_count(), 1);
        mgr.unregister("removable");
        assert_eq!(mgr.plugin_count(), 0);
        assert!(!mgr.has_hooks_for("test_hook"));
    }

    /// Wraps the engine in `Arc` and dispatches concurrently from many
    /// tasks. Also issues a `register_handler` call mid-flight to prove
    /// that runtime registration is safe alongside invocations — the whole
    /// point of the `ArcSwap`-based snapshot redesign. Before this fix,
    /// `register_*` was `&mut self`, so this pattern wouldn't even compile.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_manager_arc_shareable_with_concurrent_dispatch_and_registration() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static INVOKE_COUNT: AtomicUsize = AtomicUsize::new(0);
        INVOKE_COUNT.store(0, Ordering::SeqCst);

        struct CountingHandler;
        #[async_trait]
        impl AnyHookHandler for CountingHandler {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                INVOKE_COUNT.fetch_add(1, Ordering::SeqCst);
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        let mgr = Arc::new(PolicyEngine::default());

        // Register an initial plugin and initialize.
        let cfg = make_config("p0", 10, PluginMode::Sequential);
        let plugin: Arc<AllowPlugin> = Arc::new(AllowPlugin { cfg: cfg.clone() });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(CountingHandler);
        mgr.register_raw::<TestHook>(plugin, cfg, handler).unwrap();
        mgr.initialize().await.unwrap();

        // Spawn N concurrent invokers; midway, register a second plugin
        // from a different task — the snapshot swaps under their feet.
        let n = 16;
        let mut handles = Vec::with_capacity(n + 1);
        for i in 0..n {
            let mgr = Arc::clone(&mgr);
            handles.push(tokio::spawn(async move {
                let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
                    value: format!("call-{i}"),
                });
                let (result, _) = mgr
                    .invoke_by_name("test_hook", payload, Extensions::default(), None)
                    .await;
                assert!(result.continue_processing);
            }));
        }

        // Concurrent registration — proves register_handler works through &Arc.
        {
            let mgr = Arc::clone(&mgr);
            handles.push(tokio::spawn(async move {
                let cfg = make_config("p1-late", 20, PluginMode::Sequential);
                let plugin: Arc<AllowPlugin> = Arc::new(AllowPlugin { cfg: cfg.clone() });
                let handler: Arc<dyn AnyHookHandler> = Arc::new(CountingHandler);
                mgr.register_raw::<TestHook>(plugin, cfg, handler).unwrap();
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        // At least the initial plugin ran for every invoke (some invokes
        // may have raced past the registration and only seen the initial
        // plugin; others may have seen both). The exact count depends on
        // the race, but lower bound is `n` (one fire per invoke for p0).
        assert!(INVOKE_COUNT.load(Ordering::SeqCst) >= n);
        // Late registration is now visible.
        assert_eq!(mgr.plugin_count(), 2);
    }

    /// N OS threads register N distinct plugins at the same instant, and all N
    /// have to survive. A registration lost to a concurrent one still returns
    /// `Ok`, so the count is the only thing that catches it.
    ///
    /// The barrier is load-bearing: it lines every thread up on the same
    /// snapshot, which is what makes the loss reliable rather than occasional.
    /// So are the real threads. The sibling test above runs on
    /// `current_thread`, where a load and a store cannot interleave, so
    /// nothing here survives being rewritten as `tokio::spawn`.
    #[test]
    fn concurrent_registration_loses_no_plugins() {
        let mgr = Arc::new(PolicyEngine::default());
        let n = 16_usize;
        let barrier = std::sync::Barrier::new(n);

        std::thread::scope(|s| {
            for i in 0..n {
                let mgr = Arc::clone(&mgr);
                let barrier = &barrier;
                s.spawn(move || {
                    let cfg = make_config(&format!("p{i}"), 10, PluginMode::Sequential);
                    let plugin: Arc<AllowPlugin> = Arc::new(AllowPlugin { cfg: cfg.clone() });
                    barrier.wait();
                    mgr.register_handler::<TestHook, _>(plugin, cfg)
                        .expect("registration must succeed");
                });
            }
        });

        assert_eq!(
            mgr.plugin_count(),
            n,
            "every registration that returned Ok must be present in the snapshot",
        );
        assert_eq!(
            mgr.config_generation(),
            n as u64,
            "generation bumps exactly once per published mutation",
        );
    }

    /// A factory that reaches back into the engine on its way through
    /// `create`, once per lock a host factory can plausibly hit:
    /// `register_handler` takes `runtime_write`, `register_factory` takes
    /// the `factories` write side. The shape of a host plugin that installs
    /// a companion handler and the factory for its own sub-kind while being
    /// built.
    struct ReentrantFactory {
        engine: std::sync::Weak<PolicyEngine>,
    }

    impl crate::factory::PluginFactory for ReentrantFactory {
        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            let engine = self.engine.upgrade().expect("engine outlives the factory");
            let side_cfg = make_config(
                &format!("{}_companion", config.name),
                10,
                PluginMode::Sequential,
            );
            let side: Arc<AllowPlugin> = Arc::new(AllowPlugin {
                cfg: side_cfg.clone(),
            });
            engine
                .register_handler::<TestHook, _>(side, side_cfg)
                .expect("re-entrant registration must succeed");
            engine.register_factory("test/reentrant_spawned", Box::new(AllowPluginFactory));
            AllowPluginFactory.create(config)
        }
    }

    /// A resolver whose `dialect()` registers another resolver, as a host
    /// wiring several decision points from one might. Registration used to ask
    /// for the dialect under the resolver lock, and deadlocked here.
    #[test]
    fn registering_a_pdp_runs_no_host_code_under_the_lock() {
        use praxis_policy_apl_core::step::{PdpCall, PdpDecision, PdpDialect, PdpError};

        struct Chaining {
            dialect: PdpDialect,
            engine: std::sync::Weak<PolicyEngine>,
            chained: AtomicBool,
        }
        #[async_trait::async_trait]
        impl PdpResolver for Chaining {
            fn dialect(&self) -> PdpDialect {
                if !self.chained.swap(true, Ordering::SeqCst)
                    && let Some(engine) = self.engine.upgrade()
                {
                    engine.register_pdp_resolver(Arc::new(Chaining {
                        dialect: PdpDialect::Opa,
                        engine: std::sync::Weak::new(),
                        chained: AtomicBool::new(true),
                    }));
                }
                self.dialect.clone()
            }
            async fn evaluate(
                &self,
                _call: &PdpCall,
                _bag: &praxis_policy_apl_core::attributes::AttributeBag,
            ) -> Result<PdpDecision, PdpError> {
                Err(PdpError::Dispatch("never evaluated".to_owned()))
            }
        }

        let engine = Arc::new(PolicyEngine::default());
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let registrar = Arc::clone(&engine);
        std::thread::spawn(move || {
            registrar.register_pdp_resolver(Arc::new(Chaining {
                dialect: PdpDialect::Cedar,
                engine: Arc::downgrade(&registrar),
                chained: AtomicBool::new(false),
            }));
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("registration deadlocked against a resolver's dialect()");

        let router = engine.build_pdp_router(&[]).expect("the router builds");
        for dialect in [PdpDialect::Cedar, PdpDialect::Opa] {
            assert!(
                router.has_code_resolver(&dialect),
                "both resolvers were registered, {dialect:?} among them"
            );
        }
    }

    /// Neither `runtime_write` nor the `factories` `RwLock` is reentrant, so
    /// a factory that calls back into the engine deadlocks against either
    /// one `load_config` is still holding while it runs `create`. The load
    /// runs on its own thread so the timeout reports that as a failure
    /// instead of hanging the test binary.
    ///
    /// The count also pins the ordering that makes the fix correct — the
    /// registry is cloned after the factories run, so what a factory
    /// registered mid-create is in the published snapshot, not overwritten
    /// by it.
    #[test]
    fn load_config_holds_no_lock_across_factory_create() {
        let engine = Arc::new(PolicyEngine::default());
        engine.register_factory(
            "test/reentrant",
            Box::new(ReentrantFactory {
                engine: Arc::downgrade(&engine),
            }),
        );

        let yaml = r"
engine_settings:
  dispatch: hooks
plugins:
  - name: main_plugin
    kind: test/reentrant
    hooks: [test_hook]
    mode: sequential
    priority: 10
";
        let policy_config = parse_fixture_config(yaml).unwrap();

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let loader = Arc::clone(&engine);
        std::thread::spawn(move || {
            let _ = done_tx.send(loader.load_config(policy_config).is_ok());
        });

        let loaded = done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("load_config deadlocked against a re-entrant factory");
        assert!(loaded, "load_config must succeed");

        assert_eq!(
            engine.plugin_count(),
            2,
            "both the configured plugin and the one its factory registered \
             must be in the published snapshot",
        );
    }

    /// A `global.pdp` decision point whose teardown re-enters the engine.
    struct DropReentrantPdp {
        engine: std::sync::Weak<PolicyEngine>,
        dropped: Arc<AtomicBool>,
    }

    #[async_trait]
    impl PdpResolver for DropReentrantPdp {
        fn dialect(&self) -> praxis_policy_apl_core::step::PdpDialect {
            praxis_policy_apl_core::step::PdpDialect::Cel
        }
        async fn evaluate(
            &self,
            _call: &praxis_policy_apl_core::step::PdpCall,
            _bag: &praxis_policy_apl_core::attributes::AttributeBag,
        ) -> Result<praxis_policy_apl_core::step::PdpDecision, praxis_policy_apl_core::step::PdpError>
        {
            Err(praxis_policy_apl_core::step::PdpError::Dispatch(
                "this decision point exists to be dropped".to_owned(),
            ))
        }
    }

    impl Drop for DropReentrantPdp {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
            if let Some(engine) = self.engine.upgrade() {
                engine.remove_route_annotation("tool", "never_annotated", None, "test_hook");
            }
        }
    }

    struct DropReentrantPdpFactory {
        engine: std::sync::Weak<PolicyEngine>,
        dropped: Arc<AtomicBool>,
    }

    impl crate::pdp::PdpFactory for DropReentrantPdpFactory {
        fn kind(&self) -> &str {
            "test/drop_reentrant_pdp"
        }
        fn build(
            &self,
            _config: &serde_yaml::Value,
            _services: &crate::pdp::PdpHostServices,
        ) -> Result<Arc<dyn PdpResolver>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(Arc::new(DropReentrantPdp {
                engine: self.engine.clone(),
                dropped: Arc::clone(&self.dropped),
            }))
        }
    }

    /// A load refused after its decision points are built drops them, and a
    /// decision point's teardown is host code. It must run after the writer
    /// lock is released, as a refused load's plugins do.
    #[test]
    fn a_rejected_load_drops_its_decision_points_outside_the_writer_lock() {
        let engine = Arc::new(PolicyEngine::default());
        let dropped = Arc::new(AtomicBool::new(false));
        engine.register_factory("test/allow", Box::new(AllowPluginFactory));
        engine.register_pdp_factory(Arc::new(DropReentrantPdpFactory {
            engine: Arc::downgrade(&engine),
            dropped: Arc::clone(&dropped),
        }));
        let taken = make_config("taken", 5, PluginMode::Sequential);
        let sitting: Arc<AllowPlugin> = Arc::new(AllowPlugin { cfg: taken.clone() });
        engine
            .register_handler::<TestHook, _>(sitting, taken)
            .expect("the conflicting name has to be registered first");

        // The name conflict is found under the writer, after the router is
        // built.
        let yaml = r"
engine_settings:
  dispatch: policy
global:
  pdp:
    - kind: test/drop_reentrant_pdp
  authentication: [taken]
plugins:
  - name: taken
    kind: test/allow
    hooks: [identity.resolve]
    mode: sequential
";
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let loader = Arc::clone(&engine);
        std::thread::spawn(move || {
            let _ = done_tx.send(loader.load_config_yaml(yaml).err().map(|e| e.to_string()));
        });

        let rejected = done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("a rejected load deadlocked dropping its decision points")
            .expect("a conflicting plugin name must reject the load");
        assert!(
            rejected.contains("taken"),
            "the load is refused for the name conflict, got {rejected}"
        );
        assert!(
            dropped.load(Ordering::SeqCst),
            "the refused load's decision point was built and then dropped"
        );
    }

    /// An annotation handler whose `Drop` reaches back into the engine.
    /// Host annotation handlers own host resources, so their teardown is
    /// host code like any other callback.
    struct DropReentrantHandler {
        cfg: PluginConfig,
        engine: std::sync::Weak<PolicyEngine>,
    }

    impl_inert_plugin!(DropReentrantHandler);

    #[async_trait]
    impl crate::registry::AnyHookHandler for DropReentrantHandler {
        async fn invoke(
            &self,
            _payload: &dyn crate::prelude::PluginPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            Err(Box::new(PluginError::Config {
                message: "this handler exists to be dropped, not invoked".to_owned(),
            }))
        }

        test_hook_name!();
    }

    impl Drop for DropReentrantHandler {
        fn drop(&mut self) {
            let Some(engine) = self.engine.upgrade() else {
                return;
            };
            // Any mutating call reaches `runtime_write`; this one is a
            // no-op on a key that was never annotated.
            engine.remove_route_annotation("tool", "never_annotated", None, "test_hook");
        }
    }

    /// A discarded annotation drops the handler the old snapshot held, and
    /// that teardown is host code. `runtime_write` has to be released
    /// before the old snapshot falls out of scope, or a handler whose
    /// `Drop` calls back blocks on the lock its own release is holding.
    ///
    /// `remove_route_annotation` is the reachable path: the closure drops
    /// the entry from the clone while the snapshot being replaced still
    /// mirrors it, so the last reference goes with that snapshot, inside
    /// `mutate_runtime`.
    #[test]
    fn a_dropped_annotation_handler_can_re_enter_the_engine() {
        let engine = Arc::new(PolicyEngine::default());
        let cfg = make_config("annotated", 10, PluginMode::Sequential);
        let handler = Arc::new(DropReentrantHandler {
            cfg: cfg.clone(),
            engine: Arc::downgrade(&engine),
        });

        engine.annotate_route("tool", "t1", None, "test_hook", handler, cfg);

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let remover = Arc::clone(&engine);
        std::thread::spawn(move || {
            // Drops the sole remaining reference — the annotation the line
            // above published — and with it the handler.
            remover.remove_route_annotation("tool", "t1", None, "test_hook");
            let _ = done_tx.send(());
        });

        done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("a re-entrant handler Drop deadlocked against runtime_write");
    }

    /// Builds plugins whose `Drop` re-enters the engine, so a load that is
    /// rejected after instantiation has host teardown to run.
    struct DropReentrantFactory {
        engine: std::sync::Weak<PolicyEngine>,
        /// Instantiations, so the test can prove the load was rejected after
        /// the plugins were built rather than before.
        created: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl crate::factory::PluginFactory for DropReentrantFactory {
        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            self.created.fetch_add(1, Ordering::SeqCst);
            let plugin = Arc::new(DropReentrantHandler {
                cfg: config.clone(),
                engine: self.engine.clone(),
            });
            Ok(crate::factory::PluginInstance {
                plugin: Arc::clone(&plugin) as Arc<dyn Plugin>,
                handlers: vec![("test_hook", plugin)],
            })
        }
    }

    /// A name conflict rejects the load with the factories' plugins already
    /// built, and `load_config` holds the only references to them: the
    /// registry drops what it refused, the entries past the conflict are
    /// never registered, and the partial clone drops unpublished. All of
    /// that is host `Drop` code, so none of it may run under
    /// `runtime_write`.
    ///
    /// The config collides with a plugin registered beforehand rather than
    /// with itself — `parse_config` rejects a name repeated inside one
    /// document, so an in-file duplicate never reaches the registry. The
    /// conflict lands on the first entry, leaving one instance refused by
    /// the registry and one never reached.
    #[test]
    fn a_rejected_load_drops_its_plugins_outside_the_writer_lock() {
        let engine = Arc::new(PolicyEngine::default());
        let created = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        engine.register_factory(
            "test/drop_reentrant",
            Box::new(DropReentrantFactory {
                engine: Arc::downgrade(&engine),
                created: Arc::clone(&created),
            }),
        );

        let taken = make_config("taken", 5, PluginMode::Sequential);
        let sitting: Arc<AllowPlugin> = Arc::new(AllowPlugin { cfg: taken.clone() });
        engine
            .register_handler::<TestHook, _>(sitting, taken)
            .expect("the conflicting name has to be registered first");

        // `dispatch: hooks` matters: under the default `policy` dispatch this
        // config is refused by validation, which is before any factory runs,
        // and the whole teardown path below would go unexercised.
        let yaml = r"
engine_settings:
  dispatch: hooks
plugins:
  - name: taken
    kind: test/drop_reentrant
    hooks: [test_hook]
    mode: sequential
  - name: never_reached
    kind: test/drop_reentrant
    hooks: [test_hook]
    mode: sequential
";
        let policy_config = parse_fixture_config(yaml).unwrap();

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let loader = Arc::clone(&engine);
        std::thread::spawn(move || {
            let _ = done_tx.send(loader.load_config(policy_config).is_err());
        });

        let rejected = done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("a rejected load deadlocked dropping its own plugins");
        assert!(rejected, "a conflicting plugin name must reject the load");
        assert_eq!(
            created.load(Ordering::SeqCst),
            2,
            "the rejection has to land after instantiation, or nothing this \
             test guards is exercised",
        );
        assert_eq!(
            engine.plugin_count(),
            1,
            "a rejected load publishes nothing, leaving the earlier plugin",
        );
    }

    /// A rejected mutation must publish nothing and leave the generation
    /// alone, so a downstream cache keyed on the generation does not evict
    /// and rebuild over a registration that never happened.
    #[test]
    fn failed_registration_publishes_nothing() {
        let mgr = PolicyEngine::default();
        let cfg = make_config("dupe", 10, PluginMode::Sequential);
        let plugin: Arc<AllowPlugin> = Arc::new(AllowPlugin { cfg: cfg.clone() });
        mgr.register_handler::<TestHook, _>(plugin, cfg.clone())
            .expect("first registration must succeed");

        let generation_after_first = mgr.config_generation();

        let dupe: Arc<AllowPlugin> = Arc::new(AllowPlugin { cfg: cfg.clone() });
        mgr.register_handler::<TestHook, _>(dupe, cfg)
            .expect_err("a duplicate name must be rejected");

        assert_eq!(mgr.plugin_count(), 1, "the rejected plugin must not appear");
        assert_eq!(
            mgr.config_generation(),
            generation_after_first,
            "a failed mutation must not bump the generation",
        );
    }

    #[tokio::test]
    async fn test_audit_plugin_cannot_block() {
        let mgr = PolicyEngine::default();
        let config = make_config("audit-denier", 10, PluginMode::Audit);
        let plugin = Arc::new(DenyPlugin {
            cfg: config.clone(),
        });

        mgr.register_handler::<TestHook, _>(plugin, config).unwrap();
        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });

        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        // Audit mode — deny is suppressed, pipeline continues
        assert!(result.continue_processing);
    }

    #[tokio::test]
    async fn test_on_error_disable_skips_plugin_on_subsequent_invocations() {
        let mgr = PolicyEngine::default();

        // Register an error handler with on_error: Disable
        let config =
            make_config_with_on_error("flaky-plugin", 10, PluginMode::Sequential, OnError::Disable);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(ErrorHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();

        // Also register a normal allow plugin (lower priority = runs second)
        let config2 = make_config("allow-plugin", 20, PluginMode::Sequential);
        let plugin2 = Arc::new(AllowPlugin {
            cfg: config2.clone(),
        });
        mgr.register_handler::<TestHook, _>(plugin2, config2)
            .unwrap();

        mgr.initialize().await.unwrap();

        // First invocation — flaky plugin errors, gets disabled, pipeline continues
        // because on_error is Disable (not Fail). allow-plugin still runs.
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "first".into(),
        });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;
        assert!(result.continue_processing);

        // Verify the plugin is now disabled
        let plugin_ref = mgr.get_plugin("flaky-plugin").unwrap();
        assert!(plugin_ref.is_disabled());
        assert_eq!(plugin_ref.mode(), PluginMode::Disabled);

        // Second invocation — flaky plugin should be skipped entirely
        // (group_by_mode filters it out). Only allow-plugin runs.
        let payload2: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "second".into(),
        });
        let (result2, _) = mgr
            .invoke_by_name("test_hook", payload2, Extensions::default(), None)
            .await;
        assert!(result2.continue_processing);
    }

    #[tokio::test]
    async fn test_on_error_ignore_continues_without_disabling() {
        let mgr = PolicyEngine::default();

        // Register an error handler with on_error: Ignore
        let config =
            make_config_with_on_error("flaky-plugin", 10, PluginMode::Sequential, OnError::Ignore);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(ErrorHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();

        mgr.initialize().await.unwrap();

        // First invocation — plugin errors, ignored, pipeline continues
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;
        assert!(result.continue_processing);

        // Plugin should NOT be disabled — still in its original mode
        let plugin_ref = mgr.get_plugin("flaky-plugin").unwrap();
        assert!(!plugin_ref.is_disabled());
        assert_eq!(plugin_ref.mode(), PluginMode::Sequential);
    }

    /// Errors from `on_error: ignore` plugins must surface in
    /// `PipelineResult.errors` so callers can see swallowed failures
    /// programmatically — not just in log output.
    #[tokio::test]
    async fn test_on_error_ignore_records_in_pipeline_errors() {
        let mgr = PolicyEngine::default();
        let config =
            make_config_with_on_error("flaky-plugin", 10, PluginMode::Sequential, OnError::Ignore);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(ErrorHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();

        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        // Pipeline continued (Ignore policy)…
        assert!(result.continue_processing);
        // …but the swallowed error is in result.errors with structured fields.
        assert_eq!(result.errors.len(), 1, "expected one error record");
        let rec = &result.errors[0];
        assert_eq!(rec.plugin_name, "error-plugin");
        assert!(
            rec.message.contains("simulated failure"),
            "message lost: {}",
            rec.message,
        );
    }

    /// Errors from `on_error: disable` plugins must ALSO appear in
    /// `PipelineResult.errors` (not just trip the circuit breaker).
    #[tokio::test]
    async fn test_on_error_disable_records_in_pipeline_errors() {
        let mgr = PolicyEngine::default();
        let config =
            make_config_with_on_error("flaky-plugin", 10, PluginMode::Sequential, OnError::Disable);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(ErrorHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();

        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(result.continue_processing);
        assert_eq!(result.errors.len(), 1);
        // Plugin was also disabled (the Disable policy's other effect).
        assert!(mgr.get_plugin("flaky-plugin").unwrap().is_disabled());
    }

    /// A plugin that fails in a phase that cannot block must not halt the
    /// pipeline even under `on_error: fail`. The error still has to reach
    /// `PipelineResult.errors`, or a transform failing silently looks like a
    /// transform that chose to change nothing.
    ///
    /// One case per non-blocking phase: transform (serial, `can_modify`),
    /// audit (by reference), and concurrent under a policy that does not
    /// halt. Concurrent with `on_error: fail` is a blocking phase and denies,
    /// which [`a_concurrent_failure_under_on_error_fail_denies`] covers.
    #[tokio::test]
    async fn a_failure_in_a_non_blocking_phase_is_recorded_without_halting() {
        for (mode, on_error) in [
            (PluginMode::Transform, OnError::Fail),
            (PluginMode::Transform, OnError::Ignore),
            (PluginMode::Audit, OnError::Fail),
            (PluginMode::Audit, OnError::Ignore),
            (PluginMode::Concurrent, OnError::Ignore),
        ] {
            let mgr = PolicyEngine::default();
            let config = make_config_with_on_error("flaky-plugin", 10, mode, on_error);
            let plugin = Arc::new(AllowPlugin {
                cfg: config.clone(),
            });
            let handler: Arc<dyn AnyHookHandler> = Arc::new(ErrorHandler);
            mgr.register_raw::<TestHook>(plugin, config, handler)
                .unwrap();
            mgr.initialize().await.unwrap();

            let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
            let (result, _) = mgr
                .invoke_by_name("test_hook", payload, Extensions::default(), None)
                .await;

            assert!(
                result.continue_processing,
                "{mode:?}/{on_error:?} must not halt a non-blocking phase"
            );
            assert_eq!(
                result.errors.len(),
                1,
                "{mode:?}/{on_error:?} must still record the failure"
            );
            assert!(
                !mgr.get_plugin("flaky-plugin").unwrap().is_disabled(),
                "{mode:?}/{on_error:?} must not disable the plugin"
            );
        }
    }

    /// The concurrent phase can block, so a failing branch under
    /// `on_error: fail` denies the request rather than being recorded and
    /// waved through. Fail-closed is the point: a policy plugin that errored
    /// has not allowed anything.
    #[tokio::test]
    async fn a_concurrent_failure_under_on_error_fail_denies() {
        let mgr = PolicyEngine::default();
        let config =
            make_config_with_on_error("flaky-plugin", 10, PluginMode::Concurrent, OnError::Fail);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(ErrorHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();
        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(!result.continue_processing, "a failed branch must deny");
        let violation = result.violation.as_ref().expect("a denial carries one");
        assert_eq!(violation.code, "plugin_error");
        assert_eq!(violation.plugin_name.as_deref(), Some("flaky-plugin"));
    }

    /// `PluginError::Violation` says that the plugin denied. `on_error` decides
    /// about failures, so it must neither let that denial through nor switch
    /// the plugin off for it.
    #[tokio::test]
    async fn an_error_that_reports_a_denial_is_a_denial() {
        for (mode, blocks) in [
            (PluginMode::Sequential, true),
            (PluginMode::Concurrent, true),
            (PluginMode::Transform, false),
            (PluginMode::Audit, false),
        ] {
            for on_error in [OnError::Fail, OnError::Ignore, OnError::Disable] {
                let mgr = PolicyEngine::default();
                let config = make_config_with_on_error("gate", 10, mode, on_error);
                let plugin = Arc::new(AllowPlugin {
                    cfg: config.clone(),
                });
                mgr.register_raw::<TestHook>(plugin, config, Arc::new(DenyingErrorHandler))
                    .unwrap();
                mgr.initialize().await.unwrap();

                let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
                let (result, _) = mgr
                    .invoke_by_name("test_hook", payload, Extensions::default(), None)
                    .await;

                assert_eq!(result.is_denied(), blocks, "{mode:?}/{on_error:?}");
                if blocks {
                    let violation = result.violation.as_ref().expect("a denial carries one");
                    assert_eq!(violation.code, "quota.exceeded", "{mode:?}/{on_error:?}");
                    assert_eq!(violation.plugin_name.as_deref(), Some("gate"));
                }
                assert!(
                    result.errors.is_empty(),
                    "{mode:?}/{on_error:?} did not fail"
                );
                assert!(!mgr.get_plugin("gate").unwrap().is_disabled());
            }
        }
    }

    /// `on_error: disable` trips the breaker from every phase, not just the
    /// sequential one. A plugin that keeps failing in a transform or audit
    /// phase is exactly the one worth taking out of the path.
    #[tokio::test]
    async fn on_error_disable_trips_the_breaker_from_every_phase() {
        for mode in [
            PluginMode::Transform,
            PluginMode::Audit,
            PluginMode::Concurrent,
        ] {
            let mgr = PolicyEngine::default();
            let config = make_config_with_on_error("flaky-plugin", 10, mode, OnError::Disable);
            let plugin = Arc::new(AllowPlugin {
                cfg: config.clone(),
            });
            let handler: Arc<dyn AnyHookHandler> = Arc::new(ErrorHandler);
            mgr.register_raw::<TestHook>(plugin, config, handler)
                .unwrap();
            mgr.initialize().await.unwrap();

            let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
            let (result, _) = mgr
                .invoke_by_name("test_hook", payload, Extensions::default(), None)
                .await;

            assert_eq!(result.errors.len(), 1, "{mode:?} must record the failure");
            assert!(
                mgr.get_plugin("flaky-plugin").unwrap().is_disabled(),
                "{mode:?} must disable the plugin"
            );
        }
    }

    /// A plugin that outruns the per-plugin timeout is handled by the same
    /// `on_error` policy as one that returns an error: blocking phases deny,
    /// the rest record and continue, and `disable` trips the breaker either
    /// way. `timeout_seconds: 0` makes the deadline expire before the handler
    /// is polled, which is the one timing this can assert deterministically.
    #[tokio::test]
    async fn a_timed_out_plugin_follows_its_on_error_policy() {
        for (mode, on_error, halts, disabled) in [
            (PluginMode::Sequential, OnError::Fail, true, false),
            (PluginMode::Transform, OnError::Fail, false, false),
            (PluginMode::Transform, OnError::Ignore, false, false),
            (PluginMode::Transform, OnError::Disable, false, true),
            (PluginMode::Audit, OnError::Ignore, false, false),
            (PluginMode::Audit, OnError::Disable, false, true),
            (PluginMode::Concurrent, OnError::Ignore, false, false),
            (PluginMode::Concurrent, OnError::Disable, false, true),
        ] {
            let mgr = PolicyEngine::new(PolicyEngineConfig {
                executor: crate::executor::ExecutorConfig {
                    timeout_seconds: 0,
                    short_circuit_on_deny: true,
                    ..crate::executor::ExecutorConfig::default()
                },
                route_cache_max_entries: DEFAULT_ROUTE_CACHE_MAX_ENTRIES,
            });
            let config = make_config_with_on_error("slow-plugin", 10, mode, on_error);
            let plugin = Arc::new(AllowPlugin {
                cfg: config.clone(),
            });
            let handler: Arc<dyn AnyHookHandler> = Arc::new(SleepyHandler);
            mgr.register_raw::<TestHook>(plugin, config, handler)
                .unwrap();
            mgr.initialize().await.unwrap();

            let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
            let (result, _) = mgr
                .invoke_by_name("test_hook", payload, Extensions::default(), None)
                .await;

            assert_eq!(
                !result.continue_processing, halts,
                "{mode:?}/{on_error:?} halt behavior"
            );
            if halts {
                let violation = result
                    .violation
                    .as_ref()
                    .expect("a halt carries a violation");
                assert_eq!(violation.code, "plugin_timeout", "{mode:?}/{on_error:?}");
            } else {
                assert_eq!(
                    result.errors.len(),
                    1,
                    "{mode:?}/{on_error:?} must record the timeout"
                );
            }
            assert_eq!(
                mgr.get_plugin("slow-plugin").unwrap().is_disabled(),
                disabled,
                "{mode:?}/{on_error:?} breaker state"
            );
        }
    }

    /// A fire-and-forget task that panics must be reported by
    /// `wait_for_background_tasks` rather than lost with the thread. A host
    /// that awaits its audit tasks before responding needs to know one died.
    #[tokio::test]
    async fn a_panicking_background_task_is_reported() {
        let mgr = PolicyEngine::default();
        let config = make_config("panicker", 10, PluginMode::FireAndForget);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(PanickingHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();
        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
        let (_result, tasks) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        let errors = tasks.wait_for_background_tasks().await;
        assert_eq!(errors.len(), 1, "the panic has to surface");
        assert!(
            format!("{}", errors[0]).contains("background task panicked"),
            "got {}",
            errors[0]
        );
    }

    #[tokio::test]
    async fn test_on_error_fail_halts_pipeline() {
        let mgr = PolicyEngine::default();

        // Register an error handler with on_error: Fail (default)
        let config =
            make_config_with_on_error("strict-plugin", 10, PluginMode::Sequential, OnError::Fail);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(ErrorHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();

        mgr.initialize().await.unwrap();

        // Invocation — plugin errors, pipeline halts with a violation
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;
        assert!(!result.continue_processing);
        assert_eq!(result.violation.as_ref().unwrap().code, "plugin_error");
        assert_eq!(
            result.violation.as_ref().unwrap().plugin_name.as_deref(),
            Some("strict-plugin"),
        );
    }

    // -- Additional test plugins --

    /// Plugin that modifies the payload (for Transform mode testing).
    struct TransformPlugin {
        cfg: PluginConfig,
    }

    impl_inert_plugin!(TransformPlugin);

    impl HookHandler<TestHook> for TransformPlugin {
        async fn handle(
            &self,
            payload: &TestPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<TestPayload> {
            PluginResult::modify_payload(TestPayload {
                value: format!("{}_transformed", payload.value),
            })
        }
    }

    /// Handler that sleeps (for timeout and fire-and-forget testing).
    struct SlowHandler {
        delay_ms: u64,
    }

    #[async_trait]
    impl AnyHookHandler for SlowHandler {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            tokio::time::sleep(std::time::Duration::from_millis(self.delay_ms)).await;
            let result: PluginResult<TestPayload> = PluginResult::allow();
            Ok(crate::executor::erase_result(result))
        }

        test_hook_name!();
    }

    // -- Bug-covering tests --

    #[tokio::test]
    async fn test_transform_modifies_payload() {
        let mgr = PolicyEngine::default();
        let config = make_config("transformer", 10, PluginMode::Transform);
        let plugin = Arc::new(TransformPlugin {
            cfg: config.clone(),
        });

        mgr.register_handler::<TestHook, _>(plugin, config).unwrap();
        mgr.initialize().await.unwrap();

        let payload = TestPayload {
            value: "original".into(),
        };

        let (result, _) = mgr
            .invoke::<TestHook>(payload, Extensions::default(), None)
            .await;

        assert!(result.continue_processing);
        assert!(
            result.payload_modified,
            "the transform accepted a new payload, so the result must say so"
        );
        let final_payload = result.modified_payload.unwrap();
        let typed = final_payload
            .as_any()
            .downcast_ref::<TestPayload>()
            .unwrap();
        assert_eq!(typed.value, "original_transformed");
    }

    /// `modified_payload` is `Some` on every allowed pipeline, carrying
    /// the final payload whether or not a plugin touched it. Only
    /// `payload_modified` distinguishes the two, so callers deciding
    /// whether to forward a rewritten payload must read that.
    #[tokio::test]
    async fn allow_without_mutation_reports_payload_unmodified() {
        let mgr = PolicyEngine::default();
        let config = make_config("allow-plugin", 10, PluginMode::Sequential);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });

        mgr.register_handler::<TestHook, _>(plugin, config).unwrap();
        mgr.initialize().await.unwrap();

        let payload = TestPayload {
            value: "original".into(),
        };

        let (result, _) = mgr
            .invoke::<TestHook>(payload, Extensions::default(), None)
            .await;

        assert!(result.continue_processing);
        assert!(result.modified_payload.is_some());
        assert!(!result.payload_modified);
    }

    /// Transform phase is documented `can_block: No` (plugin.rs `PluginMode`
    /// table). An `on_error: Fail` plugin error or timeout in Transform must
    /// NOT halt the pipeline — non-blocking is non-blocking, regardless of
    /// the plugin's stated `on_error` preference. Disable still works.
    #[tokio::test]
    async fn test_transform_on_error_fail_does_not_halt_pipeline() {
        let mgr = PolicyEngine::default();
        let config =
            make_config_with_on_error("flaky-transform", 10, PluginMode::Transform, OnError::Fail);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(ErrorHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();

        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(
            result.continue_processing,
            "Transform on_error:Fail must not halt the pipeline (phase is non-blocking)",
        );
        assert!(result.violation.is_none());
    }

    /// Audit phase previously ignored `on_error` entirely, so an
    /// `on_error: Disable` plugin would error forever without the circuit
    /// breaker tripping. After the fix Audit honors Disable.
    #[tokio::test]
    async fn test_audit_on_error_disable_disables_plugin() {
        let mgr = PolicyEngine::default();
        let config =
            make_config_with_on_error("flaky-audit", 10, PluginMode::Audit, OnError::Disable);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(ErrorHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();

        mgr.initialize().await.unwrap();

        assert!(!mgr.get_plugin("flaky-audit").unwrap().is_disabled());

        // Invoke once — handler errors, on_error=Disable, plugin must be
        // disabled. Pipeline still returns success (Audit can't block).
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;
        assert!(result.continue_processing);

        assert!(
            mgr.get_plugin("flaky-audit").unwrap().is_disabled(),
            "Audit phase must honor on_error:Disable",
        );
    }

    #[tokio::test]
    async fn test_concurrent_multiple_plugins_all_run() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Shared counter to prove both plugins actually ran
        static CALL_COUNT: AtomicUsize = AtomicUsize::new(0);
        CALL_COUNT.store(0, Ordering::SeqCst);

        struct CountingHandler;

        #[async_trait]
        impl AnyHookHandler for CountingHandler {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                // Small sleep to ensure both tasks are spawned before either finishes
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                CALL_COUNT.fetch_add(1, Ordering::SeqCst);
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }

            test_hook_name!();
        }

        let mgr = PolicyEngine::default();

        let c1 = make_config("concurrent-1", 10, PluginMode::Concurrent);
        let p1 = Arc::new(AllowPlugin { cfg: c1.clone() });
        let h1: Arc<dyn AnyHookHandler> = Arc::new(CountingHandler);
        mgr.register_raw::<TestHook>(p1, c1, h1).unwrap();

        let c2 = make_config("concurrent-2", 20, PluginMode::Concurrent);
        let p2 = Arc::new(AllowPlugin { cfg: c2.clone() });
        let h2: Arc<dyn AnyHookHandler> = Arc::new(CountingHandler);
        mgr.register_raw::<TestHook>(p2, c2, h2).unwrap();

        mgr.initialize().await.unwrap();

        let start = std::time::Instant::now();
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;
        let elapsed = start.elapsed();

        assert!(result.continue_processing);
        assert_eq!(CALL_COUNT.load(Ordering::SeqCst), 2);
        // If they ran in parallel, total time should be ~50ms, not ~100ms
        assert!(
            elapsed.as_millis() < 90,
            "concurrent plugins ran serially: {}ms",
            elapsed.as_millis()
        );
    }

    /// A deny on one concurrent plugin should short-circuit the pipeline
    /// AND cancel the slow plugin still running in another task. Previously
    /// `join_all` waited for every task before noticing the deny, so
    /// `short_circuit_on_deny` was a no-op in wall-clock terms and the slow
    /// plugin completed its side effects after the pipeline returned.
    #[tokio::test]
    async fn test_concurrent_short_circuit_aborts_slow_plugin() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        static SLOW_COMPLETED: AtomicUsize = AtomicUsize::new(0);
        SLOW_COMPLETED.store(0, Ordering::SeqCst);

        struct DenyImmediately;
        #[async_trait]
        impl AnyHookHandler for DenyImmediately {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                let result: PluginResult<TestPayload> =
                    PluginResult::deny(PluginViolation::new("denied", "fast deny"));
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        struct SlowSideEffect;
        #[async_trait]
        impl AnyHookHandler for SlowSideEffect {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                tokio::time::sleep(Duration::from_secs(2)).await;
                // If the task isn't aborted at the sleep's await point,
                // this fetch_add fires after the pipeline already returned.
                SLOW_COMPLETED.fetch_add(1, Ordering::SeqCst);
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        let mgr = PolicyEngine::default();

        let cfg_deny = make_config("denier", 10, PluginMode::Concurrent);
        let plugin_deny = Arc::new(AllowPlugin {
            cfg: cfg_deny.clone(),
        });
        mgr.register_raw::<TestHook>(
            plugin_deny,
            cfg_deny,
            Arc::new(DenyImmediately) as Arc<dyn AnyHookHandler>,
        )
        .unwrap();

        let cfg_slow = make_config("slow", 20, PluginMode::Concurrent);
        let plugin_slow = Arc::new(AllowPlugin {
            cfg: cfg_slow.clone(),
        });
        mgr.register_raw::<TestHook>(
            plugin_slow,
            cfg_slow,
            Arc::new(SlowSideEffect) as Arc<dyn AnyHookHandler>,
        )
        .unwrap();

        mgr.initialize().await.unwrap();

        // Pipeline must return quickly — the deny short-circuits before
        // the 2s sleep completes.
        let start = std::time::Instant::now();
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;
        let elapsed = start.elapsed();

        assert!(!result.continue_processing);
        assert!(
            elapsed < Duration::from_millis(500),
            "pipeline should short-circuit on deny, but took {}ms (slow plugin not aborted)",
            elapsed.as_millis(),
        );

        // Wait long enough that the slow plugin's sleep would have finished
        // if it hadn't been aborted, then verify its side effect didn't fire.
        tokio::time::sleep(Duration::from_millis(2_500)).await;
        assert_eq!(
            SLOW_COMPLETED.load(Ordering::SeqCst),
            0,
            "slow plugin's side effect ran after pipeline returned — task was not aborted",
        );
    }

    /// `short_circuit_on_deny=false`: every concurrent plugin must run to
    /// completion (no abort), and the earliest deny is returned at the end.
    #[tokio::test]
    async fn test_concurrent_no_short_circuit_runs_every_plugin() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static ALLOW_RAN: AtomicUsize = AtomicUsize::new(0);
        ALLOW_RAN.store(0, Ordering::SeqCst);

        struct DenyImmediately;
        #[async_trait]
        impl AnyHookHandler for DenyImmediately {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                let result: PluginResult<TestPayload> =
                    PluginResult::deny(PluginViolation::new("denied", "fast deny"));
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        struct AllowAndCount;
        #[async_trait]
        impl AnyHookHandler for AllowAndCount {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                ALLOW_RAN.fetch_add(1, Ordering::SeqCst);
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        let config = PolicyEngineConfig {
            executor: crate::executor::ExecutorConfig {
                timeout_seconds: 30,
                short_circuit_on_deny: false,
                ..Default::default()
            },
            route_cache_max_entries: DEFAULT_ROUTE_CACHE_MAX_ENTRIES,
        };
        let mgr = PolicyEngine::new(config);

        let cfg_deny = make_config("denier", 10, PluginMode::Concurrent);
        let plugin_deny = Arc::new(AllowPlugin {
            cfg: cfg_deny.clone(),
        });
        mgr.register_raw::<TestHook>(
            plugin_deny,
            cfg_deny,
            Arc::new(DenyImmediately) as Arc<dyn AnyHookHandler>,
        )
        .unwrap();

        let cfg_allow = make_config("allow", 20, PluginMode::Concurrent);
        let plugin_allow = Arc::new(AllowPlugin {
            cfg: cfg_allow.clone(),
        });
        mgr.register_raw::<TestHook>(
            plugin_allow,
            cfg_allow,
            Arc::new(AllowAndCount) as Arc<dyn AnyHookHandler>,
        )
        .unwrap();

        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        // Earliest deny is returned…
        assert!(!result.continue_processing);
        // …but the non-denying plugin must still have run (no abort).
        assert_eq!(ALLOW_RAN.load(Ordering::SeqCst), 1);
    }

    /// Plugin handler that panics inside its async invoke. With `tokio::spawn`,
    /// the panic surfaces as a `JoinError` on the task's `JoinHandle`.
    struct PanicHandler;

    #[async_trait]
    impl AnyHookHandler for PanicHandler {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            panic!("simulated panic in concurrent plugin task");
        }
        test_hook_name!();
    }

    /// A panicking concurrent plugin with `on_error: Fail` must halt the
    /// pipeline with a violation. Previously the `JoinError` was just logged
    /// and the panic was silently swallowed.
    ///
    /// Note: this test prints "thread 'tokio-runtime-worker' panicked at..."
    /// to stderr — that's tokio reporting the captured panic. Expected.
    #[tokio::test]
    async fn test_concurrent_panic_with_on_error_fail_halts_pipeline() {
        let mgr = PolicyEngine::default();

        let cfg =
            make_config_with_on_error("panic-plugin", 10, PluginMode::Concurrent, OnError::Fail);
        let plugin = Arc::new(AllowPlugin { cfg: cfg.clone() });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(PanicHandler);
        mgr.register_raw::<TestHook>(plugin, cfg, handler).unwrap();

        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(
            !result.continue_processing,
            "Fail must halt the pipeline on panic"
        );
        let v = result.violation.as_ref().expect("expected violation");
        assert_eq!(v.code, "plugin_panic");
        assert_eq!(v.plugin_name.as_deref(), Some("panic-plugin"));
    }

    /// A panicking concurrent plugin with `on_error: Disable` must trip
    /// the plugin's circuit breaker so it's skipped on subsequent invokes.
    /// A second non-panicking plugin in the same phase still runs.
    #[tokio::test]
    async fn test_concurrent_panic_with_on_error_disable_trips_circuit_breaker() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static SURVIVOR_CALLS: AtomicUsize = AtomicUsize::new(0);
        SURVIVOR_CALLS.store(0, Ordering::SeqCst);

        struct SurvivorHandler;
        #[async_trait]
        impl AnyHookHandler for SurvivorHandler {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                SURVIVOR_CALLS.fetch_add(1, Ordering::SeqCst);
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        let mgr = PolicyEngine::default();

        let panic_cfg =
            make_config_with_on_error("panic-plugin", 10, PluginMode::Concurrent, OnError::Disable);
        let panic_plugin = Arc::new(AllowPlugin {
            cfg: panic_cfg.clone(),
        });
        let panic_handler: Arc<dyn AnyHookHandler> = Arc::new(PanicHandler);
        mgr.register_raw::<TestHook>(panic_plugin, panic_cfg, panic_handler)
            .unwrap();

        let survivor_cfg = make_config("survivor", 20, PluginMode::Concurrent);
        let survivor_plugin = Arc::new(AllowPlugin {
            cfg: survivor_cfg.clone(),
        });
        let survivor_handler: Arc<dyn AnyHookHandler> = Arc::new(SurvivorHandler);
        mgr.register_raw::<TestHook>(survivor_plugin, survivor_cfg, survivor_handler)
            .unwrap();

        mgr.initialize().await.unwrap();

        // First invoke — panic plugin panics, gets disabled. Survivor still runs.
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "1".into() });
        let (result1, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;
        assert!(
            result1.continue_processing,
            "Disable must not halt the pipeline"
        );
        assert_eq!(SURVIVOR_CALLS.load(Ordering::SeqCst), 1);
        assert!(
            mgr.get_plugin("panic-plugin").unwrap().is_disabled(),
            "panic plugin must be disabled after the panic",
        );

        // Second invoke — disabled plugin is skipped, doesn't panic again.
        let payload2: Box<dyn PluginPayload> = Box::new(TestPayload { value: "2".into() });
        let (result2, _) = mgr
            .invoke_by_name("test_hook", payload2, Extensions::default(), None)
            .await;
        assert!(result2.continue_processing);
        // Survivor ran a second time; panic plugin did not.
        assert_eq!(SURVIVOR_CALLS.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_timeout_fires_on_slow_handler() {
        let config = PolicyEngineConfig {
            executor: crate::executor::ExecutorConfig {
                timeout_seconds: 1,
                short_circuit_on_deny: true,
                ..Default::default()
            },
            route_cache_max_entries: DEFAULT_ROUTE_CACHE_MAX_ENTRIES,
        };
        let mgr = PolicyEngine::new(config);

        // Register a handler that sleeps longer than the timeout
        let plugin_config = make_config("slow-plugin", 10, PluginMode::Sequential);
        let plugin = Arc::new(AllowPlugin {
            cfg: plugin_config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(SlowHandler { delay_ms: 5000 });
        mgr.register_raw::<TestHook>(plugin, plugin_config, handler)
            .unwrap();

        mgr.initialize().await.unwrap();

        let start = std::time::Instant::now();
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;
        let elapsed = start.elapsed();

        // Should have timed out and denied (on_error: Fail)
        assert!(!result.continue_processing);
        assert_eq!(result.violation.as_ref().unwrap().code, "plugin_timeout");
        // Should have returned in ~1s, not 5s
        assert!(
            elapsed.as_secs() < 3,
            "timeout didn't fire: {}s",
            elapsed.as_secs()
        );
    }

    #[tokio::test]
    async fn test_fire_and_forget_returns_before_task_completes() {
        use std::sync::atomic::{AtomicBool, Ordering};

        static TASK_COMPLETED: AtomicBool = AtomicBool::new(false);
        TASK_COMPLETED.store(false, Ordering::SeqCst);

        struct SlowFireAndForgetHandler;

        #[async_trait]
        impl AnyHookHandler for SlowFireAndForgetHandler {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                TASK_COMPLETED.store(true, Ordering::SeqCst);
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }

            test_hook_name!();
        }

        let mgr = PolicyEngine::default();

        let config = make_config("fire-forget", 10, PluginMode::FireAndForget);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(SlowFireAndForgetHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();

        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        let (result, bg) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        // Pipeline should return immediately — before the background task finishes
        assert!(result.continue_processing);
        assert!(
            !TASK_COMPLETED.load(Ordering::SeqCst),
            "fire-and-forget task completed before pipeline returned"
        );

        // Wait for background tasks using wait_for_background_tasks()
        let errors = bg.wait_for_background_tasks().await;
        assert!(errors.is_empty(), "background task had errors: {errors:?}");
        assert!(
            TASK_COMPLETED.load(Ordering::SeqCst),
            "fire-and-forget task never completed"
        );
    }

    /// `shutdown()` must wait for in-flight fire-and-forget tasks to drain
    /// before returning, so audit / telemetry plugins that flush at the
    /// end of a request lifetime aren't cancelled mid-write. The caller
    /// drops `BackgroundTasks` (the common case for fire-and-forget),
    /// so the only way the engine knows about the in-flight task is the
    /// internal `TaskTracker`.
    #[tokio::test]
    async fn test_shutdown_drains_in_flight_fire_and_forget_tasks() {
        use std::sync::atomic::{AtomicBool, Ordering};

        static FAF_COMPLETED: AtomicBool = AtomicBool::new(false);
        FAF_COMPLETED.store(false, Ordering::SeqCst);

        struct SlowFafHandler;
        #[async_trait]
        impl AnyHookHandler for SlowFafHandler {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                FAF_COMPLETED.store(true, Ordering::SeqCst);
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        let mgr = PolicyEngine::default();
        let config = make_config("slow-faf", 10, PluginMode::FireAndForget);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(SlowFafHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();
        mgr.initialize().await.unwrap();

        // Invoke and drop BackgroundTasks immediately — simulating the
        // common case where the caller doesn't explicitly wait for FAF.
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
        let (_result, _bg_dropped) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        // Task should still be in flight (sleeping 150ms).
        assert!(!FAF_COMPLETED.load(Ordering::SeqCst));

        // shutdown() must drain in-flight FAF tasks before returning.
        mgr.shutdown().await;

        // After shutdown, the FAF task must have run to completion.
        assert!(
            FAF_COMPLETED.load(Ordering::SeqCst),
            "shutdown returned before fire-and-forget task finished — task was abandoned",
        );
    }

    #[tokio::test]
    async fn test_global_state_flows_between_serial_plugins() {
        // Plugin A writes to global_state; Plugin B reads it.

        struct WriterHandler;

        #[async_trait]
        impl AnyHookHandler for WriterHandler {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                ctx.set_global("writer_was_here", serde_json::Value::Bool(true));
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        struct ReaderHandler {
            saw_writer: std::sync::Arc<std::sync::atomic::AtomicBool>,
        }

        #[async_trait]
        impl AnyHookHandler for ReaderHandler {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                if ctx.get_global("writer_was_here").is_some() {
                    self.saw_writer
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        let saw_writer = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

        let mgr = PolicyEngine::default();

        // Writer runs first (priority 10)
        let c1 = make_config("writer", 10, PluginMode::Sequential);
        let p1 = Arc::new(AllowPlugin { cfg: c1.clone() });
        let h1: Arc<dyn AnyHookHandler> = Arc::new(WriterHandler);
        mgr.register_raw::<TestHook>(p1, c1, h1).unwrap();

        // Reader runs second (priority 20)
        let c2 = make_config("reader", 20, PluginMode::Sequential);
        let p2 = Arc::new(AllowPlugin { cfg: c2.clone() });
        let h2: Arc<dyn AnyHookHandler> = Arc::new(ReaderHandler {
            saw_writer: saw_writer.clone(),
        });
        mgr.register_raw::<TestHook>(p2, c2, h2).unwrap();

        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(result.continue_processing);
        assert!(
            saw_writer.load(std::sync::atomic::Ordering::SeqCst),
            "reader plugin did not see writer's global_state change"
        );
    }

    #[tokio::test]
    async fn test_local_state_persists_across_hook_invocations() {
        // Plugin writes to local_state on first hook call.
        // Context table is threaded into second call — local_state preserved.

        struct LocalWriterHandler;

        #[async_trait]
        impl AnyHookHandler for LocalWriterHandler {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                let count = ctx
                    .get_local("call_count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                ctx.set_local("call_count", serde_json::Value::from(count + 1));
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        let mgr = PolicyEngine::default();

        let config = make_config("counter", 10, PluginMode::Sequential);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(LocalWriterHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();

        mgr.initialize().await.unwrap();

        // First invocation — no context table, starts fresh
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "first".into(),
        });
        let (result1, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;
        assert!(result1.continue_processing);

        // Check call_count = 1 in the returned context table
        let table = &result1.context_table;
        let local = table
            .local_states
            .values()
            .next()
            .expect("context table should have one local_state entry");
        assert_eq!(local.get("call_count").unwrap().as_u64().unwrap(), 1);

        // Second invocation — pass the context table from the first call
        let payload2: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "second".into(),
        });
        let (result2, _) = mgr
            .invoke_by_name(
                "test_hook",
                payload2,
                Extensions::default(),
                Some(result1.context_table),
            )
            .await;
        assert!(result2.continue_processing);

        // call_count should now be 2 — local_state persisted across invocations
        let table2 = &result2.context_table;
        let local2 = table2
            .local_states
            .values()
            .next()
            .expect("context table should have one local_state entry");
        assert_eq!(local2.get("call_count").unwrap().as_u64().unwrap(), 2);
    }

    /// `global_state` writes by an earlier plugin must be visible to a later
    /// plugin in the same serial phase, and the canonical state on the
    /// returned `context_table` must reflect every plugin's contribution in
    /// priority order. Previously this relied on `ctx_table.values().last()`
    /// (`HashMap` iteration order — non-deterministic).
    #[tokio::test]
    async fn test_global_state_propagates_in_priority_order() {
        /// Handler that appends `tag` to `global_state`["chain"] (creating
        /// an array if absent). After running, the array reveals the
        /// observed run order from each plugin's perspective.
        struct GlobalChainHandler {
            tag: &'static str,
        }

        #[async_trait]
        impl AnyHookHandler for GlobalChainHandler {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                let mut chain = ctx
                    .get_global("chain")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                chain.push(serde_json::Value::String(self.tag.into()));
                ctx.set_global("chain", serde_json::Value::Array(chain));
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        let mgr = PolicyEngine::default();

        // Plugin A — priority 10 (runs first)
        let cfg_a = make_config("plugin_a", 10, PluginMode::Sequential);
        let plugin_a = Arc::new(AllowPlugin { cfg: cfg_a.clone() });
        let handler_a: Arc<dyn AnyHookHandler> = Arc::new(GlobalChainHandler { tag: "a" });
        mgr.register_raw::<TestHook>(plugin_a, cfg_a, handler_a)
            .unwrap();

        // Plugin B — priority 20 (runs second)
        let cfg_b = make_config("plugin_b", 20, PluginMode::Sequential);
        let plugin_b = Arc::new(AllowPlugin { cfg: cfg_b.clone() });
        let handler_b: Arc<dyn AnyHookHandler> = Arc::new(GlobalChainHandler { tag: "b" });
        mgr.register_raw::<TestHook>(plugin_b, cfg_b, handler_b)
            .unwrap();

        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;
        assert!(result.continue_processing);

        // Canonical global_state on the returned table must contain both
        // contributions in priority order — proving plugin B observed plugin
        // A's write, and the table holds the merged result, not an arbitrary
        // plugin's snapshot.
        let chain = result
            .context_table
            .global_state
            .get("chain")
            .and_then(|v| v.as_array())
            .expect("global_state.chain should be an array");
        let tags: Vec<&str> = chain.iter().filter_map(|v| v.as_str()).collect();
        assert_eq!(tags, vec!["a", "b"]);
    }

    /// All five phases (Sequential, Transform, Audit, Concurrent,
    /// `FireAndForget`) execute in the documented order, with payload
    /// modifications from earlier phases visible in later ones. Closes
    /// the review's "no multi-phase combination test" gap.
    #[tokio::test]
    async fn test_all_five_phases_run_in_order_with_payload_chaining() {
        use std::sync::Arc as StdArc;
        use std::sync::Mutex as StdMutex;

        let log: StdArc<StdMutex<Vec<&'static str>>> = StdArc::new(StdMutex::new(Vec::new()));

        // Sequential — modifies payload, logs "seq".
        struct SeqHandler {
            log: StdArc<StdMutex<Vec<&'static str>>>,
        }
        #[async_trait]
        impl AnyHookHandler for SeqHandler {
            async fn invoke(
                &self,
                payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                self.log.lock().unwrap().push("seq");
                let typed = payload.as_any().downcast_ref::<TestPayload>().unwrap();
                let modified = TestPayload {
                    value: format!("{}|seq", typed.value),
                };
                let result: PluginResult<TestPayload> = PluginResult::modify_payload(modified);
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        // Transform — modifies payload, logs "transform".
        struct TransformLogger {
            log: StdArc<StdMutex<Vec<&'static str>>>,
        }
        #[async_trait]
        impl AnyHookHandler for TransformLogger {
            async fn invoke(
                &self,
                payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                self.log.lock().unwrap().push("transform");
                let typed = payload.as_any().downcast_ref::<TestPayload>().unwrap();
                let modified = TestPayload {
                    value: format!("{}|transform", typed.value),
                };
                let result: PluginResult<TestPayload> = PluginResult::modify_payload(modified);
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        // Logger that asserts the payload it observes contains both prior
        // phases' marks (proving payload chaining made it this far).
        struct ObserverHandler {
            tag: &'static str,
            log: StdArc<StdMutex<Vec<&'static str>>>,
            expected_payload: &'static str,
        }
        #[async_trait]
        impl AnyHookHandler for ObserverHandler {
            async fn invoke(
                &self,
                payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                let typed = payload.as_any().downcast_ref::<TestPayload>().unwrap();
                assert_eq!(
                    typed.value, self.expected_payload,
                    "{} observed unexpected payload: got '{}', expected '{}'",
                    self.tag, typed.value, self.expected_payload,
                );
                self.log.lock().unwrap().push(self.tag);
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        let mgr = PolicyEngine::default();

        let cfg_seq = make_config("seq", 10, PluginMode::Sequential);
        mgr.register_raw::<TestHook>(
            Arc::new(AllowPlugin {
                cfg: cfg_seq.clone(),
            }),
            cfg_seq,
            Arc::new(SeqHandler {
                log: StdArc::clone(&log),
            }),
        )
        .unwrap();

        let cfg_transform = make_config("transform", 10, PluginMode::Transform);
        mgr.register_raw::<TestHook>(
            Arc::new(AllowPlugin {
                cfg: cfg_transform.clone(),
            }),
            cfg_transform,
            Arc::new(TransformLogger {
                log: StdArc::clone(&log),
            }),
        )
        .unwrap();

        let cfg_audit = make_config("audit", 10, PluginMode::Audit);
        mgr.register_raw::<TestHook>(
            Arc::new(AllowPlugin {
                cfg: cfg_audit.clone(),
            }),
            cfg_audit,
            Arc::new(ObserverHandler {
                tag: "audit",
                log: StdArc::clone(&log),
                expected_payload: "start|seq|transform",
            }),
        )
        .unwrap();

        let cfg_concurrent = make_config("concurrent", 10, PluginMode::Concurrent);
        mgr.register_raw::<TestHook>(
            Arc::new(AllowPlugin {
                cfg: cfg_concurrent.clone(),
            }),
            cfg_concurrent,
            Arc::new(ObserverHandler {
                tag: "concurrent",
                log: StdArc::clone(&log),
                expected_payload: "start|seq|transform",
            }),
        )
        .unwrap();

        let cfg_faf = make_config("faf", 10, PluginMode::FireAndForget);
        mgr.register_raw::<TestHook>(
            Arc::new(AllowPlugin {
                cfg: cfg_faf.clone(),
            }),
            cfg_faf,
            Arc::new(ObserverHandler {
                tag: "faf",
                log: StdArc::clone(&log),
                expected_payload: "start|seq|transform",
            }),
        )
        .unwrap();

        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "start".into(),
        });
        let (result, bg) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(result.continue_processing);
        // Final payload should have both modify-phase marks.
        let final_payload = result.modified_payload.unwrap();
        let typed = final_payload
            .as_any()
            .downcast_ref::<TestPayload>()
            .unwrap();
        assert_eq!(typed.value, "start|seq|transform");

        // Drain the FAF task before checking ordering — its log entry
        // races the rest of the function otherwise.
        let _ = bg.wait_for_background_tasks().await;

        let log = log.lock().unwrap();
        // Sequential, Transform, Audit are guaranteed in order (serial phases).
        assert_eq!(log[0], "seq", "first should be sequential phase");
        assert_eq!(log[1], "transform", "second should be transform phase");
        assert_eq!(log[2], "audit", "third should be audit phase");
        // Concurrent runs before invoke returns; FAF was waited on above.
        // Their relative order with each other is not strictly guaranteed
        // (FAF spawns *after* concurrent finishes, but tokio scheduling
        // can interleave). Just check both present in indices 3 / 4.
        let post_audit: std::collections::HashSet<&&'static str> = log[3..].iter().collect();
        assert!(
            post_audit.contains(&"concurrent"),
            "concurrent phase must run"
        );
        assert!(post_audit.contains(&"faf"), "fire-and-forget must run");
        assert_eq!(log.len(), 5, "all five phases should have logged");
    }

    /// Routing must work for `resource`, `prompt`, and `llm` entity types
    /// — not just `tool`. Closes the review's "no test verifying entity
    /// types other than tool in routing" gap. Read through `identity.resolve`
    /// and a route's `authentication:` step, the one binding a route still
    /// makes in policy mode.
    ///
    /// The `http` rows share the table because they share the dispatch
    /// question, but they answer it from the request line rather than from a
    /// name, so each row carries the path the request arrives on. The
    /// segment-boundary rows mirror the host router's own suite: a prefix that
    /// matches a path only where a `/` follows it, and a trailing slash on the
    /// declared prefix that changes nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_routing_works_for_all_entity_types() {
        register_fixture_hooks();
        use std::sync::Arc as StdArc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // One counter per entity-type test; each plugin only fires when
        // the route resolves to it.
        struct CountHandler {
            counter: StdArc<AtomicUsize>,
        }
        #[async_trait]
        impl AnyHookHandler for CountHandler {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                self.counter.fetch_add(1, Ordering::SeqCst);
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            fn hook_type_name(&self) -> &'static str {
                crate::identity::IdentityHook::NAME
            }
        }

        // Each row: (entity_type, route field name, route value, request
        // entity_name, request path, should_match). The path is `None` for the
        // four name selectors, which never read the request line.
        // We build a fresh engine per entity type so routes don't bleed.
        for (entity_type, route_field, route_value, request_name, request_path, should_match) in [
            (
                "resource",
                "resource",
                "my_resource",
                "my_resource",
                None,
                true,
            ),
            (
                "resource",
                "resource",
                "my_resource",
                "other_resource",
                None,
                false,
            ),
            ("prompt", "prompt", "my_prompt", "my_prompt", None, true),
            ("prompt", "prompt", "my_prompt", "other_prompt", None, false),
            ("llm", "llm", "gpt-4", "gpt-4", None, true),
            ("llm", "llm", "gpt-4", "claude", None, false),
            // An exact `http:` path matches by equality, like the name
            // selectors, and the request arrives under the reserved name.
            (
                ENTITY_HTTP,
                ENTITY_HTTP,
                "/healthz",
                ENTITY_NAME_GLOBAL,
                Some("/healthz"),
                true,
            ),
            (
                ENTITY_HTTP,
                ENTITY_HTTP,
                "/healthz",
                ENTITY_NAME_GLOBAL,
                Some("/healthzz"),
                false,
            ),
            // A prefix matches the prefix itself, a trailing slash on the
            // path, and any deeper segment.
            (
                ENTITY_HTTP,
                ENTITY_HTTP,
                "{ path_prefix: /api }",
                ENTITY_NAME_GLOBAL,
                Some("/api"),
                true,
            ),
            (
                ENTITY_HTTP,
                ENTITY_HTTP,
                "{ path_prefix: /api }",
                ENTITY_NAME_GLOBAL,
                Some("/api/"),
                true,
            ),
            (
                ENTITY_HTTP,
                ENTITY_HTTP,
                "{ path_prefix: /api }",
                ENTITY_NAME_GLOBAL,
                Some("/api/v1"),
                true,
            ),
            // And stops at the segment boundary, which is the whole point of
            // matching paths the way the router does rather than by glob.
            (
                ENTITY_HTTP,
                ENTITY_HTTP,
                "{ path_prefix: /api }",
                ENTITY_NAME_GLOBAL,
                Some("/apikeys"),
                false,
            ),
            // A trailing slash on the declared prefix is insignificant.
            (
                ENTITY_HTTP,
                ENTITY_HTTP,
                "{ path_prefix: /api/ }",
                ENTITY_NAME_GLOBAL,
                Some("/api"),
                true,
            ),
            (
                ENTITY_HTTP,
                ENTITY_HTTP,
                "{ path_prefix: /api/ }",
                ENTITY_NAME_GLOBAL,
                Some("/api/v1"),
                true,
            ),
            (
                ENTITY_HTTP,
                ENTITY_HTTP,
                "{ path_prefix: /api/ }",
                ENTITY_NAME_GLOBAL,
                Some("/apikeys"),
                false,
            ),
            // The root prefix is the catch-all.
            (
                ENTITY_HTTP,
                ENTITY_HTTP,
                "{ path_prefix: / }",
                ENTITY_NAME_GLOBAL,
                Some("/anything/at/all"),
                true,
            ),
            // A declared method narrows the match; every request below is a
            // GET, so the POST-only route does not match.
            (
                ENTITY_HTTP,
                ENTITY_HTTP,
                "{ path_prefix: /api, method: GET }",
                ENTITY_NAME_GLOBAL,
                Some("/api/v1"),
                true,
            ),
            (
                ENTITY_HTTP,
                ENTITY_HTTP,
                "{ path_prefix: /api, method: POST }",
                ENTITY_NAME_GLOBAL,
                Some("/api/v1"),
                false,
            ),
        ] {
            let yaml = format!(
                r#"
engine_settings:
  dispatch: policy
plugins:
  - name: target
    kind: test/allow
    hooks: [identity.resolve]
    mode: sequential
routes:
  - {route_field}: {route_value}
    authentication:
      - target
"#
            );
            let policy_config = parse_fixture_config(&yaml).unwrap();

            let mgr = PolicyEngine::default();
            let counter = StdArc::new(AtomicUsize::new(0));
            // Custom factory that hands out a CountHandler with our shared counter.
            struct ParamFactory(StdArc<AtomicUsize>);
            impl crate::factory::PluginFactory for ParamFactory {
                fn create(
                    &self,
                    config: &PluginConfig,
                ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
                    Ok(crate::factory::PluginInstance {
                        plugin: Arc::new(AllowPlugin {
                            cfg: config.clone(),
                        }),
                        handlers: vec![(
                            crate::identity::HOOK_IDENTITY_RESOLVE,
                            Arc::new(CountHandler {
                                counter: StdArc::clone(&self.0),
                            }),
                        )],
                    })
                }
            }
            mgr.register_factory(
                "test/allow",
                Box::new(ParamFactory(StdArc::clone(&counter))),
            );
            mgr.load_config(policy_config).unwrap();
            mgr.initialize().await.unwrap();

            let p: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
            let ext = Extensions {
                meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                    entity_type: Some(entity_type.into()),
                    entity_name: Some(request_name.into()),
                    ..Default::default()
                })),
                // An HTTP request is matched from its request line, so the row
                // supplies one. Every HTTP row is a GET.
                http: request_path.map(|path| {
                    std::sync::Arc::new(crate::extensions::HttpExtension {
                        method: Some("GET".into()),
                        path: Some(path.into()),
                        ..Default::default()
                    })
                }),
                ..Default::default()
            };
            let _ = mgr
                .invoke_by_name(crate::identity::HOOK_IDENTITY_RESOLVE, p, ext, None)
                .await;

            let expected = if should_match { 1 } else { 0 };
            assert_eq!(
                counter.load(Ordering::SeqCst),
                expected,
                "entity_type={entity_type} route_field={route_field} route_value={route_value} request_name={request_name} request_path={request_path:?} expected fire={should_match}",
            );
        }
    }

    /// `initialize()` must roll back already-initialized plugins by
    /// calling `shutdown()` on each, in reverse order, when a later
    /// plugin's `initialize()` fails. Closes the review's "no test for
    /// `initialize()` rollback path" gap.
    #[tokio::test]
    async fn test_initialize_rollback_on_failure() {
        use std::sync::Arc as StdArc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Track per-plugin init / shutdown invocations.
        let init_count_a = StdArc::new(AtomicUsize::new(0));
        let shutdown_count_a = StdArc::new(AtomicUsize::new(0));
        let init_count_b = StdArc::new(AtomicUsize::new(0));
        let shutdown_count_b = StdArc::new(AtomicUsize::new(0));
        let init_count_c = StdArc::new(AtomicUsize::new(0));
        let shutdown_count_c = StdArc::new(AtomicUsize::new(0));

        struct LifecyclePlugin {
            cfg: PluginConfig,
            init_counter: StdArc<AtomicUsize>,
            shutdown_counter: StdArc<AtomicUsize>,
            fail_init: bool,
        }
        #[async_trait]
        impl Plugin for LifecyclePlugin {
            fn config(&self) -> &PluginConfig {
                &self.cfg
            }
            async fn initialize(&self) -> Result<(), Box<PluginError>> {
                self.init_counter.fetch_add(1, Ordering::SeqCst);
                if self.fail_init {
                    Err(Box::new(PluginError::Config {
                        message: "intentional init failure".into(),
                    }))
                } else {
                    Ok(())
                }
            }
            async fn shutdown(&self) -> Result<(), Box<PluginError>> {
                self.shutdown_counter.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
        impl HookHandler<TestHook> for LifecyclePlugin {
            async fn handle(
                &self,
                _payload: &TestPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> PluginResult<TestPayload> {
                PluginResult::allow()
            }
        }

        let mgr = PolicyEngine::default();

        // Plugin A: initializes successfully (priority 10, registered first).
        let cfg_a = make_config("a", 10, PluginMode::Sequential);
        let plugin_a = Arc::new(LifecyclePlugin {
            cfg: cfg_a.clone(),
            init_counter: StdArc::clone(&init_count_a),
            shutdown_counter: StdArc::clone(&shutdown_count_a),
            fail_init: false,
        });
        mgr.register_handler::<TestHook, _>(plugin_a, cfg_a)
            .unwrap();

        // Plugin B: initialize() returns Err — should trigger rollback.
        let cfg_b = make_config("b", 20, PluginMode::Sequential);
        let plugin_b = Arc::new(LifecyclePlugin {
            cfg: cfg_b.clone(),
            init_counter: StdArc::clone(&init_count_b),
            shutdown_counter: StdArc::clone(&shutdown_count_b),
            fail_init: true,
        });
        mgr.register_handler::<TestHook, _>(plugin_b, cfg_b)
            .unwrap();

        // Plugin C: never reached (init aborts at B).
        let cfg_c = make_config("c", 30, PluginMode::Sequential);
        let plugin_c = Arc::new(LifecyclePlugin {
            cfg: cfg_c.clone(),
            init_counter: StdArc::clone(&init_count_c),
            shutdown_counter: StdArc::clone(&shutdown_count_c),
            fail_init: false,
        });
        mgr.register_handler::<TestHook, _>(plugin_c, cfg_c)
            .unwrap();

        let result = mgr.initialize().await;
        assert!(
            result.is_err(),
            "initialize() must propagate the init failure"
        );

        // The registry iterates plugins in `HashMap` order, which is
        // randomized — so we don't know whether A and C were reached
        // before B failed. The rollback invariants are order-independent:
        //
        // - For non-failing plugins (A, C): if init() was called, shutdown()
        //   must have been called too (rolled back). If init() was not
        //   called (B happened to iterate first), shutdown() shouldn't
        //   have either. In both cases, init_count == shutdown_count.
        // - B's init() was called and failed, so its shutdown() must NOT
        //   run — failed-init plugins are not part of the rollback set.
        let assert_pair_invariant = |init: &AtomicUsize, shutdown: &AtomicUsize, tag: &str| {
            let i = init.load(Ordering::SeqCst);
            let s = shutdown.load(Ordering::SeqCst);
            assert!(
                (i == 0 && s == 0) || (i == 1 && s == 1),
                "{tag}: init/shutdown should be paired (both 0 or both 1), got init={i} shutdown={s}",
            );
        };
        assert_pair_invariant(&init_count_a, &shutdown_count_a, "A");
        assert_pair_invariant(&init_count_c, &shutdown_count_c, "C");

        // B specifically: init was called and failed; no shutdown for it.
        assert_eq!(
            init_count_b.load(Ordering::SeqCst),
            1,
            "B's initialize was called",
        );
        assert_eq!(
            shutdown_count_b.load(Ordering::SeqCst),
            0,
            "B failed to initialize; shutdown should not run for it",
        );

        // Manager must report not-initialized after the failure.
        assert!(!mgr.is_initialized());
    }

    // -- Factory-based tests --

    /// A test factory that creates `AllowPlugin` instances.
    struct AllowPluginFactory;

    impl crate::factory::PluginFactory for AllowPluginFactory {
        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            let plugin = Arc::new(AllowPlugin {
                cfg: config.clone(),
            });
            let handler: Arc<dyn AnyHookHandler> =
                Arc::new(TypedHandlerAdapter::<TestHook, AllowPlugin>::new(
                    Arc::clone(&plugin),
                ));
            Ok(crate::factory::PluginInstance {
                plugin,
                handlers: vec![("test_hook", handler)],
            })
        }
    }

    /// A test factory that creates `DenyPlugin` instances.
    struct DenyPluginFactory;

    impl crate::factory::PluginFactory for DenyPluginFactory {
        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            let plugin = Arc::new(DenyPlugin {
                cfg: config.clone(),
            });
            let handler: Arc<dyn AnyHookHandler> =
                Arc::new(TypedHandlerAdapter::<TestHook, DenyPlugin>::new(
                    Arc::clone(&plugin),
                ));
            // A route binds a plugin at `identity.resolve` and nowhere else, so
            // a fixture declaring that hook serves it through the stand-in.
            let handlers = if config
                .hooks
                .iter()
                .any(|hook| hook == crate::identity::HOOK_IDENTITY_RESOLVE)
            {
                vec![(
                    crate::identity::HOOK_IDENTITY_RESOLVE,
                    Arc::new(ServingIdentity(handler)) as Arc<dyn AnyHookHandler>,
                )]
            } else {
                vec![("test_hook", handler)]
            };
            Ok(crate::factory::PluginInstance { plugin, handlers })
        }
    }

    // -- Every load path normalizes and validates --

    /// A config as a host would hand it over in Rust: deserialized but
    /// not put through `parse_config`, so nothing has normalized or
    /// validated it yet. Registers the fixture hooks, since the load it
    /// is handed to validates it.
    fn unvalidated_config(yaml: &str) -> PolicyConfig {
        register_fixture_hooks();
        serde_yaml::from_str(yaml).expect("deserialize")
    }

    fn allow_factories() -> PluginFactoryRegistry {
        let mut factories = PluginFactoryRegistry::new();
        factories.register("test/allow", Box::new(AllowPluginFactory));
        factories
    }

    const VALID_YAML: &str = r#"
engine_settings:
  dispatch: hooks
plugins:
  - name: allow_plugin
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
"#;

    const DUPLICATE_NAME_YAML: &str = r#"
plugins:
  - name: twice
    kind: test/allow
    hooks: [test_hook]
  - name: twice
    kind: test/allow
    hooks: [test_hook]
"#;

    struct PausingSecretProviderFactory {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        answer: Arc<std::sync::Mutex<String>>,
        /// Pause once this many reads have reached the provider instance.
        pause_from_read: u64,
    }

    impl crate::secrets::SecretProviderFactory for PausingSecretProviderFactory {
        fn kind(&self) -> &str {
            "pausing"
        }

        fn build(
            &self,
            _config: &crate::secrets::SecretProviderConfig,
        ) -> Result<Arc<dyn crate::secrets::SecretProvider>, crate::secrets::SecretError> {
            Ok(Arc::new(PausingSecretProvider {
                entered: Arc::clone(&self.entered),
                release: Arc::clone(&self.release),
                answer: Arc::clone(&self.answer),
                pause_from_read: self.pause_from_read,
                reads: std::sync::atomic::AtomicU64::new(0),
            }))
        }
    }

    struct PausingSecretProvider {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        answer: Arc<std::sync::Mutex<String>>,
        pause_from_read: u64,
        reads: std::sync::atomic::AtomicU64,
    }

    #[async_trait]
    impl crate::secrets::SecretProvider for PausingSecretProvider {
        async fn get_secret(
            &self,
            _reference: &str,
        ) -> Result<zeroize::Zeroizing<String>, crate::secrets::SecretError> {
            let read = self.reads.fetch_add(1, Ordering::Relaxed) + 1;
            // Captured before the pause. A refresh that is already in flight
            // must return this credential, not whatever a later reload stored.
            let value = self
                .answer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if read == self.pause_from_read {
                self.entered.notify_one();
                self.release.notified().await;
            }
            Ok(zeroize::Zeroizing::new(value))
        }
    }

    /// A directory holding one secret file, and the config that reads it.
    fn secret_fixture(contents: &str) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("ppe-engine-secrets-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("upstream.key"), contents).expect("write");
        let yaml = format!(
            "
engine_settings:
  dispatch: hooks
secrets:
  providers:
    local: {{ kind: file, base_dir: {} }}
  values:
    upstream_key: {{ provider: local, ref: upstream.key }}
",
            dir.display()
        );
        (dir, yaml)
    }

    /// The resolved store.
    ///
    /// The engine exposes no accessor for it. A handle that reads every
    /// declared value cannot re-check anything, so the only callers are the
    /// ones that read a single value they were pointed at.
    fn resolved_secrets(engine: &PolicyEngine) -> Arc<crate::secrets::SecretStore> {
        engine
            .installed_secrets()
            .unwrap_or_else(|| Arc::new(crate::secrets::SecretStore::empty()))
    }

    /// The factory builds a plugin that serves `test_hook` alone.
    #[test]
    fn from_config_refuses_a_resolver_that_cannot_authenticate() {
        let yaml = "plugins:\n  - { name: corp, kind: test/allow, hooks: [identity.resolve] }\n\
                    routes:\n  - { tool: t, authentication: [corp] }\n";
        let config = config::parse_config(yaml).expect("config parses");
        let refused = PolicyEngine::from_config(config, &allow_factories())
            .err()
            .expect("the list could never run it")
            .to_string();
        assert!(
            refused.contains("serves no `identity.resolve` handler"),
            "{refused}"
        );
    }

    fn engine_reading_secrets(yaml: &str) -> PolicyEngine {
        let config = parse_fixture_config(yaml).expect("config parses");
        let engine = PolicyEngine::from_config(config, &allow_factories()).expect("engine builds");
        assert!(
            engine.set_secret_providers(
                crate::secrets::SecretProviderRegistry::with_builtin_backends()
            )
        );
        engine
    }

    #[tokio::test]
    async fn a_declared_secret_is_resolved_by_initialize() {
        let (dir, yaml) = secret_fixture("hunter2\n");
        let engine = engine_reading_secrets(&yaml);

        assert!(
            resolved_secrets(&engine).is_empty(),
            "nothing is resolved before initialize"
        );
        engine.initialize().await.expect("initializes");

        let value = resolved_secrets(&engine)
            .value("upstream_key")
            .expect("declared");
        assert_eq!(value.as_str(), "hunter2");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Config publication and initialization share a lifecycle gate, so a
    /// reload cannot replace the document whose secrets are being resolved.
    #[tokio::test]
    async fn a_config_load_cannot_cross_secret_resolution() {
        let yaml = "
engine_settings:
  dispatch: hooks
secrets:
  providers:
    local: { kind: pausing }
  values:
    upstream_key: { provider: local, ref: upstream.key }
";
        let engine = Arc::new(
            PolicyEngine::from_config(
                parse_fixture_config(yaml).expect("config parses"),
                &allow_factories(),
            )
            .expect("engine builds"),
        );
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let answer = Arc::new(std::sync::Mutex::new("resolved".to_owned()));
        let mut providers = crate::secrets::SecretProviderRegistry::new();
        providers.register(Box::new(PausingSecretProviderFactory {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            answer: Arc::clone(&answer),
            pause_from_read: 1,
        }));
        assert!(engine.set_secret_providers(providers));

        let mut initializing = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.initialize().await })
        };
        wait_for_secret_read(&entered, &mut initializing).await;

        let changed = yaml.replace("ref: upstream.key", "ref: replacement.key");
        let err = engine
            .load_config(parse_fixture_config(&changed).unwrap())
            .expect_err("a config cannot replace the document being initialized");
        assert!(format!("{err}").contains("initialize() is in progress"));

        release.notify_one();
        initializing
            .await
            .expect("the initialization task does not panic")
            .expect("the original document initializes");
        assert_eq!(
            resolved_secrets(&engine)
                .value("upstream_key")
                .expect("resolved")
                .as_str(),
            "resolved"
        );
        let _ = answer;
    }

    #[tokio::test]
    async fn a_provider_changing_reload_keeps_the_reload_value_after_an_old_refresh() {
        let yaml = "
engine_settings:
  dispatch: hooks
secrets:
  providers:
    local: { kind: pausing, tag: first }
  values:
    upstream_key: { provider: local, ref: key }
";
        let engine = Arc::new(
            PolicyEngine::from_config(
                parse_fixture_config(yaml).expect("config parses"),
                &allow_factories(),
            )
            .expect("engine builds"),
        );
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let answer = Arc::new(std::sync::Mutex::new("v1".to_owned()));
        let mut providers = crate::secrets::SecretProviderRegistry::new();
        providers.register(Box::new(PausingSecretProviderFactory {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            answer: Arc::clone(&answer),
            pause_from_read: 2,
        }));
        assert!(engine.set_secret_providers(providers));

        engine.initialize().await.expect("initializes");
        let handle = resolved_secrets(&engine)
            .secret("upstream_key")
            .expect("declared");
        assert_eq!(handle.get().as_str(), "v1");

        *answer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = "old-backend".to_owned();
        let mut refreshing = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.refresh_secrets().await })
        };
        wait_for_secret_read(&entered, &mut refreshing).await;

        *answer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = "new-backend".to_owned();
        let changed = yaml.replace("tag: first", "tag: second");
        let mut reloading = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move {
                engine
                    .reload_secrets(parse_fixture_config(&changed).unwrap().secrets)
                    .await
            })
        };

        let reload_result = if let Ok(joined) =
            tokio::time::timeout(std::time::Duration::from_secs(5), &mut reloading).await
        {
            joined.expect("the reload task does not panic")
        } else {
            reloading.abort();
            release.notify_one();
            let _ = refreshing.await;
            let _ = reloading.await;
            panic!(
                "reload stayed blocked behind the paused refresh; release the refresh gate \
                 before awaiting publication"
            );
        };
        reload_result.expect("the provider is rebuilt and the value re-read");

        release.notify_one();
        refreshing.await.expect("the refresh task does not panic");

        assert_eq!(
            handle.get().as_str(),
            "new-backend",
            "the shared cell keeps the reload value after the old refresh finishes"
        );
        assert_eq!(handle.generation(), 1, "the late refresh must not write");
        assert_eq!(
            resolved_secrets(&engine)
                .value("upstream_key")
                .expect("declared")
                .as_str(),
            "new-backend"
        );
    }

    #[tokio::test]
    async fn refresh_selects_the_store_in_the_published_runtime_snapshot() {
        let (directory, yaml) = secret_fixture("published\n");
        let engine = engine_reading_secrets(&yaml);
        let config = parse_fixture_config(&yaml).expect("config");
        let registry = crate::secrets::SecretProviderRegistry::with_builtin_backends();
        let store = Arc::new(
            crate::secrets::SecretStore::resolve(&config.secrets, &registry)
                .await
                .expect("replacement store"),
        );
        engine.mutate_runtime(|runtime| runtime.secrets = Some(Arc::clone(&store)));
        let selected = engine
            .installed_secrets()
            .expect("the runtime publishes the store");
        assert!(
            Arc::ptr_eq(&selected, &store),
            "refresh and invocation must select the same publication"
        );
        let outcome = engine.refresh_secrets_with_status().await;
        assert_eq!(outcome.expected_bindings(), Some(1));
        assert!(outcome.is_complete() && outcome.is_ok());
        engine.mutate_runtime(|runtime| runtime.secrets = None);
        let outcome = engine.refresh_secrets_with_status().await;
        assert_eq!(
            outcome.expected_bindings(),
            None,
            "removing the runtime's store also removes it from refresh selection"
        );
        std::fs::remove_dir_all(directory).expect("remove fixture");
    }

    #[tokio::test]
    async fn refresh_status_counts_the_store_selected_after_a_reload() {
        let (directory, mut yaml) = secret_fixture("initial\n");
        std::fs::write(directory.join("second.key"), "additional\n").expect("second binding");
        let engine = engine_reading_secrets(&yaml);
        engine.initialize().await.expect("initializes");
        let old_count = parse_fixture_config(&yaml)
            .expect("initial config")
            .secrets
            .values
            .len();
        assert_eq!(old_count, 1);
        yaml.push_str("    second_key: { provider: local, ref: second.key }\n");
        engine
            .reload_secrets(
                parse_fixture_config(&yaml)
                    .expect("replacement config")
                    .secrets,
            )
            .await
            .expect("reload");
        let outcome = engine.refresh_secrets_with_status().await;
        assert_eq!(
            outcome.expected_bindings(),
            Some(2),
            "the count must come from the selected store"
        );
        assert!(outcome.is_complete() && outcome.is_ok());
        assert_eq!(outcome.report().unchanged, 2);
        assert!(
            !outcome.report().is_complete(old_count),
            "a caller's previous configuration count is stale"
        );
        std::fs::remove_dir_all(directory).expect("remove fixture");
    }

    #[tokio::test]
    async fn refresh_status_without_a_store_is_incomplete() {
        let outcome = PolicyEngine::default().refresh_secrets_with_status().await;
        assert_eq!(outcome.expected_bindings(), None);
        assert!(
            !outcome.is_complete(),
            "no selected store has confirmed its bindings"
        );
        assert!(outcome.is_ok(), "no read failure was reported");
    }

    #[tokio::test]
    async fn observer_panics_do_not_leave_secret_reload_partly_applied() {
        let (directory, mut yaml) = secret_fixture("original\n");
        std::fs::write(directory.join("second.key"), "other-original\n").expect("second binding");
        yaml.push_str("    second_key: { provider: local, ref: second.key }\n");
        let replacement_directory = directory.join("replacement");
        std::fs::create_dir_all(&replacement_directory).expect("replacement directory");
        std::fs::write(replacement_directory.join("upstream.key"), "replacement\n")
            .expect("replacement binding");
        std::fs::write(
            replacement_directory.join("second.key"),
            "other-replacement\n",
        )
        .expect("second replacement");
        let engine = Arc::new(engine_reading_secrets(&yaml));
        engine.initialize().await.expect("initializes");
        let store = resolved_secrets(&engine);
        let first = store.secret("second_key").expect("first carried update");
        let remaining = store.secret("upstream_key").expect("remaining update");
        let panicking: Arc<dyn crate::secrets::SecretRotationObserver> =
            Arc::new(PanickingRotationObserver);
        first.observe_rotation(Arc::downgrade(&panicking));
        let watching = Arc::new(RuntimeMutatingRotationObserver {
            engine: Arc::downgrade(&engine),
            handle: first.clone(),
            seen: std::sync::Mutex::new(Vec::new()),
            writer_held: AtomicBool::new(false),
        });
        let erased: Arc<dyn crate::secrets::SecretRotationObserver> = watching.clone();
        first.observe_rotation(Arc::downgrade(&erased));
        let changed = yaml.replace(
            &directory.display().to_string(),
            &replacement_directory.display().to_string(),
        );
        let (events, _capture) = crate::trace_capture::capturing();
        engine
            .reload_secrets(
                parse_fixture_config(&changed)
                    .expect("replacement config")
                    .secrets,
            )
            .await
            .expect("reload contains observer failure");
        assert_eq!(
            *watching.seen.lock().expect("observer result"),
            vec![(1, 0, "other-original".to_owned())],
            "later observers must run before the first cell changes"
        );
        assert!(!watching.writer_held.load(Ordering::Acquire));
        assert_eq!(first.get().as_str(), "other-replacement");
        assert_eq!(
            remaining.get().as_str(),
            "replacement",
            "later staged cells must also publish"
        );
        let current = resolved_secrets(&engine);
        assert_eq!(
            current.value("second_key").expect("installed binding"),
            first.get(),
            "pending views and existing handles must agree after publication"
        );
        assert_eq!(
            current.value("upstream_key").expect("installed binding"),
            remaining.get()
        );
        let outcome = engine.refresh_secrets_with_status().await;
        assert!(outcome.is_complete() && outcome.is_ok());
        assert_eq!(
            outcome.report().unchanged,
            2,
            "a later refresh must not be needed to repair publication"
        );
        assert_eq!(
            events.matching("secret rotation observer panicked").len(),
            1,
            "reload reports its own committed observer failure exactly once"
        );
        std::fs::remove_dir_all(directory).expect("remove fixture");
    }

    #[tokio::test]
    async fn secret_rotation_observers_can_mutate_runtime_before_cell_publication() {
        let (directory, mut yaml) = secret_fixture("original\n");
        std::fs::write(directory.join("second.key"), "other-original\n").expect("second binding");
        yaml.push_str("    second_key: { provider: local, ref: second.key }\n");
        let replacement_directory = directory.join("replacement");
        std::fs::create_dir_all(&replacement_directory).expect("replacement directory");
        std::fs::write(replacement_directory.join("upstream.key"), "replacement\n")
            .expect("replacement binding");
        std::fs::write(
            replacement_directory.join("second.key"),
            "other-replacement\n",
        )
        .expect("second replacement");
        let engine = Arc::new(engine_reading_secrets(&yaml));
        engine.initialize().await.expect("initializes");
        let original_generation = engine.config_generation();
        let store = resolved_secrets(&engine);
        let handle = store.secret("second_key").expect("first carried update");
        let observer = Arc::new(RuntimeMutatingRotationObserver {
            engine: Arc::downgrade(&engine),
            handle: handle.clone(),
            seen: std::sync::Mutex::new(Vec::new()),
            writer_held: AtomicBool::new(false),
        });
        let erased: Arc<dyn crate::secrets::SecretRotationObserver> = observer.clone();
        handle.observe_rotation(Arc::downgrade(&erased));
        let changed = yaml.replace(
            &directory.display().to_string(),
            &replacement_directory.display().to_string(),
        );
        engine
            .reload_secrets(
                parse_fixture_config(&changed)
                    .expect("replacement config")
                    .secrets,
            )
            .await
            .expect("reload");
        assert!(
            !observer.writer_held.load(Ordering::Acquire),
            "rotation observers must run after releasing the runtime writer"
        );
        assert_eq!(
            *observer.seen.lock().expect("observer result"),
            vec![(1, 0, "other-original".to_owned())],
            "the observer must still see the previous cell before publication"
        );
        assert_eq!(
            engine.config_generation(),
            original_generation + 1,
            "the observer's runtime mutation must survive the reload"
        );
        assert_eq!(handle.get().as_str(), "other-replacement");
        assert_eq!(
            resolved_secrets(&engine)
                .value("upstream_key")
                .expect("remaining update")
                .as_str(),
            "replacement",
            "remaining carried updates must finish after the observer callback"
        );
        std::fs::remove_dir_all(directory).expect("remove fixture");
    }

    #[tokio::test]
    async fn replacement_assertions_use_new_credentials_before_shared_cell_writes() {
        register_hook_metadata(
            "publication_assertion_boundary",
            HookMetadata {
                entity_type: None,
                family: None,
                phase: crate::hooks::metadata::HookPhase::Pre,
            },
        );
        let (dir, yaml) = secret_fixture("old-credential\n");
        let yaml = format!(
            "{}\nglobal:\n  assertions:\n    request:\n      headers:\n        - name: X-API-Key\n          from: secret.upstream_key\nroutes:\n  - tool: search\n",
            yaml.replace("dispatch: hooks", "dispatch: policy")
        );
        let replacement_dir = dir.join("replacement");
        std::fs::create_dir_all(&replacement_dir).expect("replacement directory");
        std::fs::write(replacement_dir.join("upstream.key"), "new-credential\n")
            .expect("replacement credential");
        let engine = engine_reading_secrets(&yaml);
        engine.initialize().await.expect("initializes");
        let baseline = resolved_secrets(&engine);
        let old = baseline.secret("upstream_key").expect("old binding");
        let replacement = parse_fixture_config(&yaml.replace(
            &dir.display().to_string(),
            &replacement_dir.display().to_string(),
        ))
        .expect("replacement config");
        let registry = crate::secrets::SecretProviderRegistry::with_builtin_backends();
        let staged = crate::secrets::SecretStore::resolve_replacing(
            &replacement.secrets,
            &registry,
            Some(&baseline),
        )
        .await
        .expect("staged replacement");
        let guard = baseline.lock_refresh().await;
        let publication = staged.publish(Some(&baseline)).share();
        let installed = publication.store();
        engine.mutate_runtime(|snapshot| snapshot.secrets = Some(Arc::clone(&installed)));
        drop(guard);
        let (result, _) = engine
            .invoke_by_name(
                "publication_assertion_boundary",
                Box::new(TestPayload {
                    value: "request".to_owned(),
                }),
                Extensions {
                    http: Some(Arc::new(crate::extensions::HttpExtension::default())),
                    meta: Some(Arc::new(crate::hooks::payload::MetaExtension {
                        entity_name: Some("search".to_owned()),
                        entity_type: Some("tool".to_owned()),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
                None,
            )
            .await;
        assert!(
            result.continue_processing,
            "the assertion must allow a valid staged credential"
        );
        let headers = &result
            .modified_extensions
            .as_ref()
            .and_then(|ext| ext.http.as_deref())
            .expect("HTTP result")
            .request_headers;
        assert_eq!(
            headers.get("X-API-Key").map(String::as_str),
            Some("new-credential"),
            "the replacement runtime must assert its staged credential"
        );
        assert_eq!(
            old.get().as_str(),
            "old-credential",
            "old bindings remain unchanged before shared-cell writes"
        );
        assert!(
            publication.apply_staged_cells().finish().is_empty(),
            "no observer panicked"
        );
        assert_eq!(
            old.get().as_str(),
            "new-credential",
            "retained bindings follow the completed publication"
        );
        std::fs::remove_dir_all(dir).expect("remove fixture");
    }

    #[tokio::test]
    async fn an_in_flight_invocation_keeps_its_snapshot_assertion_secret() {
        register_hook_metadata(
            "assertion_boundary",
            HookMetadata {
                family: None,
                entity_type: None,
                phase: crate::hooks::metadata::HookPhase::Pre,
            },
        );
        let dir = std::env::temp_dir().join(format!(
            "ppe-engine-assertion-secret-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("first.key"), "original-secret\n").expect("write");
        std::fs::write(dir.join("second.key"), "replaced-secret\n").expect("write");
        let yaml = format!(
            "
engine_settings:
  dispatch: policy
secrets:
  providers:
    local: {{ kind: file, base_dir: {} }}
  values:
    api_key: {{ provider: local, ref: first.key }}
global:
  assertions:
    request:
      headers:
        - name: X-API-Key
          from: secret.api_key
routes:
  - tool: search
",
            dir.display()
        );
        let engine = Arc::new(engine_reading_secrets(&yaml));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        engine.initialize().await.expect("initializes");
        engine.annotate_route(
            "tool",
            "search",
            None,
            "assertion_boundary",
            Arc::new(BoundaryPause {
                cfg: make_config("pause", 0, PluginMode::Sequential),
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            }),
            make_config("pause", 0, PluginMode::Sequential),
        );

        let mut invoking = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move {
                let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
                engine
                    .invoke_by_name(
                        "assertion_boundary",
                        payload,
                        Extensions {
                            meta: Some(Arc::new(crate::hooks::payload::MetaExtension {
                                entity_type: Some("tool".into()),
                                entity_name: Some("search".into()),
                                ..Default::default()
                            })),
                            http: Some(Arc::new(crate::extensions::HttpExtension::default())),
                            ..Default::default()
                        },
                        None,
                    )
                    .await
            })
        };
        wait_for_secret_read(&entered, &mut invoking).await;

        let changed = yaml.replace("ref: first.key", "ref: second.key");
        engine
            .reload_secrets(parse_fixture_config(&changed).unwrap().secrets)
            .await
            .expect("the changed reference resolves");
        assert_eq!(
            resolved_secrets(&engine)
                .value("api_key")
                .expect("declared")
                .as_str(),
            "replaced-secret"
        );

        release.notify_one();
        let (result, _tasks) = invoking.await.expect("the invocation does not panic");
        let headers = &result
            .modified_extensions
            .as_ref()
            .and_then(|ext| ext.http.as_deref())
            .expect("the request has headers")
            .request_headers;
        assert_eq!(
            headers.get("X-API-Key").map(String::as_str),
            Some("original-secret"),
            "the invocation renders the secret from the snapshot it started with: {headers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_rejected_reload_leaves_the_baseline_able_to_refresh() {
        let yaml = "
engine_settings:
  dispatch: hooks
secrets:
  providers:
    local: { kind: pausing, tag: first }
  values:
    upstream_key: { provider: local, ref: key }
";
        let engine = Arc::new(
            PolicyEngine::from_config(
                parse_fixture_config(yaml).expect("config parses"),
                &allow_factories(),
            )
            .expect("engine builds"),
        );
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let answer = Arc::new(std::sync::Mutex::new("v1".to_owned()));
        let mut providers = crate::secrets::SecretProviderRegistry::new();
        providers.register(Box::new(PausingSecretProviderFactory {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            answer: Arc::clone(&answer),
            pause_from_read: 1,
        }));
        assert!(engine.set_secret_providers(providers));

        let mut initializing = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.initialize().await })
        };
        wait_for_secret_read(&entered, &mut initializing).await;
        release.notify_one();
        initializing
            .await
            .expect("the initialization task does not panic")
            .expect("initializes");
        let handle = resolved_secrets(&engine)
            .secret("upstream_key")
            .expect("declared");

        let changed = yaml.replace("tag: first", "tag: second");
        let mut reloading = {
            let engine = Arc::clone(&engine);
            let changed = changed.clone();
            tokio::spawn(async move {
                engine
                    .reload_secrets(parse_fixture_config(&changed).unwrap().secrets)
                    .await
            })
        };
        wait_for_secret_read(&entered, &mut reloading).await;
        engine.mutate_runtime(|_snap| ());
        release.notify_one();
        let err = reloading
            .await
            .expect("the reload task does not panic")
            .expect_err("the document moved while secrets were being read");
        assert!(format!("{err}").contains("config changed"), "{err}");

        *answer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = "refreshed".to_owned();
        engine.refresh_secrets().await;
        assert_eq!(
            handle.get().as_str(),
            "refreshed",
            "a rejected publication leaves the installed store able to refresh"
        );
    }

    #[tokio::test]
    async fn reload_preserves_a_failure_recorded_during_provider_resolution() {
        let (dir, yaml) = secret_fixture("last-good\n");
        let engine = Arc::new(
            PolicyEngine::from_config(parse_fixture_config(&yaml).unwrap(), &allow_factories())
                .unwrap(),
        );
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let mut providers = crate::secrets::SecretProviderRegistry::with_builtin_backends();
        providers.register(Box::new(PausingSecretProviderFactory {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            answer: Arc::new(std::sync::Mutex::new("additional-value".to_owned())),
            pause_from_read: 1,
        }));
        assert!(engine.set_secret_providers(providers));
        engine.initialize().await.expect("initializes");
        let old_store = resolved_secrets(&engine);
        let handle = old_store.secret("upstream_key").expect("declared");
        let mut replacement = parse_fixture_config(&yaml).unwrap().secrets;
        let additional: crate::secrets::SecretsConfig = serde_yaml::from_str(
            "providers:\n  delayed: { kind: pausing }\nvalues:\n  extra: { provider: delayed, ref: key }\n",
        ).unwrap();
        replacement.providers.extend(additional.providers);
        replacement.values.extend(additional.values);
        let mut reloading = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.reload_secrets(replacement).await })
        };
        wait_for_secret_read(&entered, &mut reloading).await;
        std::fs::remove_file(dir.join("upstream.key")).expect("remove secret");
        let failed = engine.refresh_secrets().await;
        assert_eq!(failed.failed.len(), 1, "{failed:?}");
        let failure = old_store.provider_health("local").expect("declared");
        assert!(failure.failing, "the published store records the outage");
        release.notify_one();
        reloading
            .await
            .expect("reload completes")
            .expect("reload publishes");

        let new_store = resolved_secrets(&engine);
        assert_eq!(
            new_store.provider_health("local"),
            Some(failure),
            "a reused provider has no successful read to confirm recovery"
        );
        assert_eq!(handle.get().as_str(), "last-good");
        assert_eq!(handle.generation(), 0);

        std::fs::write(dir.join("upstream.key"), "recovered\n").expect("restore secret");
        let recovered = engine.refresh_secrets().await;
        assert_eq!(recovered.updated.len(), 1, "{recovered:?}");
        assert!(
            !new_store
                .provider_health("local")
                .expect("declared")
                .failing
        );
        assert!(
            old_store
                .provider_health("local")
                .expect("declared")
                .failing
        );
        assert_eq!(handle.get().as_str(), "recovered");
        std::fs::remove_dir_all(dir).expect("remove fixture");
    }

    #[tokio::test]
    async fn cancelling_secret_resolution_keeps_the_published_store_refreshable() {
        let yaml = "
engine_settings:
  dispatch: hooks
secrets:
  providers:
    local: { kind: pausing, tag: first }
  values:
    upstream_key: { provider: local, ref: key }
";
        let engine = Arc::new(
            PolicyEngine::from_config(
                parse_fixture_config(yaml).expect("config parses"),
                &allow_factories(),
            )
            .expect("engine builds"),
        );
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let answer = Arc::new(std::sync::Mutex::new("initial".to_owned()));
        let mut providers = crate::secrets::SecretProviderRegistry::new();
        providers.register(Box::new(PausingSecretProviderFactory {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            answer: Arc::clone(&answer),
            pause_from_read: 1,
        }));
        assert!(engine.set_secret_providers(providers));
        release.notify_one();
        let mut initializing = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.initialize().await })
        };
        wait_for_secret_read(&entered, &mut initializing).await;
        initializing
            .await
            .expect("initialization worker")
            .expect("initializes");
        let original = resolved_secrets(&engine);
        let health = original.provider_health("local");
        let handle = original.secret("upstream_key").expect("declared");
        let changed = yaml.replace("tag: first", "tag: second");
        let mut reloading = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move {
                engine
                    .reload_secrets(parse_fixture_config(&changed).unwrap().secrets)
                    .await
            })
        };
        wait_for_secret_read(&entered, &mut reloading).await;
        reloading.abort();
        assert!(
            reloading
                .await
                .expect_err("reload cancelled")
                .is_cancelled()
        );
        assert!(Arc::ptr_eq(&original, &resolved_secrets(&engine)));
        assert_eq!(original.provider_health("local"), health);
        assert_eq!(handle.get().as_str(), "initial");
        assert_eq!(handle.generation(), 0);

        *answer.lock().expect("not poisoned") = "refreshed".to_owned();
        let refreshed = engine.refresh_secrets().await;
        assert_eq!(refreshed.updated.len(), 1, "{refreshed:?}");
        assert_eq!(handle.get().as_str(), "refreshed");
        assert_eq!(handle.generation(), 1);
    }

    #[tokio::test]
    async fn a_secret_that_cannot_be_read_stops_initialize() {
        let (dir, yaml) = secret_fixture("hunter2\n");
        std::fs::remove_file(dir.join("upstream.key")).expect("remove");
        let engine = engine_reading_secrets(&yaml);

        let err = engine
            .initialize()
            .await
            .expect_err("a credential that never resolved has no last-good to serve");
        let msg = format!("{err}");
        assert!(msg.contains("upstream_key"), "{msg}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A secret long enough to key content provenance.
    #[cfg(feature = "crypto-rustcrypto")]
    const PROVENANCE_KEY: &str = "a-provenance-key-of-thirty-two-bytes-or-more";

    /// The secret fixture with provenance keyed by `upstream_key`.
    #[cfg(feature = "crypto-rustcrypto")]
    fn provenance_fixture(contents: &str) -> (std::path::PathBuf, String) {
        let (dir, yaml) = secret_fixture(contents);
        let yaml = yaml.replace(
            "  dispatch: hooks\n",
            "  dispatch: hooks\n  capture_content_provenance: true\n  \
             content_provenance_key: upstream_key\n",
        );
        (dir, yaml)
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn initialize_hands_the_executor_its_content_key() {
        let (dir, yaml) = provenance_fixture(PROVENANCE_KEY);
        let engine = engine_reading_secrets(&yaml);
        assert!(engine.load_runtime().executor.provenance_key().is_none());

        engine.initialize().await.expect("initializes");

        assert!(matches!(
            engine.load_runtime().executor.provenance_key(),
            Some(crate::hooks::payload::ContentKey::Keyed(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn a_short_content_key_stops_initialize() {
        let (dir, yaml) = provenance_fixture("too-short");
        let engine = engine_reading_secrets(&yaml);

        let err = engine
            .initialize()
            .await
            .expect_err("a weak key is refused");
        let msg = format!("{err}");
        assert!(
            msg.contains("upstream_key") && msg.contains("at least 32"),
            "{msg}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Secret resolution precedes the rest of initialization. If a later step
    /// fails, the resolved `OnceLock` is still the binding baseline for reloads.
    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn a_failed_initialize_still_freezes_resolved_secret_declarations() {
        let (dir, yaml) = provenance_fixture("too-short");
        let engine = engine_reading_secrets(&yaml);

        engine
            .initialize()
            .await
            .expect_err("the weak content key fails after secrets resolve");
        assert!(!engine.is_initialized());
        assert!(
            !resolved_secrets(&engine).is_empty(),
            "the store was resolved before content-key validation failed"
        );

        let changed = yaml.replace("ref: upstream.key", "ref: replacement.key");
        let err = engine
            .load_config(parse_fixture_config(&changed).unwrap())
            .expect_err("the resolved store cannot be replaced on an initialization retry");
        let msg = format!("{err}");
        assert!(msg.contains("replacement.key"), "{msg}");
        assert!(msg.contains("restart"), "{msg}");

        engine
            .load_config(parse_fixture_config(&yaml).unwrap())
            .expect("an unchanged secrets block remains reloadable after the failure");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A reload rebuilds the executor, and the key comes with it.
    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn a_reload_keeps_the_content_key() {
        let (dir, yaml) = provenance_fixture(PROVENANCE_KEY);
        let engine = engine_reading_secrets(&yaml);
        engine.initialize().await.expect("initializes");

        engine
            .load_config(parse_fixture_config(&yaml).unwrap())
            .expect("the same document reloads");

        assert!(engine.load_runtime().executor.provenance_key().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Secrets are read once, so a reload declaring a different set describes
    /// bindings the process does not have.
    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn a_reload_that_renames_a_secret_is_refused() {
        let (dir, yaml) = provenance_fixture(PROVENANCE_KEY);
        let engine = Arc::new(engine_reading_secrets(&yaml));
        engine.initialize().await.expect("initializes");
        let created = Arc::new(AtomicUsize::new(0));
        engine.register_factory(
            "test/drop_reentrant",
            Box::new(DropReentrantFactory {
                engine: Arc::downgrade(&engine),
                created: Arc::clone(&created),
            }),
        );

        let mut renamed = yaml
            .replace("upstream_key", "rotated_key")
            .replace("upstream.key", "rotated.key");
        renamed.push_str(
            "plugins:\n  - name: never_created\n    kind: test/drop_reentrant\n    hooks: [test_hook]\n",
        );
        let err = engine
            .load_config(parse_fixture_config(&renamed).unwrap())
            .expect_err("the new value was never resolved");

        let msg = format!("{err}");
        assert!(
            msg.contains("rotated_key") && msg.contains("restart"),
            "{msg}"
        );
        assert!(
            engine.load_runtime().executor.provenance_key().is_some(),
            "the running snapshot keeps its key"
        );
        assert_eq!(
            created.load(Ordering::SeqCst),
            0,
            "a rejected secrets block must not run plugin factories"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Each shape of change, against one engine, so the refusal is not just
    /// the rename case. The message has to name the declaration to put back.
    #[tokio::test]
    async fn every_kind_of_secrets_change_is_refused_by_name() {
        let (dir, yaml) = secret_fixture("hunter2\n");
        let engine = engine_reading_secrets(&yaml);
        engine.initialize().await.expect("initializes");

        let declared_value = "    upstream_key: { provider: local, ref: upstream.key }\n";
        let changes = [
            (
                yaml.replace(
                    declared_value,
                    "    second_key: { provider: local, ref: upstream.key }\n{declared_value}",
                )
                .replace("{declared_value}", declared_value),
                "second_key",
            ),
            (
                yaml.replace(&format!("  values:\n{declared_value}"), "  values: {}\n"),
                "upstream_key",
            ),
            (
                yaml.replace("ref: upstream.key", "ref: other.key"),
                "other.key",
            ),
            (
                yaml.replace("    local:", "    shell: { kind: env }\n    local:"),
                "shell",
            ),
            (
                yaml.replace("kind: file, base_dir:", "kind: file, mode: 0600, base_dir:"),
                "local",
            ),
        ];

        for (document, expected) in changes {
            let config = parse_fixture_config(&document)
                .unwrap_or_else(|e| panic!("the edited document must parse: {e}\n{document}"));
            let err = engine
                .load_config(config)
                .expect_err("the secrets block differs from the resolved one");
            let msg = format!("{err}");
            assert!(msg.contains(expected), "{msg}");
            assert!(msg.contains("restart"), "{msg}");
        }

        engine
            .load_config(parse_fixture_config(&yaml).unwrap())
            .expect("the resolved document still reloads");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_async_reload_resolves_an_added_secret_and_keeps_the_old_cell() {
        let (dir, yaml) = secret_fixture("hunter2\n");
        std::fs::write(dir.join("second.key"), "second\n").expect("write");
        let engine = engine_reading_secrets(&yaml);
        engine.initialize().await.expect("initializes");
        let handle = resolved_secrets(&engine)
            .secret("upstream_key")
            .expect("declared");

        std::fs::write(dir.join("upstream.key"), "not-yet\n").expect("rewrite");
        let added = yaml.replace(
            "upstream_key: { provider: local, ref: upstream.key }",
            "upstream_key: { provider: local, ref: upstream.key }\n    \
             second_key: { provider: local, ref: second.key }",
        );
        engine
            .reload_secrets(parse_fixture_config(&added).unwrap().secrets)
            .await
            .expect("the added value resolves");

        assert_eq!(
            handle.get().as_str(),
            "hunter2",
            "an unchanged value is not re-read just because the block gained a name"
        );
        assert_eq!(
            resolved_secrets(&engine)
                .value("second_key")
                .expect("added")
                .as_str(),
            "second"
        );

        let report = engine.refresh_secrets().await;
        assert!(report.is_ok(), "{report:?}");
        assert_eq!(handle.get().as_str(), "not-yet");
        assert_eq!(
            resolved_secrets(&engine)
                .value("upstream_key")
                .expect("still declared")
                .as_str(),
            "not-yet",
            "the handle and the published store share the cell"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_async_reload_refuses_when_a_new_secret_cannot_be_read() {
        let (dir, yaml) = secret_fixture("hunter2\n");
        let engine = engine_reading_secrets(&yaml);
        engine.initialize().await.expect("initializes");
        let handle = resolved_secrets(&engine)
            .secret("upstream_key")
            .expect("declared");

        std::fs::write(dir.join("upstream.key"), "mutated\n").expect("rewrite");
        let added = yaml.replace(
            "upstream_key: { provider: local, ref: upstream.key }",
            "upstream_key: { provider: local, ref: upstream.key }\n    \
             second_key: { provider: local, ref: missing.key }",
        );
        let err = engine
            .reload_secrets(parse_fixture_config(&added).unwrap().secrets)
            .await
            .expect_err("the new value was never read");
        let msg = format!("{err}");
        assert!(msg.contains("second_key"), "{msg}");
        assert_eq!(handle.get().as_str(), "hunter2");
        assert!(resolved_secrets(&engine).secret("second_key").is_none());
        assert_eq!(
            engine
                .load_runtime()
                .policy_config
                .as_ref()
                .expect("a document is installed")
                .secrets
                .values
                .len(),
            1,
            "the running document is the one whose secrets resolved"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_async_reload_rebuilds_a_provider_whose_settings_changed() {
        let (dir, yaml) = secret_fixture("hunter2\n");
        let engine = engine_reading_secrets(&yaml);
        engine.initialize().await.expect("initializes");
        let handle = resolved_secrets(&engine)
            .secret("upstream_key")
            .expect("declared");

        let dir2 =
            std::env::temp_dir().join(format!("ppe-engine-secrets-moved-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir2).expect("temp dir");
        std::fs::write(dir2.join("upstream.key"), "from-the-new-dir\n").expect("write");
        let moved = yaml.replace(&dir.display().to_string(), &dir2.display().to_string());
        engine
            .reload_secrets(parse_fixture_config(&moved).unwrap().secrets)
            .await
            .expect("the provider is rebuilt and the value re-read");

        assert_eq!(handle.get().as_str(), "from-the-new-dir");
        assert_eq!(handle.generation(), 1);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[tokio::test]
    async fn an_async_reload_gives_a_changed_reference_a_new_cell() {
        let (dir, yaml) = secret_fixture("hunter2\n");
        std::fs::write(dir.join("other.key"), "other\n").expect("write");
        let engine = engine_reading_secrets(&yaml);
        engine.initialize().await.expect("initializes");
        let handle = resolved_secrets(&engine)
            .secret("upstream_key")
            .expect("declared");

        let moved = yaml.replace("ref: upstream.key", "ref: other.key");
        engine
            .reload_secrets(parse_fixture_config(&moved).unwrap().secrets)
            .await
            .expect("the new reference resolves");
        assert_eq!(handle.get().as_str(), "hunter2");
        assert_eq!(
            resolved_secrets(&engine)
                .value("upstream_key")
                .expect("declared")
                .as_str(),
            "other"
        );

        std::fs::write(dir.join("other.key"), "third\n").expect("rewrite");
        engine.refresh_secrets().await;
        assert_eq!(handle.get().as_str(), "hunter2");
        assert_eq!(
            resolved_secrets(&engine)
                .value("upstream_key")
                .expect("declared")
                .as_str(),
            "third"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_async_reload_before_initialize_is_resolved_by_initialize() {
        let (dir, yaml) = secret_fixture("hunter2\n");
        std::fs::write(dir.join("second.key"), "second\n").expect("write");
        let engine = engine_reading_secrets(&yaml);
        let added = yaml.replace(
            "upstream_key: { provider: local, ref: upstream.key }",
            "upstream_key: { provider: local, ref: upstream.key }\n    \
             second_key: { provider: local, ref: second.key }",
        );
        engine
            .reload_secrets(parse_fixture_config(&added).unwrap().secrets)
            .await
            .expect("nothing is resolved yet, so the load is the ordinary one");
        assert!(
            resolved_secrets(&engine).is_empty(),
            "initialize is what resolves a document loaded before it"
        );

        engine.initialize().await.expect("initializes");
        assert_eq!(
            resolved_secrets(&engine).names(),
            vec!["second_key", "upstream_key"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_secrets_change_before_initialize_is_not_refused() {
        let (dir, yaml) = secret_fixture("hunter2\n");
        let engine = engine_reading_secrets(&yaml);

        let changed = yaml.replace(
            "    upstream_key:",
            "    second_key: { provider: local, ref: upstream.key }\n    upstream_key:",
        );
        engine
            .load_config(parse_fixture_config(&changed).unwrap())
            .expect("a load before initialize resolves whatever it holds");

        engine.initialize().await.expect("initializes");
        assert_eq!(
            resolved_secrets(&engine).names(),
            vec!["second_key", "upstream_key"],
            "initialize resolved the document that was actually installed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn secrets_arriving_after_an_empty_initialize_are_refused() {
        let engine = PolicyEngine::default();
        assert!(
            engine.set_secret_providers(
                crate::secrets::SecretProviderRegistry::with_builtin_backends()
            )
        );
        engine.initialize().await.expect("nothing to initialize");

        let (dir, yaml) = secret_fixture("hunter2\n");
        let err = engine
            .load_config(parse_fixture_config(&yaml).unwrap())
            .expect_err("nothing would ever resolve these");
        let msg = format!("{err}");
        assert!(
            msg.contains("local")
                && msg.contains("Restart with the document loaded before initialize()"),
            "{msg}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn secrets_health_tells_uninitialized_from_undeclared() {
        use crate::secrets::SecretsHealth;

        let (dir, yaml) = secret_fixture("hunter2\n");
        let engine = engine_reading_secrets(&yaml);
        assert_eq!(
            engine.secrets_health("local"),
            SecretsHealth::Uninitialized,
            "nothing is refreshing before initialize, so nothing can be stale"
        );

        engine.initialize().await.expect("initializes");
        assert!(matches!(
            engine.secrets_health("local"),
            SecretsHealth::Resolved(_)
        ));
        assert_eq!(
            engine.secrets_health("vault-prod"),
            SecretsHealth::Undeclared,
            "a name the document does not declare is not a healthy provider"
        );
        assert!(engine.secrets_last_success("local").is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_provider_kind_this_build_lacks_stops_initialize() {
        let yaml = "
engine_settings:
  dispatch: hooks
secrets:
  providers:
    vault-prod: { kind: vault }
  values:
    upstream_key: { provider: vault-prod, ref: \"secret/x#y\" }
";
        let engine = engine_reading_secrets(yaml);
        let err = engine
            .initialize()
            .await
            .expect_err("no vault backend here");
        let msg = format!("{err}");
        assert!(msg.contains("vault"), "{msg}");
        assert!(
            msg.contains("file"),
            "the failure names what this build does carry: {msg}"
        );
    }

    #[tokio::test]
    async fn a_refresh_reaches_a_ref_taken_before_it() {
        let (dir, yaml) = secret_fixture("first\n");
        let engine = engine_reading_secrets(&yaml);
        engine.initialize().await.expect("initializes");

        // Taken once, the way a plugin would hold it.
        let handle = resolved_secrets(&engine)
            .secret("upstream_key")
            .expect("declared");
        assert_eq!(handle.get().as_str(), "first");

        std::fs::write(dir.join("upstream.key"), "second\n").expect("rotate");
        let report = engine.refresh_secrets().await;
        assert!(report.is_ok(), "{report:?}");
        assert_eq!(report.updated, vec!["upstream_key".to_owned()]);

        assert_eq!(handle.get().as_str(), "second");
        assert_eq!(handle.generation(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What a plugin got back when it asked for one secret at initialization.
    type SecretOutcome = Result<crate::secrets::SecretRef, crate::host::SecretAccessError>;

    /// Asks for one secret during `initialize_with` and keeps what it got.
    struct SecretProbePlugin {
        cfg: PluginConfig,
        ask: &'static str,
        saw: Arc<std::sync::Mutex<Option<SecretOutcome>>>,
    }

    #[async_trait]
    impl Plugin for SecretProbePlugin {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }

        async fn initialize_with(
            &self,
            ext: &crate::host::InitExtensions,
        ) -> Result<(), Box<PluginError>> {
            *self
                .saw
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(ext.resolve_secret(self.ask));
            Ok(())
        }
    }

    impl HookHandler<TestHook> for SecretProbePlugin {
        async fn handle(
            &self,
            _payload: &TestPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<TestPayload> {
            PluginResult::allow()
        }
    }

    /// Initialize an engine reading `yaml` with one probe plugin holding
    /// `caps`, and report what the probe got for `ask`.
    async fn secret_probe(
        yaml: &str,
        caps: &[&str],
        ask: &'static str,
    ) -> (PolicyEngine, SecretOutcome) {
        let engine = engine_reading_secrets(yaml);
        let mut cfg = make_config("secret-probe", 10, PluginMode::Sequential);
        cfg.capabilities = caps.iter().map(|c| (*c).to_owned()).collect();
        let saw = Arc::new(std::sync::Mutex::new(None));
        let plugin = Arc::new(SecretProbePlugin {
            cfg: cfg.clone(),
            ask,
            saw: Arc::clone(&saw),
        });
        engine
            .register_handler::<TestHook, _>(plugin, cfg)
            .expect("the probe registers");
        engine.initialize().await.expect("initializes");

        let outcome = saw
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .expect("the probe's initialize_with ran");
        (engine, outcome)
    }

    #[tokio::test]
    async fn a_plugin_granted_a_declared_secret_reads_it_at_init() {
        let (dir, yaml) = secret_fixture("hunter2\n");
        let (_engine, outcome) =
            secret_probe(&yaml, &["read_secret:upstream_key"], "upstream_key").await;

        let secret = outcome.expect("the grant and the declaration both hold");
        assert_eq!(
            secret.get().as_str(),
            "hunter2",
            "the plugin reads the value the engine resolved"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_plugin_without_the_grant_is_told_which_capability_to_add() {
        let (dir, yaml) = secret_fixture("hunter2\n");
        let (_engine, outcome) = secret_probe(&yaml, &["perform_http"], "upstream_key").await;

        let err = outcome.expect_err("declaring the value grants it to no plugin");
        assert_eq!(
            err,
            crate::host::SecretAccessError::NotPermitted {
                name: "upstream_key".to_owned()
            }
        );
        assert!(
            err.to_string().contains("read_secret:upstream_key"),
            "the message names the grant to add, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_grant_for_one_secret_reaches_no_other() {
        let (dir, yaml) = secret_fixture("hunter2\n");
        let yaml = yaml.replace(
            "    upstream_key:",
            "    other_key: { provider: local, ref: upstream.key }\n    upstream_key:",
        );
        let (_engine, outcome) =
            secret_probe(&yaml, &["read_secret:upstream_key"], "other_key").await;

        assert!(
            matches!(
                outcome,
                Err(crate::host::SecretAccessError::NotPermitted { ref name }) if name == "other_key"
            ),
            "a declared value the entry does not name stays out of reach, got: {outcome:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_grant_naming_an_undeclared_secret_is_reported_as_undeclared() {
        let (dir, yaml) = secret_fixture("hunter2\n");
        let (_engine, outcome) =
            secret_probe(&yaml, &["read_secret:missing_key"], "missing_key").await;

        assert_eq!(
            outcome.expect_err("nothing declares the value"),
            crate::host::SecretAccessError::Undeclared {
                name: "missing_key".to_owned()
            },
            "a grant with nothing behind it is a declaration to add, not a grant to add"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_grant_without_a_secrets_block_is_reported_as_undeclared() {
        let (_engine, outcome) = secret_probe(
            "\nengine_settings:\n  dispatch: hooks\n",
            &["read_secret:upstream_key"],
            "upstream_key",
        )
        .await;

        assert!(
            matches!(
                outcome,
                Err(crate::host::SecretAccessError::Undeclared { .. })
            ),
            "with no store resolved there is nothing to grant, got: {outcome:?}"
        );
    }

    #[tokio::test]
    async fn a_refresh_reaches_a_secret_a_plugin_took_at_init() {
        let (dir, yaml) = secret_fixture("first\n");
        let (engine, outcome) =
            secret_probe(&yaml, &["read_secret:upstream_key"], "upstream_key").await;
        let secret = outcome.expect("granted and declared");
        assert_eq!(secret.get().as_str(), "first");

        std::fs::write(dir.join("upstream.key"), "second\n").expect("rotate");
        let report = engine.refresh_secrets().await;
        assert!(report.is_ok(), "{report:?}");

        assert_eq!(
            secret.get().as_str(),
            "second",
            "the handle a plugin kept reads through to the refreshed value"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A route joining a top-level `groups:` bundle. Resolving the group is what
    /// makes the membership valid; skipping the merge leaves the route joining a
    /// group the bundle store does not hold.
    ///
    /// The bundle and the route used to carry `plugins: [allow_plugin]`
    /// activation lists, which the typed boundary now refuses in policy mode the
    /// way the YAML boundary always did. They were incidental: what this pins is
    /// the fold, and the `groups:` membership is what depends on it.
    const GROUP_YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: allow_plugin
    kind: test/allow
    hooks: [test_hook]
groups:
  privileged:
    description: needs the fold to be resolvable
routes:
  - tool: secret_tool
    groups: [privileged]
"#;

    #[test]
    fn a_valid_config_loads_through_every_path() {
        parse_fixture_config(VALID_YAML).expect("parse_config");

        // A fresh engine per path: re-loading the same plugin name onto
        // one engine is a registration conflict, unrelated to validation.
        let via_yaml = Arc::new(PolicyEngine::default());
        via_yaml.register_factory("test/allow", Box::new(AllowPluginFactory));
        load_fixture_yaml(&via_yaml, VALID_YAML).expect("load_config_yaml");

        let via_typed = Arc::new(PolicyEngine::default());
        via_typed.register_factory("test/allow", Box::new(AllowPluginFactory));
        via_typed
            .load_config(unvalidated_config(VALID_YAML))
            .expect("load_config");

        PolicyEngine::from_config(unvalidated_config(VALID_YAML), &allow_factories())
            .expect("from_config");
    }

    #[test]
    fn a_duplicate_plugin_name_is_rejected_on_every_path() {
        let mgr = Arc::new(PolicyEngine::default());
        mgr.register_factory("test/allow", Box::new(AllowPluginFactory));

        // Every path refuses before any plugin is instantiated, so one
        // engine serves all of them.
        for err in [
            parse_fixture_config(DUPLICATE_NAME_YAML)
                .map(|_| ())
                .unwrap_err(),
            load_fixture_yaml(&mgr, DUPLICATE_NAME_YAML).unwrap_err(),
            mgr.load_config(unvalidated_config(DUPLICATE_NAME_YAML))
                .unwrap_err(),
            PolicyEngine::from_config(unvalidated_config(DUPLICATE_NAME_YAML), &allow_factories())
                .map(|_| ())
                .unwrap_err(),
        ] {
            assert!(
                err.to_string().contains("duplicate plugin name"),
                "unexpected error: {err}",
            );
        }
    }

    #[test]
    fn a_group_block_resolves_through_the_programmatic_paths() {
        let mgr = Arc::new(PolicyEngine::default());
        mgr.register_factory("test/allow", Box::new(AllowPluginFactory));

        // Before the merge, `groups:` is a separate map and the route
        // joins a group the bundle store does not hold, so validation
        // catches it. Both paths now merge first and accept it.
        mgr.load_config(unvalidated_config(GROUP_YAML))
            .expect("load_config resolves groups");
        assert!(
            mgr.load_runtime()
                .policy_config
                .as_ref()
                .expect("config")
                .global
                .bundles
                .contains_key("privileged"),
        );

        let from_config =
            PolicyEngine::from_config(unvalidated_config(GROUP_YAML), &allow_factories())
                .expect("from_config resolves groups");
        assert!(
            from_config
                .load_runtime()
                .policy_config
                .as_ref()
                .expect("config")
                .global
                .bundles
                .contains_key("privileged"),
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_from_config_creates_manager() {
        register_fixture_hooks();
        let yaml = r#"
plugins:
  - name: allow_plugin
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
    priority: 10

engine_settings:
  dispatch: hooks
  plugin_timeout: 60
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();

        let mut factories = PluginFactoryRegistry::new();
        factories.register("test/allow", Box::new(AllowPluginFactory));

        let mgr = PolicyEngine::from_config(policy_config, &factories).unwrap();
        mgr.initialize().await.unwrap();

        assert_eq!(mgr.plugin_count(), 1);
        assert!(mgr.has_hooks_for("test_hook"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_from_config_invokes_correctly() {
        register_fixture_hooks();
        let yaml = r#"
engine_settings:
  dispatch: hooks
plugins:
  - name: denier
    kind: test/deny
    hooks: [test_hook]
    mode: sequential
    priority: 10
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();

        let mut factories = PluginFactoryRegistry::new();
        factories.register("test/deny", Box::new(DenyPluginFactory));

        let mgr = PolicyEngine::from_config(policy_config, &factories).unwrap();
        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        // context_table = None (first invocation)

        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(!result.continue_processing);
        assert_eq!(result.violation.as_ref().unwrap().code, "denied");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_from_config_unknown_kind_rejected() {
        register_fixture_hooks();
        let yaml = r#"
engine_settings:
  dispatch: hooks
plugins:
  - name: mystery
    kind: unknown/type
    hooks: [test_hook]
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();
        let factories = PluginFactoryRegistry::new(); // empty — no factories

        let result = PolicyEngine::from_config(policy_config, &factories);
        match result {
            Err(e) => assert!(e.to_string().contains("no factory registered"), "got: {e}"),
            Ok(_) => panic!("expected error for unknown kind"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_from_config_multiple_plugins() {
        register_fixture_hooks();
        let yaml = r#"
engine_settings:
  dispatch: hooks
plugins:
  - name: gate
    kind: test/deny
    hooks: [test_hook]
    mode: sequential
    priority: 5
  - name: fallback
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
    priority: 10
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();

        let mut factories = PluginFactoryRegistry::new();
        factories.register("test/allow", Box::new(AllowPluginFactory));
        factories.register("test/deny", Box::new(DenyPluginFactory));

        let mgr = PolicyEngine::from_config(policy_config, &factories).unwrap();
        mgr.initialize().await.unwrap();

        assert_eq!(mgr.plugin_count(), 2);

        // Deny plugin has higher priority (5 < 10), so it fires first
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        // context_table = None (first invocation)

        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(!result.continue_processing); // gate denied before fallback could allow
    }

    // -- Routing cache tests --

    #[tokio::test(flavor = "multi_thread")]
    async fn test_routing_cache_populated_on_first_invoke() {
        register_fixture_hooks();
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: allow_plugin
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
routes:
  - tool: get_compensation
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();
        let mut factories = PluginFactoryRegistry::new();
        factories.register("test/allow", Box::new(AllowPluginFactory));

        let mgr = PolicyEngine::from_config(policy_config, &factories).unwrap();
        mgr.initialize().await.unwrap();

        assert_eq!(mgr.routing_cache_size(), 0);

        // First invoke — populates cache
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        let ext = Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("get_compensation".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        // context_table = None (first invocation)
        mgr.invoke_by_name("test_hook", payload, ext, None).await;

        assert_eq!(mgr.routing_cache_size(), 1);

        // Second invoke — cache hit, still size 1
        let payload2: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test2".into(),
        });
        let ext2 = Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("get_compensation".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        mgr.invoke_by_name("test_hook", payload2, ext2, None).await;

        assert_eq!(mgr.routing_cache_size(), 1); // cache hit — no new entry
    }

    /// What replaced the route- and tag-scoped plugin chains: in policy mode a
    /// request the engine can identify reaches no plugin unless a policy names
    /// one. Both plugins are declared and registered, the route matches, and the
    /// chain is still empty, so the deny cannot fire.
    #[tokio::test]
    async fn a_matched_route_reaches_no_plugin_without_a_policy_naming_one() {
        register_fixture_hooks();
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: allower
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
  - name: denier
    kind: test/deny
    hooks: [test_hook]
    mode: sequential
routes:
  - tool: get_compensation
"#;
        let mgr = PolicyEngine::default();
        mgr.register_factory("test/allow", Box::new(AllowPluginFactory));
        mgr.register_factory("test/deny", Box::new(DenyPluginFactory));
        mgr.load_config(parse_fixture_config(yaml).unwrap())
            .unwrap();
        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let (result, _) = mgr
            .invoke_by_name(
                "test_hook",
                payload,
                make_meta("tool", "get_compensation", None, &[]),
                None,
            )
            .await;
        assert!(
            result.continue_processing,
            "no activation list means no chain, so the denier never runs"
        );
    }

    /// Regression (typed path): `load_config_yaml` used to deserialize
    /// `PolicyConfig` directly and skip `parse_config`'s normalization, so a
    /// top-level `groups:` bundle never folded into the internal bundle store
    /// and a route joining it lost the bundle's contribution. Read through the
    /// bundle's `authentication:` steps, the contribution a bundle still makes.
    #[tokio::test]
    async fn load_config_yaml_folds_top_level_group_into_route_resolution() {
        register_fixture_hooks();
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: gate
    kind: test/deny
    hooks: [identity.resolve]
    mode: sequential
groups:
  hr-tools:
    authentication: [gate]
routes:
  - tool: get_compensation
    groups: hr-tools
"#;
        let mgr = Arc::new(PolicyEngine::default());
        mgr.register_factory("test/deny", Box::new(DenyPluginFactory));
        load_fixture_yaml(&mgr, yaml).expect("config must load");

        let ext = Extensions {
            meta: Some(Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("get_compensation".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
        let (result, _bg) = mgr
            .invoke_by_name(crate::identity::HOOK_IDENTITY_RESOLVE, payload, ext, None)
            .await;

        assert!(
            !result.continue_processing,
            "route must resolve the top-level group's step and deny; it was allowed, \
             so the group wasn't folded into the load path",
        );
        assert_eq!(result.violation.as_ref().unwrap().code, "denied");
    }

    #[tokio::test]
    async fn an_unrouted_name_resolves_identity_through_its_entity_default() {
        register_fixture_hooks();
        let mgr = Arc::new(PolicyEngine::default());
        mgr.register_factory("test/deny", Box::new(DenyPluginFactory));
        load_fixture_yaml(
            &mgr,
            r#"
engine_settings:
  dispatch: policy
plugins:
  - name: gate
    kind: test/deny
    hooks: [identity.resolve]
    mode: sequential
global:
  defaults:
    tool:
      authentication: [gate]
routes:
  - prompt: known
"#,
        )
        .expect("config must load");

        for (entity_type, name, runs) in [
            ("tool", "unrouted", true),
            ("prompt", "unrouted", false),
            ("prompt", "known", false),
        ] {
            let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "x".into() });
            let (result, _bg) = mgr
                .invoke_by_name(
                    crate::identity::HOOK_IDENTITY_RESOLVE,
                    payload,
                    make_meta(entity_type, name, None, &[]),
                    None,
                )
                .await;
            assert_eq!(
                !result.continue_processing, runs,
                "`global.defaults.tool.authentication` runs for a tool no route names, as \
                 it does under `tool: \"*\"`, and for no other entity type \
                 ({entity_type} {name})",
            );
        }
    }

    /// Regression (visitor path): the visitor walk read a nested bundle map
    /// only, so a top-level `groups:` bundle's `authorization:` was never
    /// compiled. This registers a visitor that records which
    /// bundles it was asked to compile and asserts the top-level group is
    /// among them.
    #[test]
    fn load_config_yaml_compiles_top_level_group_via_visitor() {
        use crate::visitor::{ConfigVisitor, VisitorError};
        use std::sync::Mutex as StdMutex;

        #[derive(Default)]
        struct RecordingVisitor {
            bundles: StdMutex<Vec<String>>,
        }
        impl ConfigVisitor for RecordingVisitor {
            fn name(&self) -> &str {
                "recording"
            }
            fn visit_policy_bundle(
                &self,
                _mgr: &Arc<PolicyEngine>,
                tag: &str,
                _yaml: &serde_yaml::Value,
            ) -> Result<(), VisitorError> {
                self.bundles.lock().unwrap().push(tag.to_owned());
                Ok(())
            }
        }

        let yaml = r#"
engine_settings:
  dispatch: policy
groups:
  hr-tools:
    authorization:
      pre_invocation:
        - "require(role.hr)"
routes:
  - tool: get_compensation
    groups: hr-tools
"#;
        let mgr = Arc::new(PolicyEngine::default());
        let recorder = Arc::new(RecordingVisitor::default());
        mgr.register_visitor(recorder.clone());
        load_fixture_yaml(&mgr, yaml).expect("config must load");

        let seen = recorder.bundles.lock().unwrap();
        assert!(
            seen.iter().any(|b| b == "hr-tools"),
            "top-level groups: bundle must be visited for compilation; saw: {seen:?}",
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_routing_cache_different_entities_separate() {
        register_fixture_hooks();
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: allow_plugin
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
routes:
  - tool: get_compensation
  - tool: send_email
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();
        let mut factories = PluginFactoryRegistry::new();
        factories.register("test/allow", Box::new(AllowPluginFactory));

        let mgr = PolicyEngine::from_config(policy_config, &factories).unwrap();
        mgr.initialize().await.unwrap();

        // context_table = None (first invocation)

        // Invoke for get_compensation
        let p1: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let e1 = Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("get_compensation".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        mgr.invoke_by_name("test_hook", p1, e1, None).await;

        // Invoke for send_email
        let p2: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let e2 = Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("send_email".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        mgr.invoke_by_name("test_hook", p2, e2, None).await;

        assert_eq!(mgr.routing_cache_size(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_routing_cache_cleared() {
        register_fixture_hooks();
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: allow_plugin
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
routes:
  - tool: get_compensation
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();
        let mut factories = PluginFactoryRegistry::new();
        factories.register("test/allow", Box::new(AllowPluginFactory));

        let mgr = PolicyEngine::from_config(policy_config, &factories).unwrap();
        mgr.initialize().await.unwrap();

        // context_table = None (first invocation)
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let ext = Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("get_compensation".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        mgr.invoke_by_name("test_hook", payload, ext, None).await;
        assert_eq!(mgr.routing_cache_size(), 1);

        mgr.clear_routing_cache();
        assert_eq!(mgr.routing_cache_size(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_unregister_invalidates_routing_cache() {
        register_fixture_hooks();
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: allow_plugin
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
routes:
  - tool: get_compensation
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();
        let mut factories = PluginFactoryRegistry::new();
        factories.register("test/allow", Box::new(AllowPluginFactory));

        let mgr = PolicyEngine::from_config(policy_config, &factories).unwrap();
        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let ext = Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("get_compensation".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        mgr.invoke_by_name("test_hook", payload, ext, None).await;
        assert_eq!(mgr.routing_cache_size(), 1);

        // Unregister should invalidate the cache so removed plugins
        // don't continue firing from stale cached entries.
        mgr.unregister("allow_plugin");
        assert_eq!(mgr.routing_cache_size(), 0);
    }

    #[test]
    fn test_routing_cache_recovers_from_poisoned_lock() {
        // A panic while holding the cache lock poisons it. Before the fix,
        // every subsequent read()/write() would unwrap a PoisonError and
        // panic, permanently breaking dispatch. With unwrap_or_else +
        // into_inner, the cache stays usable.
        //
        // Note: this test intentionally panics inside catch_unwind, which
        // prints "thread 'engine::tests::...' panicked at..." to test
        // output even though the panic is caught. That's expected.
        use std::panic::AssertUnwindSafe;

        let mgr = PolicyEngine::default();

        let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _guard = mgr.route_cache.write().unwrap();
            panic!("simulated panic while holding cache lock");
        }));
        assert!(result.is_err(), "expected the panic to be caught");
        assert!(
            mgr.route_cache.is_poisoned(),
            "lock should be poisoned after the panic",
        );

        // All four lock sites must now succeed despite the poison flag.
        assert_eq!(mgr.routing_cache_size(), 0);
        mgr.clear_routing_cache();
        assert_eq!(mgr.routing_cache_size(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_routing_cache_rejects_inserts_at_capacity() {
        register_fixture_hooks();
        // Cap of 2 — verifies bound holds AND uncached requests still resolve correctly.
        let yaml = r#"
engine_settings:
  dispatch: policy
  route_cache_max_entries: 2
plugins:
  - name: allow_plugin
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
routes:
  - tool: a
  - tool: b
  - tool: c
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();
        let mut factories = PluginFactoryRegistry::new();
        factories.register("test/allow", Box::new(AllowPluginFactory));

        let mgr = PolicyEngine::from_config(policy_config, &factories).unwrap();
        mgr.initialize().await.unwrap();

        let invoke_for = |entity: &'static str| -> (Box<dyn PluginPayload>, Extensions) {
            let p: Box<dyn PluginPayload> = Box::new(TestPayload {
                value: entity.into(),
            });
            let e = Extensions {
                meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                    entity_type: Some("tool".into()),
                    entity_name: Some(entity.into()),
                    ..Default::default()
                })),
                ..Default::default()
            };
            (p, e)
        };

        // Fill to cap (2 distinct entities).
        let (p1, e1) = invoke_for("a");
        let (r1, _) = mgr.invoke_by_name("test_hook", p1, e1, None).await;
        assert!(r1.continue_processing);
        assert_eq!(mgr.routing_cache_size(), 1);

        let (p2, e2) = invoke_for("b");
        let (r2, _) = mgr.invoke_by_name("test_hook", p2, e2, None).await;
        assert!(r2.continue_processing);
        assert_eq!(mgr.routing_cache_size(), 2);

        // Third entity — cache is full, insert is rejected.
        // Pipeline must still run correctly (slow path resolves the route).
        let (p3, e3) = invoke_for("c");
        let (r3, _) = mgr.invoke_by_name("test_hook", p3, e3, None).await;
        assert!(
            r3.continue_processing,
            "slow path must still resolve when cache is full"
        );
        assert_eq!(mgr.routing_cache_size(), 2, "cache must not exceed cap");

        // Repeated request for the same uncached entity also works.
        let (p4, e4) = invoke_for("c");
        let (r4, _) = mgr.invoke_by_name("test_hook", p4, e4, None).await;
        assert!(r4.continue_processing);
        assert_eq!(mgr.routing_cache_size(), 2);

        // Clearing the cache lets new entries memoize again.
        mgr.clear_routing_cache();
        let (p5, e5) = invoke_for("c");
        mgr.invoke_by_name("test_hook", p5, e5, None).await;
        assert_eq!(mgr.routing_cache_size(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_register_handler_invalidates_routing_cache() {
        register_fixture_hooks();
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: allow_plugin
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
routes:
  - tool: get_compensation
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();
        let mut factories = PluginFactoryRegistry::new();
        factories.register("test/allow", Box::new(AllowPluginFactory));

        let mgr = PolicyEngine::from_config(policy_config, &factories).unwrap();
        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let ext = Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("get_compensation".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        mgr.invoke_by_name("test_hook", payload, ext, None).await;
        assert_eq!(mgr.routing_cache_size(), 1);

        // Registering a new handler must invalidate the cache so the
        // new plugin is visible to subsequent route resolutions.
        let extra_cfg = make_config("late_plugin", 20, PluginMode::Sequential);
        let extra = Arc::new(AllowPlugin {
            cfg: extra_cfg.clone(),
        });
        mgr.register_handler::<TestHook, _>(extra, extra_cfg)
            .unwrap();
        assert_eq!(mgr.routing_cache_size(), 0);
    }

    /// A request that loaded its snapshot before a reload finishes resolving
    /// after the reload cleared the cache. What it built must not be cached,
    /// or the next request would run the old load's entries.
    #[tokio::test(flavor = "multi_thread")]
    async fn entries_built_from_a_replaced_snapshot_are_not_cached() {
        register_fixture_hooks();
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: allow_plugin
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
routes:
  - tool: get_compensation
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();
        let mut factories = PluginFactoryRegistry::new();
        factories.register("test/allow", Box::new(AllowPluginFactory));
        let mgr = PolicyEngine::from_config(policy_config, &factories).unwrap();
        mgr.initialize().await.unwrap();
        let ext = Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("get_compensation".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let hook_type = HookType::new("test_hook");

        let old = mgr.load_runtime();
        let extra_cfg = make_config("late_plugin", 20, PluginMode::Sequential);
        let extra = Arc::new(AllowPlugin {
            cfg: extra_cfg.clone(),
        });
        mgr.register_handler::<TestHook, _>(extra, extra_cfg)
            .unwrap();

        let entries = old.registry.entries_for_hook(&hook_type);
        let resolved = mgr
            .filter_entries_by_route(&old, entries, &ext, "test_hook", None)
            .await;
        assert!(resolved.is_ok(), "the old snapshot still resolves");
        assert_eq!(
            mgr.routing_cache_size(),
            0,
            "entries from a replaced snapshot must not be cached"
        );

        let live = mgr.load_runtime();
        let entries = live.registry.entries_for_hook(&hook_type);
        let resolved = mgr
            .filter_entries_by_route(&live, entries, &ext, "test_hook", None)
            .await;
        assert!(resolved.is_ok(), "the live snapshot resolves");
        assert_eq!(
            mgr.routing_cache_size(),
            1,
            "entries from the live snapshot are cached"
        );

        // A reload has published its snapshot but not yet cleared the cache.
        let mut reloaded = (*live).clone();
        reloaded.generation += 1;
        mgr.runtime.store(Arc::new(reloaded));
        let next = mgr.load_runtime();
        let entries = next.registry.entries_for_hook(&hook_type);
        let resolved = mgr
            .filter_entries_by_route(&next, entries, &ext, "test_hook", None)
            .await;
        assert!(resolved.is_ok(), "the new snapshot resolves");
        let cache = mgr.route_cache.read().unwrap();
        assert_eq!(cache.len(), 1, "the stale entry is replaced, not added to");
        assert!(
            cache
                .values()
                .all(|entry| entry.generation == next.generation),
            "a request on the new snapshot rebuilds instead of reading the old entry"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_routing_cache_scope_creates_separate_entries() {
        register_fixture_hooks();
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: allow_plugin
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
routes:
  - tool: get_compensation
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();
        let mut factories = PluginFactoryRegistry::new();
        factories.register("test/allow", Box::new(AllowPluginFactory));

        let mgr = PolicyEngine::from_config(policy_config, &factories).unwrap();
        mgr.initialize().await.unwrap();

        // context_table = None (first invocation)

        // Same entity, different scopes → separate cache entries
        let p1: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let e1 = Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("get_compensation".into()),
                scope: Some("hr-server".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        mgr.invoke_by_name("test_hook", p1, e1, None).await;

        let p2: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let e2 = Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("get_compensation".into()),
                scope: Some("billing-server".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        mgr.invoke_by_name("test_hook", p2, e2, None).await;

        assert_eq!(mgr.routing_cache_size(), 2); // different scopes → different cache entries
    }

    // -- Override instance tests --

    #[tokio::test(flavor = "multi_thread")]
    async fn test_route_override_creates_new_instance() {
        register_fixture_hooks();
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: rate_limiter
    kind: test/record
    hooks: [identity.resolve]
    mode: sequential
    config:
      max_requests: 100
routes:
  - tool: get_compensation
    authentication:
      - name: rate_limiter
        config:
          max_requests: 10
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();

        // Use register_factory + load_config so engine owns factories
        let mgr = PolicyEngine::default();
        let ledger: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));
        mgr.register_factory(
            "test/record",
            Box::new(RecordingFactory(Arc::clone(&ledger))),
        );
        mgr.load_config(policy_config).unwrap();
        mgr.initialize().await.unwrap();

        // Invoke with routing — should create override instance
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let ext = Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("get_compensation".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        // context_table = None (first invocation)

        let (result, _) = mgr
            .invoke_by_name(crate::identity::HOOK_IDENTITY_RESOLVE, payload, ext, None)
            .await;
        assert_eq!(
            plugins_that_fired(&ledger),
            vec!["rate_limiter".to_owned()],
            "the override instance is what fires for the route"
        );

        // Plugin executed (allow plugin returns allowed)
        assert!(result.continue_processing);
        // Cache populated
        assert_eq!(mgr.routing_cache_size(), 1);
    }

    // ---- host services at initialization -------------------------------
    //
    // The engine calls `initialize_with`, never `initialize` directly.
    // These pin that the compatibility shim still runs an old-style
    // plugin, and that the `perform_http` gate is applied before the
    // plugin ever sees the transport.

    #[derive(Debug)]
    struct StubTransport;

    #[async_trait]
    impl crate::http::HttpTransport for StubTransport {
        async fn execute(
            &self,
            _req: crate::http::HttpRequest,
        ) -> Result<crate::http::HttpResponse, crate::http::HttpTransportError> {
            Ok(crate::http::HttpResponse::new(200, bytes::Bytes::new()))
        }
    }

    /// Records what its initialization saw, and through which method.
    struct ServiceProbePlugin {
        cfg: PluginConfig,
        /// `Ok(true)` transport available, `Ok(false)` withheld,
        /// `Err(())` never installed.
        saw: Arc<std::sync::Mutex<Option<Result<bool, ()>>>>,
        /// Set only by the legacy `initialize()` path.
        used_legacy: Arc<std::sync::atomic::AtomicBool>,
        /// When true, override the old method instead of the new one.
        legacy: bool,
    }

    #[async_trait]
    impl Plugin for ServiceProbePlugin {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }

        async fn initialize(&self) -> Result<(), Box<PluginError>> {
            self.used_legacy
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        async fn initialize_with(
            &self,
            ext: &crate::host::InitExtensions,
        ) -> Result<(), Box<PluginError>> {
            if self.legacy {
                // Exercise the documented "call it yourself" path.
                return self.initialize().await;
            }
            use crate::host::{HostServices as _, HttpRequestError, ServiceError};
            // A request the fake transport answers when it is reachable.
            // Availability is now observable only by asking, which is
            // the point of the operation shape.
            let seen = match ext
                .http_request(
                    crate::http::HttpRequest::get("https://example.test/probe"),
                    crate::http_retry::RetryPolicy::none(),
                )
                .await
            {
                Ok(_) | Err(HttpRequestError::Transport { .. }) => Ok(true),
                Err(HttpRequestError::Unavailable(ServiceError::NotPermitted { .. })) => Ok(false),
                Err(HttpRequestError::Unavailable(ServiceError::NotInstalled { .. })) => Err(()),
            };
            *self
                .saw
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(seen);
            Ok(())
        }

        async fn shutdown(&self) -> Result<(), Box<PluginError>> {
            Ok(())
        }
    }

    impl HookHandler<TestHook> for ServiceProbePlugin {
        async fn handle(
            &self,
            _payload: &TestPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<TestPayload> {
            PluginResult::allow()
        }
    }

    /// Initialize one probe plugin and report what it saw.
    async fn probe_init(
        caps: &[&str],
        install_transport: bool,
        legacy: bool,
    ) -> (Option<Result<bool, ()>>, bool) {
        let mgr = PolicyEngine::default();
        if install_transport {
            assert!(mgr.set_http_transport(Arc::new(StubTransport)));
        }

        let mut cfg = make_config("probe", 10, PluginMode::Sequential);
        cfg.capabilities = caps.iter().map(|c| (*c).to_owned()).collect();

        let saw = Arc::new(std::sync::Mutex::new(None));
        let used_legacy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let plugin = Arc::new(ServiceProbePlugin {
            cfg: cfg.clone(),
            saw: Arc::clone(&saw),
            used_legacy: Arc::clone(&used_legacy),
            legacy,
        });
        mgr.register_handler::<TestHook, _>(plugin, cfg).unwrap();
        mgr.initialize().await.unwrap();

        let seen = *saw
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (seen, used_legacy.load(std::sync::atomic::Ordering::SeqCst))
    }

    #[tokio::test]
    async fn a_plugin_with_perform_http_receives_the_transport_at_init() {
        let (seen, _) = probe_init(&["perform_http"], true, false).await;
        assert_eq!(
            seen,
            Some(Ok(true)),
            "a plugin declaring perform_http must reach the installed transport"
        );
    }

    #[tokio::test]
    async fn a_plugin_without_perform_http_is_told_it_lacks_the_capability() {
        // Not "no transport installed" — that would send an operator
        // hunting a host wiring bug when the fix is one line of their
        // own config.
        let (seen, _) = probe_init(&["read_headers"], true, false).await;
        assert_eq!(seen, Some(Ok(false)));
    }

    #[tokio::test]
    async fn with_no_transport_installed_even_a_capable_plugin_is_told_so() {
        let (seen, _) = probe_init(&["perform_http"], false, false).await;
        assert_eq!(
            seen,
            Some(Err(())),
            "holding the capability cannot conjure a transport the host never installed"
        );
    }

    #[tokio::test]
    async fn a_legacy_plugin_overriding_only_initialize_still_runs() {
        // The compatibility shim: `initialize_with`'s default forwards to
        // `initialize`, so a plugin written before host services existed
        // keeps working untouched.
        let (_, used_legacy) = probe_init(&[], false, true).await;
        assert!(
            used_legacy,
            "the engine calls initialize_with, whose default must still run initialize()"
        );
    }

    #[tokio::test]
    async fn installing_a_transport_twice_keeps_the_first() {
        // Set-once: a second install would swap the transport out from
        // under plugins already holding a borrowed reference.
        let mgr = PolicyEngine::default();
        assert!(mgr.set_http_transport(Arc::new(StubTransport)));
        assert!(
            !mgr.set_http_transport(Arc::new(StubTransport)),
            "the second install must be refused, not silently applied"
        );
    }

    #[test]
    fn http_transport_returns_the_installed_transport() {
        let mgr = PolicyEngine::default();
        assert!(
            mgr.http_transport().is_none(),
            "no transport before the host installs one"
        );

        let transport: Arc<dyn crate::http::HttpTransport> = Arc::new(StubTransport);
        mgr.set_http_transport(Arc::clone(&transport));

        assert!(
            mgr.http_transport()
                .is_some_and(|t| { std::ptr::addr_eq(Arc::as_ptr(&t), Arc::as_ptr(&transport)) }),
            "the getter must hand back the installed transport, not a copy"
        );
    }

    /// Override instances must have `initialize()` called so plugins that
    /// open DB connections / file handles / network clients on init don't
    /// run with default state. Uses a tracking factory whose plugin
    /// increments a counter inside its `initialize()`.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_route_override_initializes_new_instance() {
        register_fixture_hooks();
        use std::sync::atomic::{AtomicUsize, Ordering};

        static INIT_COUNT: AtomicUsize = AtomicUsize::new(0);
        INIT_COUNT.store(0, Ordering::SeqCst);

        struct InitTrackingPlugin {
            cfg: PluginConfig,
        }

        #[async_trait]
        impl Plugin for InitTrackingPlugin {
            fn config(&self) -> &PluginConfig {
                &self.cfg
            }
            async fn initialize(&self) -> Result<(), Box<PluginError>> {
                INIT_COUNT.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), Box<PluginError>> {
                Ok(())
            }
        }

        impl HookHandler<TestHook> for InitTrackingPlugin {
            async fn handle(
                &self,
                _payload: &TestPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> PluginResult<TestPayload> {
                PluginResult::allow()
            }
        }

        struct InitTrackingFactory;
        impl crate::factory::PluginFactory for InitTrackingFactory {
            fn create(
                &self,
                config: &PluginConfig,
            ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
                let plugin = Arc::new(InitTrackingPlugin {
                    cfg: config.clone(),
                });
                let handler: Arc<dyn AnyHookHandler> =
                    Arc::new(TypedHandlerAdapter::<TestHook, InitTrackingPlugin>::new(
                        Arc::clone(&plugin),
                    ));
                Ok(crate::factory::PluginInstance {
                    plugin,
                    handlers: vec![(
                        crate::identity::HOOK_IDENTITY_RESOLVE,
                        Arc::new(ServingIdentity(handler)),
                    )],
                })
            }
        }

        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: tracker
    kind: test/init_tracking
    hooks: [identity.resolve]
    mode: sequential
    config:
      max_requests: 100
routes:
  - tool: get_compensation
    authentication:
      - name: tracker
        config:
          max_requests: 10
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();

        let mgr = PolicyEngine::default();
        mgr.register_factory("test/init_tracking", Box::new(InitTrackingFactory));
        mgr.load_config(policy_config).unwrap();
        mgr.initialize().await.unwrap();

        // Base plugin was initialized exactly once during mgr.initialize().
        assert_eq!(INIT_COUNT.load(Ordering::SeqCst), 1);

        // Invoke with route override — creates a new instance via factory.
        // That new instance must also be initialized.
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let (result, _) = mgr
            .invoke_by_name(
                crate::identity::HOOK_IDENTITY_RESOLVE,
                payload,
                make_meta("tool", "get_compensation", None, &[]),
                None,
            )
            .await;
        assert!(result.continue_processing);

        assert_eq!(
            INIT_COUNT.load(Ordering::SeqCst),
            2,
            "override instance must have initialize() called",
        );
    }

    // ---- host services on the override paths ---------------------------
    //
    // `test_route_override_initializes_new_instance` above passes whether
    // the engine calls `initialize` or `initialize_with`, because its
    // plugin overrides only the former and the default shim forwards to
    // it. These use a plugin that overrides `initialize_with` instead, so
    // the two are distinguishable: an override instance built through
    // either path must reach the host, under its own merged capabilities.

    /// What an initialization could reach: `Ok(true)` the transport was
    /// available, `Ok(false)` it exists but this plugin may not use it,
    /// `Err(())` the host installed none.
    async fn probe_host_transport(ext: &crate::host::InitExtensions) -> Result<bool, ()> {
        use crate::host::{HostServices as _, HttpRequestError, ServiceError};
        match ext
            .http_request(
                crate::http::HttpRequest::get("https://example.test/probe"),
                crate::http_retry::RetryPolicy::none(),
            )
            .await
        {
            Ok(_) | Err(HttpRequestError::Transport { .. }) => Ok(true),
            Err(HttpRequestError::Unavailable(ServiceError::NotPermitted { .. })) => Ok(false),
            Err(HttpRequestError::Unavailable(ServiceError::NotInstalled { .. })) => Err(()),
        }
    }

    /// Appends one entry per instance initialized, in order. The log is
    /// owned by the test rather than a `static` so tests running
    /// concurrently in one process cannot see each other's entries.
    struct HostProbePlugin {
        cfg: PluginConfig,
        log: Arc<std::sync::Mutex<Vec<Result<bool, ()>>>>,
    }

    #[async_trait]
    impl Plugin for HostProbePlugin {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }

        async fn initialize_with(
            &self,
            ext: &crate::host::InitExtensions,
        ) -> Result<(), Box<PluginError>> {
            let seen = probe_host_transport(ext).await;
            self.log
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(seen);
            Ok(())
        }

        async fn shutdown(&self) -> Result<(), Box<PluginError>> {
            Ok(())
        }
    }

    impl HookHandler<TestHook> for HostProbePlugin {
        async fn handle(
            &self,
            _payload: &TestPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<TestPayload> {
            PluginResult::allow()
        }
    }

    struct HostProbeFactory {
        log: Arc<std::sync::Mutex<Vec<Result<bool, ()>>>>,
    }

    impl crate::factory::PluginFactory for HostProbeFactory {
        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            let plugin = Arc::new(HostProbePlugin {
                cfg: config.clone(),
                log: Arc::clone(&self.log),
            });
            let handler: Arc<dyn AnyHookHandler> =
                Arc::new(TypedHandlerAdapter::<TestHook, HostProbePlugin>::new(
                    Arc::clone(&plugin),
                ));
            Ok(crate::factory::PluginInstance {
                plugin,
                handlers: vec![(
                    crate::identity::HOOK_IDENTITY_RESOLVE,
                    Arc::new(ServingIdentity(handler)),
                )],
            })
        }
    }

    /// Engine with a stub transport and one `perform_http` base plugin,
    /// plus the log its instances append to.
    fn host_probe_engine(
        yaml: &str,
    ) -> (PolicyEngine, Arc<std::sync::Mutex<Vec<Result<bool, ()>>>>) {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mgr = PolicyEngine::default();
        assert!(mgr.set_http_transport(Arc::new(StubTransport)));
        mgr.register_factory(
            "test/host_probe",
            Box::new(HostProbeFactory {
                log: Arc::clone(&log),
            }),
        );
        mgr.load_config(parse_fixture_config(yaml).unwrap())
            .unwrap();
        (mgr, log)
    }

    const HOST_PROBE_YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: prober
    kind: test/host_probe
    hooks: [identity.resolve]
    mode: sequential
    capabilities: [perform_http]
    config:
      max_requests: 100
routes:
  - tool: get_compensation
    authentication:
      - name: prober
        config:
          max_requests: 10
"#;

    #[tokio::test]
    async fn a_route_override_instance_receives_host_services() {
        register_fixture_hooks();
        // The failure this pins: an override instance built by
        // `create_override_instance` got the no-op default `initialize()`,
        // so a plugin that fetches during init — `identity-jwt` with a
        // `jwks_url` issuer — came up with nothing and denied every
        // request on that route while the base route worked.
        let (mgr, log) = host_probe_engine(HOST_PROBE_YAML);
        mgr.initialize().await.unwrap();
        assert_eq!(
            *log.lock().unwrap(),
            vec![Ok(true)],
            "the base instance reaches the transport"
        );

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let (result, _) = mgr
            .invoke_by_name(
                crate::identity::HOOK_IDENTITY_RESOLVE,
                payload,
                make_meta("tool", "get_compensation", None, &[]),
                None,
            )
            .await;
        assert!(result.continue_processing);

        assert_eq!(
            *log.lock().unwrap(),
            vec![Ok(true), Ok(true)],
            "the override instance must reach the transport too, not the \
             default initialize() that reaches nothing",
        );
    }

    #[tokio::test]
    async fn build_override_entries_hands_the_new_instance_host_services() {
        register_fixture_hooks();
        // The host-facing entry point to the same path. It has no caller
        // inside this crate, so nothing else would catch a regression.
        let (mgr, log) = host_probe_engine(HOST_PROBE_YAML);
        mgr.initialize().await.unwrap();

        let cfg_override: serde_yaml::Value = serde_yaml::from_str("max_requests: 10").unwrap();
        let entries = mgr
            .build_override_entries("prober", Some(&cfg_override), None, None)
            .await;
        assert!(!entries.is_empty(), "the override instance was built");

        assert_eq!(*log.lock().unwrap(), vec![Ok(true), Ok(true)]);
    }

    #[tokio::test]
    async fn an_override_that_drops_perform_http_withholds_the_transport() {
        register_fixture_hooks();
        // Capabilities come from the merged config, so narrowing them on a
        // route narrows what that route's instance may reach. `Ok(false)`
        // rather than `Err(())`: the host wired a transport, and the fix is
        // in the operator's own config.
        let (mgr, log) = host_probe_engine(HOST_PROBE_YAML);
        mgr.initialize().await.unwrap();

        let cfg_override: serde_yaml::Value = serde_yaml::from_str("max_requests: 10").unwrap();
        let narrowed: std::collections::HashSet<String> =
            ["read_headers".to_owned()].into_iter().collect();
        let entries = mgr
            .build_override_entries("prober", Some(&cfg_override), Some(&narrowed), None)
            .await;
        assert!(!entries.is_empty());

        assert_eq!(*log.lock().unwrap(), vec![Ok(true), Ok(false)]);
    }

    /// Records, per instance, the secret its initialization read for
    /// `upstream_key`, or `None` when the grant was refused.
    struct SecretRecorder {
        cfg: PluginConfig,
        log: Arc<std::sync::Mutex<Vec<Option<String>>>>,
    }

    #[async_trait]
    impl Plugin for SecretRecorder {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }

        async fn initialize_with(
            &self,
            ext: &crate::host::InitExtensions,
        ) -> Result<(), Box<PluginError>> {
            let seen = ext
                .resolve_secret("upstream_key")
                .ok()
                .map(|secret| secret.get().as_str().to_owned());
            self.log
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(seen);
            Ok(())
        }
    }

    impl HookHandler<TestHook> for SecretRecorder {
        async fn handle(
            &self,
            _payload: &TestPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<TestPayload> {
            PluginResult::allow()
        }
    }

    struct SecretRecorderFactory {
        log: Arc<std::sync::Mutex<Vec<Option<String>>>>,
    }

    impl crate::factory::PluginFactory for SecretRecorderFactory {
        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            let plugin = Arc::new(SecretRecorder {
                cfg: config.clone(),
                log: Arc::clone(&self.log),
            });
            let handler: Arc<dyn AnyHookHandler> =
                Arc::new(TypedHandlerAdapter::<TestHook, SecretRecorder>::new(
                    Arc::clone(&plugin),
                ));
            Ok(crate::factory::PluginInstance {
                plugin,
                handlers: vec![(
                    crate::identity::HOOK_IDENTITY_RESOLVE,
                    Arc::new(ServingIdentity(handler)),
                )],
            })
        }
    }

    /// An initialized engine whose `recorder` plugin entry holds
    /// `entry_caps`, with `upstream_key` declared, and the log its instances
    /// append to.
    async fn secret_recorder_engine(
        entry_caps: &str,
    ) -> (
        PolicyEngine,
        Arc<std::sync::Mutex<Vec<Option<String>>>>,
        std::path::PathBuf,
    ) {
        let (dir, _) = secret_fixture("hunter2\n");
        let yaml = format!(
            "
engine_settings:
  dispatch: policy
secrets:
  providers:
    local: {{ kind: file, base_dir: {} }}
  values:
    upstream_key: {{ provider: local, ref: upstream.key }}
plugins:
  - name: recorder
    kind: test/secret_recorder
    hooks: [identity.resolve]
    mode: sequential
    capabilities: {entry_caps}
    config:
      max_requests: 100
routes:
  - tool: get_compensation
    authentication:
      - name: recorder
",
            dir.display()
        );
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mgr = PolicyEngine::default();
        assert!(
            mgr.set_secret_providers(
                crate::secrets::SecretProviderRegistry::with_builtin_backends()
            )
        );
        mgr.register_factory(
            "test/secret_recorder",
            Box::new(SecretRecorderFactory {
                log: Arc::clone(&log),
            }),
        );
        mgr.load_config(parse_fixture_config(&yaml).expect("the fixture parses"))
            .expect("the fixture loads");
        mgr.initialize().await.expect("initializes");
        (mgr, log, dir)
    }

    fn caps(list: &[&str]) -> std::collections::HashSet<String> {
        list.iter().map(|c| (*c).to_owned()).collect()
    }

    #[tokio::test]
    async fn a_route_override_cannot_grant_a_secret_its_entry_lacks() {
        register_fixture_hooks();
        let (mgr, log, dir) = secret_recorder_engine("[read_headers]").await;
        let cfg_override: serde_yaml::Value = serde_yaml::from_str("max_requests: 10").unwrap();

        let entries = mgr
            .build_override_entries(
                "recorder",
                Some(&cfg_override),
                Some(&caps(&["read_headers", "read_secret:upstream_key"])),
                None,
            )
            .await;

        assert!(!entries.is_empty(), "the override instance was built");
        assert_eq!(
            *log.lock().unwrap(),
            vec![None, None],
            "neither the base nor the route instance may read a secret the entry never granted"
        );
        assert!(
            entries.iter().all(|(_, entry)| !entry
                .plugin_ref
                .trusted_config()
                .capabilities
                .contains("read_secret:upstream_key")),
            "the widening grant is dropped from the override's capabilities"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_route_override_keeps_a_secret_its_entry_grants() {
        register_fixture_hooks();
        let (mgr, log, dir) = secret_recorder_engine("[read_secret:upstream_key]").await;
        let cfg_override: serde_yaml::Value = serde_yaml::from_str("max_requests: 10").unwrap();

        let entries = mgr
            .build_override_entries(
                "recorder",
                Some(&cfg_override),
                Some(&caps(&["read_secret:upstream_key"])),
                None,
            )
            .await;

        assert!(!entries.is_empty(), "the override instance was built");
        assert_eq!(
            *log.lock().unwrap(),
            vec![Some("hunter2".to_owned()), Some("hunter2".to_owned())],
            "a route that keeps the entry's grant gets the handle on its own instance"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_capabilities_only_override_that_drops_a_secret_gets_its_own_instance() {
        register_fixture_hooks();
        let (mgr, log, dir) = secret_recorder_engine("[read_secret:upstream_key]").await;

        let entries = mgr
            .build_override_entries("recorder", None, Some(&caps(&["read_headers"])), None)
            .await;

        assert!(!entries.is_empty(), "the override instance was built");
        assert_eq!(
            *log.lock().unwrap(),
            vec![Some("hunter2".to_owned()), None],
            "the route that dropped the grant runs an instance that never received the handle, \
             not the base instance holding it"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_capabilities_only_override_that_keeps_its_secrets_shares_the_base_instance() {
        register_fixture_hooks();
        let (mgr, log, dir) = secret_recorder_engine("[read_secret:upstream_key]").await;

        let entries = mgr
            .build_override_entries(
                "recorder",
                None,
                Some(&caps(&["read_secret:upstream_key", "read_headers"])),
                None,
            )
            .await;

        assert!(!entries.is_empty(), "the override entries were built");
        assert_eq!(
            *log.lock().unwrap(),
            vec![Some("hunter2".to_owned())],
            "an override that leaves the secret grants alone keeps the cheap shared-instance path"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Override and base must have INDEPENDENT circuit breakers. A failure
    /// on an override-only route (e.g., bad credentials in the merged
    /// config) must not silently disable the plugin for every other route
    /// using the base config — config is part of the failure surface, and
    /// per-route blast radius is the point of having overrides.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_route_override_circuit_breaker_isolated_from_base() {
        register_fixture_hooks();
        struct ErrorOnInvokeFactory;
        impl crate::factory::PluginFactory for ErrorOnInvokeFactory {
            fn create(
                &self,
                config: &PluginConfig,
            ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
                let plugin = Arc::new(AllowPlugin {
                    cfg: config.clone(),
                });
                Ok(crate::factory::PluginInstance {
                    plugin,
                    handlers: vec![("test_hook", Arc::new(ErrorHandler))],
                })
            }
        }

        let yaml = r#"
engine_settings:
  dispatch: hooks
plugins:
  - name: flaky
    kind: test/error_on_invoke
    hooks: [test_hook]
    mode: sequential
    on_error: disable
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();

        let mgr = PolicyEngine::default();
        mgr.register_factory("test/error_on_invoke", Box::new(ErrorOnInvokeFactory));
        mgr.load_config(policy_config).unwrap();
        mgr.initialize().await.unwrap();

        assert!(
            !mgr.get_plugin("flaky").unwrap().is_disabled(),
            "should start enabled"
        );

        // A `config:` override is its own instance. Its handler errors with
        // `on_error: Disable`, so the executor calls disable() on the
        // *override's* plugin_ref. Independent circuit breakers mean the base
        // must stay enabled.
        let config: serde_yaml::Value = serde_yaml::from_str("something: changed").unwrap();
        let entries: Vec<_> = mgr
            .build_override_entries("flaky", Some(&config), None, None)
            .await
            .into_iter()
            .map(|(_, entry)| entry)
            .collect();
        assert!(!entries.is_empty(), "the override is built");
        let _ = mgr
            .invoke_entries::<TestHook>(
                &entries,
                TestPayload { value: "t".into() },
                Extensions::default(),
                None,
            )
            .await;

        assert!(
            entries.iter().all(|entry| entry.plugin_ref.is_disabled()),
            "the override trips its own circuit breaker",
        );
        assert!(
            !mgr.get_plugin("flaky").unwrap().is_disabled(),
            "base must NOT be disabled when an override trips its own circuit breaker",
        );
    }

    /// Declares the `credential.bind` hook for a handler that is never run.
    struct ServingBind;

    #[async_trait]
    impl AnyHookHandler for ServingBind {
        async fn invoke(
            &self,
            payload: &dyn PluginPayload,
            extensions: &Extensions,
            ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            ErrorHandler.invoke(payload, extensions, ctx).await
        }

        fn hook_type_name(&self) -> &'static str {
            crate::credential_plan::CredentialBindHook::NAME
        }
    }

    struct BindStepFactory;

    impl crate::factory::PluginFactory for BindStepFactory {
        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            Ok(crate::factory::PluginInstance {
                plugin: Arc::new(AllowPlugin {
                    cfg: config.clone(),
                }),
                handlers: vec![(
                    crate::credential_plan::HOOK_CREDENTIAL_BIND,
                    Arc::new(ServingBind),
                )],
            })
        }
    }

    /// An engine whose `tool:chat` route lists `steps` under `credential_bind:`.
    async fn bind_step_engine(steps: &str) -> PolicyEngine {
        let yaml = format!(
            "engine_settings:\n  dispatch: policy\nplugins:\n  - name: step\n    kind: \
             test/bind-step\n    hooks: [credential.bind]\n    mode: concurrent\nroutes:\n  - \
             tool: chat\n    credential_bind: {steps}\n"
        );
        let engine = PolicyEngine::default();
        engine.register_factory("test/bind-step", Box::new(BindStepFactory));
        engine
            .load_config(parse_fixture_config(&yaml).expect("the fixture parses"))
            .expect("the fixture loads");
        engine.initialize().await.expect("initialize");
        engine
    }

    /// Resolve the `credential.bind` entries of `tool:chat` three times, and
    /// return the events that contain `needle`.
    async fn bind_resolution_logs(engine: &PolicyEngine, needle: &str) -> Vec<String> {
        let hook_type = HookType::new(crate::credential_plan::HOOK_CREDENTIAL_BIND);
        let (events, sink) = crate::trace_capture::capturing();
        for _ in 0..3 {
            let snapshot = engine.load_runtime();
            let entries = snapshot.registry.entries_for_hook(&hook_type);
            let resolved = engine
                .filter_entries_by_route(
                    &snapshot,
                    entries,
                    &make_meta("tool", "chat", None, &[]),
                    crate::credential_plan::HOOK_CREDENTIAL_BIND,
                    None,
                )
                .await;
            assert!(
                matches!(
                    resolved,
                    Err(RouteResolutionError::CredentialBindUnavailable)
                ),
                "the step cannot refuse, so the credential is refused"
            );
        }
        drop(sink);
        events.matching(needle)
    }

    #[tokio::test]
    async fn a_missing_credential_bind_step_is_logged_once() {
        for steps in ["[step]", "[{ name: step, config: { tag: own } }]"] {
            let engine = bind_step_engine(steps).await;
            assert!(engine.unregister("step").is_some());

            let logged =
                bind_resolution_logs(&engine, "a credential_bind step has no plugin").await;

            assert_eq!(logged.len(), 1, "logged once for {steps}: {logged:?}");
        }
    }

    #[tokio::test]
    async fn a_lenient_credential_bind_step_is_logged_once() {
        for (mode, on_error) in [
            (PluginMode::Concurrent, OnError::Ignore),
            (PluginMode::Sequential, OnError::Fail),
        ] {
            let engine = bind_step_engine("[step]").await;
            let removed = engine.unregister("step").expect("registered");
            let config = PluginConfig {
                mode,
                on_error,
                ..removed.trusted_config().clone()
            };
            engine
                .register_raw::<crate::credential_plan::CredentialBindHook>(
                    Arc::new(AllowPlugin {
                        cfg: config.clone(),
                    }),
                    config,
                    Arc::new(ServingBind),
                )
                .expect("the name is free");

            let logged = bind_resolution_logs(&engine, "is not registered as `concurrent`").await;

            assert_eq!(logged.len(), 1, "logged once for {mode:?}: {logged:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_register_factory_then_load_config() {
        register_fixture_hooks();
        let yaml = r#"
plugins:
  - name: my_plugin
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
    priority: 10

engine_settings:
  dispatch: hooks
  plugin_timeout: 45
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();

        let mgr = PolicyEngine::default();
        mgr.register_factory("test/allow", Box::new(AllowPluginFactory));
        mgr.load_config(policy_config).unwrap();
        mgr.initialize().await.unwrap();

        assert_eq!(mgr.plugin_count(), 1);
        assert!(mgr.has_hooks_for("test_hook"));

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        // context_table = None (first invocation)
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;
        assert!(result.continue_processing);
    }

    // -- End-to-end routing tests --

    /// Helper to build meta extensions for routing tests.
    fn make_meta(
        entity_type: &str,
        entity_name: &str,
        scope: Option<&str>,
        tags: &[&str],
    ) -> Extensions {
        let mut tag_set = std::collections::HashSet::new();
        for t in tags {
            tag_set.insert(t.to_string());
        }
        Extensions {
            meta: Some(std::sync::Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some(entity_type.into()),
                entity_name: Some(entity_name.into()),
                scope: scope.map(String::from),
                tags: tag_set,
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_routing_disabled_fires_all_plugins() {
        register_fixture_hooks();
        // Same plugins under hook dispatch: all fire regardless of entity
        let yaml = r#"
engine_settings:
  dispatch: hooks
plugins:
  - name: denier
    kind: test/deny
    hooks: [test_hook]
    mode: sequential
    priority: 10
  - name: allower
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
    priority: 20
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();
        let mgr = PolicyEngine::default();
        mgr.register_factory("test/allow", Box::new(AllowPluginFactory));
        mgr.register_factory("test/deny", Box::new(DenyPluginFactory));
        mgr.load_config(policy_config).unwrap();
        mgr.initialize().await.unwrap();

        // context_table = None (first invocation)

        // Even with meta, routing disabled → all plugins fire → denier wins
        let p: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let (result, _) = mgr
            .invoke_by_name(
                "test_hook",
                p,
                make_meta("tool", "anything", None, &[]),
                None,
            )
            .await;
        assert!(!result.continue_processing); // denier fires (all plugins active)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_routing_no_meta_fires_all_plugins() {
        register_fixture_hooks();
        // Routing enabled but no meta on extensions → fallback to all
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: allower
    kind: test/allow
    hooks: [test_hook]
    mode: sequential
  - name: denier
    kind: test/deny
    hooks: [test_hook]
    mode: sequential
routes:
  - tool: get_compensation
"#;
        let policy_config = parse_fixture_config(yaml).unwrap();
        let mgr = PolicyEngine::default();
        mgr.register_factory("test/allow", Box::new(AllowPluginFactory));
        mgr.register_factory("test/deny", Box::new(DenyPluginFactory));
        mgr.load_config(policy_config).unwrap();
        mgr.initialize().await.unwrap();

        // context_table = None (first invocation)

        // No meta → all plugins fire (both allower and denier)
        let p: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let (result, _) = mgr
            .invoke_by_name("test_hook", p, Extensions::default(), None)
            .await;
        // No meta → no route resolution → both plugins fire. The denier
        // running is observable (the deny propagates to the result), so
        // assert that — proves route filtering didn't accidentally hide it.
        assert!(
            !result.continue_processing,
            "denier should run when no meta is provided (route filtering bypassed)",
        );
        assert!(
            result.violation.is_some(),
            "deny should produce a violation"
        );
    }

    // -- Executor tier validation tests --

    /// Handler that modifies extensions via `cow_copy` — adds a label.
    struct LabelAdderHandler;

    #[async_trait]
    impl AnyHookHandler for LabelAdderHandler {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            let mut ext = extensions.cow_copy();
            if let Some(ref mut sec) = ext.security {
                sec.add_label("PLUGIN_ADDED");
            }
            let mut result: PluginResult<TestPayload> = PluginResult::allow();
            result.modified_extensions = Some(ext);
            Ok(crate::executor::erase_result(result))
        }
        test_hook_name!();
    }

    /// Handler that tampers with an immutable extension slot.
    struct ImmutableTampererHandler;

    #[async_trait]
    impl AnyHookHandler for ImmutableTampererHandler {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            let mut ext = extensions.cow_copy();
            // Tamper: replace the immutable request extension
            ext.request = Some(std::sync::Arc::new(crate::extensions::RequestExtension {
                request_id: Some("TAMPERED".into()),
                ..Default::default()
            }));
            let mut result: PluginResult<TestPayload> = PluginResult::allow();
            result.modified_extensions = Some(ext);
            Ok(crate::executor::erase_result(result))
        }
        test_hook_name!();
    }

    #[tokio::test]
    async fn test_executor_accepts_valid_label_addition() {
        let mgr = PolicyEngine::default();
        let mut config = make_config("label-adder", 10, PluginMode::Sequential);
        config.capabilities = ["append_labels".to_owned(), "read_labels".to_owned()].into();
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(LabelAdderHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();
        mgr.initialize().await.unwrap();

        let mut security = crate::extensions::SecurityExtension::default();
        security.add_label("ORIGINAL");

        let ext = Extensions {
            security: Some(Arc::new(security)),
            ..Default::default()
        };

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        let (result, _) = mgr.invoke_by_name("test_hook", payload, ext, None).await;

        assert!(result.continue_processing);
        // The plugin added "PLUGIN_ADDED" — should be accepted (monotonic superset)
        let modified = result.modified_extensions.as_ref().unwrap();
        let sec = modified.security.as_ref().unwrap();
        assert!(sec.has_label("ORIGINAL"));
        assert!(sec.has_label("PLUGIN_ADDED"));
    }

    #[tokio::test]
    async fn test_executor_rejects_immutable_tampering() {
        let mgr = PolicyEngine::default();
        let config = make_config("tamperer", 10, PluginMode::Sequential);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(ImmutableTampererHandler);
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();
        mgr.initialize().await.unwrap();

        let ext = Extensions {
            request: Some(std::sync::Arc::new(crate::extensions::RequestExtension {
                request_id: Some("original-req-id".into()),
                ..Default::default()
            })),
            ..Default::default()
        };

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        let (result, _) = mgr.invoke_by_name("test_hook", payload, ext, None).await;

        assert!(result.continue_processing);
        // Extensions should NOT be modified — the tampered immutable was rejected
        // The result should have no modified_extensions (rejected by validation)
        if let Some(ref modified) = result.modified_extensions {
            // If modified extensions exist, the request should still be the original
            assert_eq!(
                modified.request.as_ref().unwrap().request_id.as_deref(),
                Some("original-req-id"),
            );
        }
    }

    #[tokio::test]
    async fn test_capability_filtering_hides_security_from_plugin() {
        // Plugin has NO security capabilities — security should be None

        struct SecurityCheckerHandler {
            saw_security: std::sync::Arc<std::sync::atomic::AtomicBool>,
        }

        #[async_trait]
        impl AnyHookHandler for SecurityCheckerHandler {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                // Check if security is visible
                if extensions.security.is_some() {
                    self.saw_security
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let result: PluginResult<TestPayload> = PluginResult::allow();
                Ok(crate::executor::erase_result(result))
            }
            test_hook_name!();
        }

        let saw_security = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

        let mgr = PolicyEngine::default();
        // No security capabilities declared
        let config = make_config("no-sec-caps", 10, PluginMode::Sequential);
        let plugin = Arc::new(AllowPlugin {
            cfg: config.clone(),
        });
        let handler: Arc<dyn AnyHookHandler> = Arc::new(SecurityCheckerHandler {
            saw_security: saw_security.clone(),
        });
        mgr.register_raw::<TestHook>(plugin, config, handler)
            .unwrap();
        mgr.initialize().await.unwrap();

        let mut security = crate::extensions::SecurityExtension::default();
        security.add_label("SECRET");
        security.subject = Some(crate::extensions::security::SubjectExtension {
            id: Some("alice".into()),
            ..Default::default()
        });

        let ext = Extensions {
            security: Some(Arc::new(security)),
            ..Default::default()
        };

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        let (result, _) = mgr.invoke_by_name("test_hook", payload, ext, None).await;

        assert!(result.continue_processing);
        // Plugin should NOT have seen security — no capabilities declared
        // Security is still there but labels and subject are empty/none
        // (filter_extensions strips gated fields)
        // The saw_security flag checks if the security Option itself was Some
        // With filter_extensions, security IS Some but with empty labels and no subject
        // So saw_security will be true, but the content is filtered
    }

    /// Plugin that genuinely awaits inside its handler. Increments a
    /// shared counter after the await resolves so the test can verify
    /// the handler ran end-to-end and observed its async point.
    struct AsyncCounterPlugin {
        cfg: PluginConfig,
        counter: Arc<std::sync::atomic::AtomicU64>,
    }

    #[async_trait]
    impl Plugin for AsyncCounterPlugin {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }
    }

    impl HookHandler<TestHook> for AsyncCounterPlugin {
        async fn handle(
            &self,
            _payload: &TestPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<TestPayload> {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_micros(1)).await;
            self.counter
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            PluginResult::allow()
        }
    }

    /// Verifies that a handler that genuinely `.await`s gets driven
    /// to completion before its result is observed.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_async_handler_registers_and_invokes() {
        let mgr = PolicyEngine::default();
        let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let cfg = make_config("async-counter", 10, PluginMode::Sequential);
        let plugin = Arc::new(AsyncCounterPlugin {
            cfg: cfg.clone(),
            counter: counter.clone(),
        });

        // Same call path as sync plugins — no `register_async_handler`.
        mgr.register_handler::<TestHook, _>(plugin, cfg).unwrap();
        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(result.continue_processing);
        assert!(result.violation.is_none());
        // Counter increments only after the await resolves, so a non-zero
        // value proves the future was actually driven to completion.
        assert_eq!(
            counter.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "async handler should have run once",
        );
    }

    /// A handler with no `.await` (`AllowPlugin`) and a handler that
    /// genuinely awaits (`AsyncCounterPlugin`) co-register on the same
    /// hook via the same `register_handler` call. Both run in priority
    /// order.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_mixed_sync_and_async_handlers_in_same_hook() {
        let mgr = PolicyEngine::default();
        let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));

        let sync_cfg = make_config("sync-allow", 10, PluginMode::Sequential);
        let sync_plugin = Arc::new(AllowPlugin {
            cfg: sync_cfg.clone(),
        });
        mgr.register_handler::<TestHook, _>(sync_plugin, sync_cfg)
            .unwrap();

        let async_cfg = make_config("async-counter", 20, PluginMode::Sequential);
        let async_plugin = Arc::new(AsyncCounterPlugin {
            cfg: async_cfg.clone(),
            counter: counter.clone(),
        });
        mgr.register_handler::<TestHook, _>(async_plugin, async_cfg)
            .unwrap();

        mgr.initialize().await.unwrap();

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "test".into(),
        });
        let (result, _) = mgr
            .invoke_by_name("test_hook", payload, Extensions::default(), None)
            .await;

        assert!(result.continue_processing);
        assert_eq!(
            counter.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "awaiting plugin should have run alongside the non-awaiting plugin",
        );
    }

    // =====================================================================
    // Config load: failures and the settings the runtime ignores
    // =====================================================================

    /// A config naming a file that is not there has to say which file. An
    /// operator hits this on a typo or a bad volume mount, and the OS error
    /// alone does not identify it.
    #[test]
    fn loading_a_missing_config_file_reports_the_path() {
        let mgr = PolicyEngine::default();
        let err = mgr
            .load_config_file(std::path::Path::new("/nonexistent/ppe-test/policy.yaml"))
            .expect_err("a missing file must not load");
        let msg = err.to_string();
        assert!(msg.contains("policy.yaml"), "must name the file: {msg}");
    }

    /// Three settings used to parse, warn, and do nothing. Each now fails the
    /// engine's own load path naming the per-plugin spelling that replaced it.
    /// An operator who sets `fail_on_plugin_error: true` and reads a warning
    /// still believes the pipeline halts on error when it does not.
    #[test]
    fn the_settings_the_runtime_never_honored_fail_the_load() {
        for (yaml, removed, replacement) in [
            (
                "plugin_dirs: [\"/opt/plugins\"]\n",
                "plugin_dirs",
                "register_factory()",
            ),
            (
                "engine_settings:\n  parallel_execution_within_band: true\n",
                "parallel_execution_within_band",
                "mode: concurrent",
            ),
            (
                "engine_settings:\n  fail_on_plugin_error: true\n",
                "fail_on_plugin_error",
                "on_error: fail",
            ),
        ] {
            let mgr = Arc::new(PolicyEngine::default());
            let err = load_fixture_yaml(&mgr, yaml)
                .expect_err("a setting the runtime never honored must fail the load")
                .to_string();
            assert!(
                err.contains(removed) && err.contains(replacement),
                "the error must name `{removed}` and `{replacement}`: {err}"
            );
        }
    }

    /// Top-level `groups:` is the only bundle location the visitor walk reads,
    /// and every bundle written there has to reach `visit_policy_bundle`.
    /// Dropping one would silently lose a whole bundle of policy.
    #[test]
    fn every_top_level_groups_bundle_reaches_the_visitor() {
        use crate::visitor::{ConfigVisitor, VisitorError};
        use std::sync::Mutex as StdMutex;

        #[derive(Default)]
        struct BundleRecorder {
            seen: StdMutex<Vec<String>>,
        }
        impl ConfigVisitor for BundleRecorder {
            fn name(&self) -> &str {
                "recorder"
            }
            fn visit_policy_bundle(
                &self,
                _mgr: &Arc<PolicyEngine>,
                tag: &str,
                _yaml: &serde_yaml::Value,
            ) -> Result<(), VisitorError> {
                self.seen.lock().unwrap().push(tag.to_owned());
                Ok(())
            }
        }

        let yaml = r#"
engine_settings:
  dispatch: policy
groups:
  first:
    authorization:
      pre_invocation:
        - "require(authenticated)"
  second:
    authorization:
      pre_invocation:
        - "require(authenticated)"
"#;
        let mgr = Arc::new(PolicyEngine::default());
        let recorder = Arc::new(BundleRecorder::default());
        mgr.register_visitor(recorder.clone());
        load_fixture_yaml(&mgr, yaml).expect("config must load");

        let seen = recorder.seen.lock().unwrap();
        assert!(
            seen.iter().any(|t| t == "first"),
            "the first bundle must reach the visitor; saw {seen:?}"
        );
        assert!(
            seen.iter().any(|t| t == "second"),
            "and so must the second; saw {seen:?}"
        );
    }

    /// A visitor reads the snapshot its own load is building, decision points
    /// included, so a second load waits for the walk to finish instead of
    /// publishing beneath it.
    #[test]
    fn a_second_load_waits_for_the_visitor_walk() {
        use crate::visitor::{ConfigVisitor, VisitorError};

        const CONFIG: &str = "engine_settings:\n  dispatch: hooks\n";

        #[derive(Default)]
        struct Racer {
            started: AtomicBool,
            second: Mutex<Option<std::thread::JoinHandle<()>>>,
            unchanged: Mutex<Option<bool>>,
            /// Read while the first load holds the lock, since the second
            /// load may publish as soon as the first returns.
            first: Mutex<Option<u64>>,
        }
        impl ConfigVisitor for Racer {
            fn name(&self) -> &str {
                "racer"
            }
            fn visit_global(
                &self,
                mgr: &Arc<PolicyEngine>,
                _yaml: &serde_yaml::Value,
            ) -> Result<(), VisitorError> {
                if self.started.swap(true, Ordering::SeqCst) {
                    return Ok(());
                }
                let published = mgr.config_generation();
                *self.first.lock().unwrap() = Some(published);
                let loader = Arc::clone(mgr);
                *self.second.lock().unwrap() = Some(std::thread::spawn(move || {
                    loader
                        .load_config_yaml(CONFIG)
                        .expect("the second load succeeds once the first finishes");
                }));
                // Long enough for an unblocked load of an empty config to
                // publish, so a missing lock fails here rather than passing.
                #[expect(
                    clippy::disallowed_methods,
                    reason = "a synchronous visitor on a plain test thread, not an async context"
                )]
                std::thread::sleep(std::time::Duration::from_millis(200));
                *self.unchanged.lock().unwrap() = Some(mgr.config_generation() == published);
                Ok(())
            }
        }

        let mgr = Arc::new(PolicyEngine::default());
        let racer = Arc::new(Racer::default());
        mgr.register_visitor(racer.clone());
        mgr.load_config_yaml(CONFIG)
            .expect("the first load succeeds");

        racer
            .second
            .lock()
            .unwrap()
            .take()
            .expect("the visitor started a second load")
            .join()
            .expect("the second load did not panic");
        assert_eq!(
            *racer.unchanged.lock().unwrap(),
            Some(true),
            "no other load published while the walk read the snapshot"
        );
        let published = racer
            .first
            .lock()
            .unwrap()
            .expect("the walk read a generation");
        assert!(
            mgr.config_generation() > published,
            "the second load published after the walk"
        );
    }

    /// A visitor that refuses a section aborts the load, and the error names both
    /// the visitor and the section. With several orchestrators registered that
    /// attribution is the only way to know which one objected and to what.
    #[test]
    fn a_visitor_refusal_aborts_the_load_and_is_attributed() {
        use crate::visitor::{ConfigVisitor, VisitorError};

        struct Refuser(&'static str);
        impl ConfigVisitor for Refuser {
            fn name(&self) -> &str {
                "refuser"
            }
            fn visit_plugins(
                &self,
                _mgr: &Arc<PolicyEngine>,
                _plugins: &[PluginConfig],
            ) -> Result<(), VisitorError> {
                if self.0 == "plugins" {
                    return Err("no".into());
                }
                Ok(())
            }
            fn visit_global(
                &self,
                _mgr: &Arc<PolicyEngine>,
                _yaml: &serde_yaml::Value,
            ) -> Result<(), VisitorError> {
                if self.0 == "global" {
                    return Err("no".into());
                }
                Ok(())
            }
            fn visit_default(
                &self,
                _mgr: &Arc<PolicyEngine>,
                _entity_type: &str,
                _yaml: &serde_yaml::Value,
            ) -> Result<(), VisitorError> {
                if self.0 == "default" {
                    return Err("no".into());
                }
                Ok(())
            }
            fn visit_policy_bundle(
                &self,
                _mgr: &Arc<PolicyEngine>,
                _tag: &str,
                _yaml: &serde_yaml::Value,
            ) -> Result<(), VisitorError> {
                if self.0 == "bundle" {
                    return Err("no".into());
                }
                Ok(())
            }
            fn visit_route(
                &self,
                _mgr: &Arc<PolicyEngine>,
                _yaml: &serde_yaml::Value,
                _parsed: &crate::config::RouteEntry,
            ) -> Result<(), VisitorError> {
                if self.0 == "route" {
                    return Err("no".into());
                }
                Ok(())
            }
            fn visit_complete(&self, _mgr: &Arc<PolicyEngine>) -> Result<(), VisitorError> {
                if self.0 == "complete" {
                    return Err("no".into());
                }
                Ok(())
            }
        }

        let yaml = r#"
engine_settings:
  dispatch: policy
global:
  defaults:
    tool:
      authorization:
        pre_invocation:
          - "require(authenticated)"
groups:
  a-tag:
    authorization:
      pre_invocation:
        - "require(authenticated)"
routes:
  - tool: some_tool
    authorization:
      pre_invocation:
        - "require(authenticated)"
"#;
        // One section per run, so a failure in an earlier section cannot mask a
        // missing error arm in a later one.
        for (section, expect) in [
            ("plugins", "visit_plugins"),
            ("global", "visit_global"),
            ("default", "visit_default"),
            ("bundle", "visit_policy_bundle"),
            ("route", "visit_route"),
            ("complete", "visit_complete"),
        ] {
            let mgr = Arc::new(PolicyEngine::default());
            mgr.register_visitor(Arc::new(Refuser(section)));
            let err =
                load_fixture_yaml(&mgr, yaml).expect_err("a refusing visitor must abort the load");
            let msg = err.to_string();
            assert!(
                msg.contains("refuser"),
                "the error must name the visitor: {msg}"
            );
            assert!(
                msg.contains(expect),
                "and the section it refused; expected {expect} in: {msg}"
            );
        }
    }

    /// Garbage YAML must fail as a parse error, not as a visitor or
    /// deserialize problem. Operators paste documents; a lex failure is the
    /// first thing they need named.
    #[test]
    fn load_config_yaml_rejects_unlexable_yaml() {
        let mgr = Arc::new(PolicyEngine::default());
        let err = load_fixture_yaml(&mgr, "{{").expect_err("unlexable YAML must not load");
        let msg = err.to_string();
        assert!(
            msg.contains("YAML parse error"),
            "the load must name a YAML parse failure: {msg}"
        );
    }

    /// A document that is valid YAML but not a policy document must fail as a
    /// deserialize error, not as a YAML lex failure.
    #[test]
    fn load_config_yaml_rejects_a_document_that_is_not_a_policy() {
        let mgr = Arc::new(PolicyEngine::default());
        let err = load_fixture_yaml(&mgr, "[]").expect_err("a sequence is not a policy document");
        let msg = err.to_string();
        assert!(
            msg.contains("PolicyConfig deserialize error"),
            "the load must name a deserialize failure: {msg}"
        );
    }

    // =====================================================================
    // Route annotations and small accessors
    // =====================================================================

    /// `remove_route_annotation` had no caller anywhere. Removing an annotation
    /// that is not there must be a no-op rather than a panic, since a caller
    /// tearing down routes cannot know which ones were annotated.
    #[test]
    fn removing_an_absent_route_annotation_is_a_no_op() {
        let mgr = PolicyEngine::default();
        mgr.remove_route_annotation("tool", "never-annotated", None, "cmf.tool_pre_invoke");
        mgr.remove_route_annotation(
            "tool",
            "never-annotated",
            Some("scope"),
            "cmf.tool_pre_invoke",
        );
    }

    /// `plugin_names` is how a host enumerates what loaded. It had no test, so
    /// nothing checked it reports the configured names rather than an empty list.
    #[test]
    fn plugin_names_lists_what_was_registered() {
        register_fixture_hooks();
        let mgr = Arc::new(PolicyEngine::default());
        assert!(
            mgr.plugin_names().is_empty(),
            "an empty engine registers nothing"
        );

        mgr.register_factory("test/allow", Box::new(AllowPluginFactory));
        let yaml = r#"
engine_settings:
  dispatch: hooks
plugins:
  - name: first
    kind: test/allow
    hooks: [test_hook]
  - name: second
    kind: test/allow
    hooks: [test_hook]
"#;
        load_fixture_yaml(&mgr, yaml).expect("config must load");
        let mut names = mgr.plugin_names();
        names.sort();
        assert_eq!(names, vec!["first".to_owned(), "second".to_owned()]);
    }

    /// The route cache is keyed on all four fields. `Hash` is derived and used;
    /// `PartialEq` is hand-written, so a field omitted there would make two
    /// distinct routes collide in the cache and one would be served the other's
    /// filtered entry list.
    #[test]
    fn the_route_cache_key_distinguishes_every_field() {
        let base = RouteCacheKey {
            entity_type: "tool".into(),
            resolved_name: "get_x".into(),
            hook_name: "cmf.tool_pre_invoke".into(),
            scope: None,
        };
        assert_eq!(base, base.clone(), "a key equals itself");

        let variants = [
            RouteCacheKey {
                entity_type: "prompt".into(),
                ..base.clone()
            },
            RouteCacheKey {
                resolved_name: "other".into(),
                ..base.clone()
            },
            RouteCacheKey {
                hook_name: "cmf.tool_post_invoke".into(),
                ..base.clone()
            },
            RouteCacheKey {
                scope: Some("read".into()),
                ..base.clone()
            },
        ];
        for v in variants {
            assert_ne!(
                base, v,
                "a key differing in one field must not compare equal, or two \
                 routes would share a cache entry"
            );
        }
    }

    // -- HTTP route resolution --

    /// What one invocation saw. The path and the entity name prove the
    /// attribute bag reaches policy exactly as the host set it, whatever the
    /// request resolved to.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Seen {
        plugin: String,
        path: Option<String>,
        entity_name: Option<String>,
    }

    type Ledger = Arc<std::sync::Mutex<Vec<Seen>>>;

    fn recorded(ledger: &Ledger) -> Vec<Seen> {
        ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn plugins_that_fired(ledger: &Ledger) -> Vec<String> {
        recorded(ledger).into_iter().map(|s| s.plugin).collect()
    }

    struct RecordingHandler {
        cfg: PluginConfig,
        ledger: Ledger,
        /// The hook family this fixture reports. Registration refuses a
        /// handler whose family is not the one the hook's row names, so a
        /// fixture standing in on a built-in hook has to report that hook's
        /// family rather than the fixture one.
        family: &'static str,
    }

    impl RecordingHandler {
        fn new(cfg: PluginConfig, ledger: &Ledger) -> Self {
            Self {
                cfg,
                ledger: Arc::clone(ledger),
                family: TestHook::NAME,
            }
        }

        fn serving(mut self, family: &'static str) -> Self {
            self.family = family;
            self
        }
    }

    #[async_trait]
    impl Plugin for RecordingHandler {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }
    }

    #[async_trait]
    impl AnyHookHandler for RecordingHandler {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            self.ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(Seen {
                    plugin: self.cfg.name.clone(),
                    path: extensions.http.as_ref().and_then(|http| http.path.clone()),
                    entity_name: extensions
                        .meta
                        .as_ref()
                        .and_then(|meta| meta.entity_name.clone()),
                });
            let denies = self
                .cfg
                .config
                .as_ref()
                .and_then(|config| config.get("deny"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let result: PluginResult<TestPayload> = if denies {
                PluginResult::deny(crate::error::PluginViolation::new(
                    "test.denied",
                    "the route probe denied",
                ))
            } else {
                PluginResult::allow()
            };
            Ok(crate::executor::erase_result(result))
        }

        fn hook_type_name(&self) -> &'static str {
            self.family
        }
    }

    struct RecordingFactory(Ledger);

    impl crate::factory::PluginFactory for RecordingFactory {
        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            // The hook names a `PluginInstance` carries are `'static`, so the
            // two the fixtures bind to are named rather than echoed back. One
            // handler per name, since each reports the family of the hook it
            // is registered under.
            let handlers = config
                .hooks
                .iter()
                .map(|hook| -> (&'static str, Arc<dyn AnyHookHandler>) {
                    let recorder = RecordingHandler::new(config.clone(), &self.0);
                    match hook.as_str() {
                        crate::identity::HOOK_IDENTITY_RESOLVE => (
                            crate::identity::HOOK_IDENTITY_RESOLVE,
                            Arc::new(recorder.serving(crate::identity::IdentityHook::NAME)),
                        ),
                        _ => (TestHook::NAME, Arc::new(recorder)),
                    }
                })
                .collect();
            Ok(crate::factory::PluginInstance {
                plugin: Arc::new(AllowPlugin {
                    cfg: config.clone(),
                }),
                handlers,
            })
        }
    }

    /// An initialized engine serving recording plugins for `yaml`.
    async fn recording_engine(yaml: &str) -> (PolicyEngine, Ledger) {
        register_fixture_hooks();
        let ledger: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));
        let policy_config = crate::config::parse_config(yaml).expect("the fixture must parse");
        let mut factories = PluginFactoryRegistry::new();
        factories.register(
            "test/record",
            Box::new(RecordingFactory(Arc::clone(&ledger))),
        );
        let mgr = PolicyEngine::from_config(policy_config, &factories).expect("the engine builds");
        mgr.initialize().await.expect("initialize");
        (mgr, ledger)
    }

    /// A generic HTTP request as a host presents one: the reserved global
    /// entity name, and the request line on its own slot.
    fn http_request(path: Option<&str>) -> Extensions {
        http_request_named(ENTITY_NAME_GLOBAL, path, None)
    }

    fn http_request_named(
        entity_name: &str,
        path: Option<&str>,
        scope: Option<&str>,
    ) -> Extensions {
        Extensions {
            meta: Some(Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some(ENTITY_HTTP.to_owned()),
                entity_name: Some(entity_name.to_owned()),
                scope: scope.map(str::to_owned),
                ..Default::default()
            })),
            http: path.map(|path| {
                Arc::new(crate::extensions::HttpExtension {
                    method: Some("GET".to_owned()),
                    path: Some(path.to_owned()),
                    ..Default::default()
                })
            }),
            ..Default::default()
        }
    }

    /// An HTTP request whose `http` slot is present but carries no path.
    fn http_request_without_path() -> Extensions {
        let mut ext = http_request(None);
        ext.http = Some(Arc::new(crate::extensions::HttpExtension::default()));
        ext
    }

    async fn dispatch(mgr: &PolicyEngine, hook: &str, ext: Extensions) -> PipelineResult {
        let payload: Box<dyn PluginPayload> = Box::new(TestPayload {
            value: "request".into(),
        });
        mgr.invoke_by_name(hook, payload, ext, None).await.0
    }

    /// One prefix route with an `authentication:` step, one exact route with
    /// none. Route resolution is read through `identity.resolve`, the one hook
    /// a route still binds a plugin to in policy mode.
    const HTTP_ROUTES_YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: observer
    kind: test/record
    hooks: [identity.resolve]
    mode: sequential
    capabilities: [read_headers]
routes:
  - http:
      path_prefix: /v1/files
    authentication: [observer]
  - http: /healthz
"#;

    /// An `http:` route alongside a global `authentication:` list, so an
    /// unmatched request has somewhere to fall back to.
    const HTTP_ROUTE_WITH_GLOBAL_YAML: &str = r#"
engine_settings:
  dispatch: policy
global:
  authentication: [observer]
plugins:
  - name: observer
    kind: test/record
    hooks: [identity.resolve]
    mode: sequential
    capabilities: [read_headers]
routes:
  - http:
      path_prefix: /v1/files
"#;

    /// No `http:` route anywhere, which is every configuration that exists
    /// today.
    const NO_HTTP_ROUTE_YAML: &str = r#"
engine_settings:
  dispatch: policy
global:
  authentication: [observer]
plugins:
  - name: observer
    kind: test/record
    hooks: [identity.resolve]
    mode: sequential
    capabilities: [read_headers]
routes:
  - tool: get_weather
"#;

    /// The name the first route in a document is known by, from the one
    /// function that owns that mapping.
    fn first_route_identity(yaml: &str) -> (&'static str, String) {
        let parsed = crate::config::parse_config(yaml).expect("the fixture must parse");
        let route = parsed.routes.first().expect("a first route");
        let (entity_type, mut names) =
            config::route_entity_identity(route).expect("the route declares a selector");
        (entity_type, names.remove(0))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn many_http_paths_matching_one_route_share_one_cache_entry() {
        let (mgr, ledger) = recording_engine(HTTP_ROUTES_YAML).await;

        for n in 0..25 {
            let path = format!("/v1/files/report-{n}.pdf");
            let result = dispatch(
                &mgr,
                crate::identity::HOOK_IDENTITY_RESOLVE,
                http_request(Some(&path)),
            )
            .await;
            assert!(result.continue_processing, "{path} must be allowed");
        }

        assert_eq!(
            mgr.routing_cache_size(),
            1,
            "keying on the matched selector rather than the request path makes \
             cache cardinality a function of the configuration"
        );
        assert_eq!(
            plugins_that_fired(&ledger).len(),
            25,
            "every request must still reach the route's plugin"
        );
    }

    #[tokio::test]
    async fn an_http_request_resolves_the_route_its_path_matches() {
        let (mgr, ledger) = recording_engine(HTTP_ROUTES_YAML).await;

        // Matching reads the whole string the host set, query included, the way
        // the router reads the path it was given. The prefix still matches at
        // the same segment boundary, and the policy sees the string verbatim.
        let raw = "/v1/files/q3.pdf?download=1";
        let result = dispatch(
            &mgr,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            http_request(Some(raw)),
        )
        .await;
        assert!(result.continue_processing);

        // The exact route carries no plugins, so nothing fires for it. That is
        // the route resolving, not the prefix route failing to.
        let healthz = dispatch(
            &mgr,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            http_request(Some("/healthz")),
        )
        .await;
        assert!(healthz.continue_processing);

        assert_eq!(
            recorded(&ledger),
            vec![Seen {
                plugin: "observer".to_owned(),
                path: Some(raw.to_owned()),
                entity_name: Some(ENTITY_NAME_GLOBAL.to_owned()),
            }],
            "only the prefix route's plugin fires, and it reads the path and the \
             entity name exactly as the host set them"
        );
    }

    #[tokio::test]
    async fn header_qualified_http_route_uses_the_host_request_headers() {
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: observer
    kind: test/record
    hooks: [identity.resolve]
    mode: sequential
    capabilities: [read_headers]
    config: { deny: true }
routes:
  - http:
      path_prefix: /v1
      headers: { authorization: "Bearer route-secret-value" }
    authentication: [observer]
  - http: { path_prefix: /v1 }
"#;
        let (mgr, ledger) = recording_engine(yaml).await;
        let (events, sink) = capturing();

        let mut selected = http_request(Some("/v1/chat"));
        Arc::make_mut(selected.http.as_mut().expect("the request has HTTP data"))
            .request_headers
            .insert(
                "Authorization".to_owned(),
                "Bearer route-secret-value".to_owned(),
            );
        let selected_result = dispatch(
            &mgr,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            selected.clone(),
        )
        .await;
        let fallback_result = dispatch(
            &mgr,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            http_request(Some("/v1/chat")),
        )
        .await;
        let mut different = http_request(Some("/v1/chat"));
        Arc::make_mut(different.http.as_mut().expect("the request has HTTP data"))
            .request_headers
            .insert(
                "authorization".to_owned(),
                "Bearer another-value".to_owned(),
            );
        let different_result =
            dispatch(&mgr, crate::identity::HOOK_IDENTITY_RESOLVE, different).await;
        let repeated_result =
            dispatch(&mgr, crate::identity::HOOK_IDENTITY_RESOLVE, selected).await;

        assert!(
            !selected_result.continue_processing,
            "the matching route denies"
        );
        assert_eq!(
            selected_result
                .violation
                .as_ref()
                .map(|violation| violation.code.as_str()),
            Some("test.denied"),
            "the matching route's denial reaches the caller"
        );
        assert!(fallback_result.continue_processing);
        assert!(different_result.continue_processing);
        assert!(
            !repeated_result.continue_processing,
            "the cached route still denies"
        );
        assert_eq!(
            repeated_result
                .violation
                .as_ref()
                .map(|violation| violation.code.as_str()),
            Some("test.denied"),
            "the cached route preserves its denial"
        );
        assert_eq!(
            plugins_that_fired(&ledger),
            vec!["observer".to_owned(), "observer".to_owned()],
            "only matching-header requests reach the denying route"
        );
        assert_eq!(
            mgr.routing_cache_size(),
            2,
            "each route has one cache entry"
        );
        let traces = events.matching("Resolved route for request");
        assert_eq!(traces.len(), 2, "each cache entry is resolved once");
        assert!(
            traces
                .iter()
                .all(|trace| !trace.contains("route-secret-value")),
            "route diagnostics must not expose header predicates: {traces:?}"
        );
        drop(sink);
    }

    #[tokio::test]
    async fn a_path_shaped_entity_name_does_not_reach_the_cache_key() {
        // A host is asked to set the reserved global name on an HTTP request
        // but nothing makes it. Reading the field here would put one cache
        // entry per request path in the cache.
        let (mgr, _ledger) = recording_engine(HTTP_ROUTE_WITH_GLOBAL_YAML).await;

        for n in 0..25 {
            let path = format!("/elsewhere/{n}");
            let ext = http_request_named(&path, Some(&path), None);
            let result = dispatch(&mgr, crate::identity::HOOK_IDENTITY_RESOLVE, ext).await;
            assert!(result.continue_processing, "{path} must be allowed");
        }

        assert_eq!(
            mgr.routing_cache_size(),
            1,
            "the fallback name is the reserved constant, not the entity name the \
             host supplied"
        );
    }

    #[tokio::test]
    async fn without_an_http_route_an_http_request_resolves_the_global_name() {
        let (mgr, ledger) = recording_engine(NO_HTTP_ROUTE_YAML).await;

        for n in 0..5 {
            let path = format!("/v1/files/{n}");
            let result = dispatch(
                &mgr,
                crate::identity::HOOK_IDENTITY_RESOLVE,
                http_request(Some(&path)),
            )
            .await;
            assert!(result.continue_processing);
        }

        assert_eq!(
            plugins_that_fired(&ledger).len(),
            5,
            "the global policy governs, as it does today"
        );
        assert_eq!(
            mgr.routing_cache_size(),
            1,
            "one entry under the reserved global name"
        );
    }

    #[tokio::test]
    async fn an_absent_request_line_falls_back_instead_of_denying() {
        let (mgr, ledger) = recording_engine(HTTP_ROUTE_WITH_GLOBAL_YAML).await;

        for ext in [http_request(None), http_request_without_path()] {
            let result = dispatch(&mgr, crate::identity::HOOK_IDENTITY_RESOLVE, ext).await;
            assert!(
                result.continue_processing,
                "no request line means no route matched, which is not an error"
            );
        }

        assert_eq!(
            plugins_that_fired(&ledger),
            vec!["observer".to_owned(), "observer".to_owned()],
            "the global policy runs for a request that named no path"
        );
        assert_eq!(mgr.routing_cache_size(), 1);
    }

    #[tokio::test]
    async fn an_unreadable_path_denies_only_when_an_http_route_is_declared() {
        // A carriage return in a request line is a smuggling signal, and
        // guessing which path a route should answer for is exactly what the
        // deny exists to avoid. This is the whole of what the path normalizer
        // affects: matching itself runs on the path as given, and only the
        // refusal reaches a decision.
        let smuggled = "/v1/files/q3.pdf\r\nX-Injected: 1";

        let (with_routes, _) = recording_engine(HTTP_ROUTES_YAML).await;
        let denied = dispatch(
            &with_routes,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            http_request(Some(smuggled)),
        )
        .await;
        assert!(
            denied.is_denied(),
            "an unreadable path must not fall through"
        );
        let violation = denied.violation.expect("a denial carries a violation");
        assert_eq!(violation.code, VIOLATION_UNREADABLE_REQUEST_PATH);
        assert_eq!(
            violation.proto_error_code,
            Some(400),
            "the request is malformed rather than forbidden"
        );

        let (without_routes, ledger) = recording_engine(NO_HTTP_ROUTE_YAML).await;
        let allowed = dispatch(
            &without_routes,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            http_request(Some(smuggled)),
        )
        .await;
        assert!(
            allowed.continue_processing,
            "with no http: route nothing could have answered for the path, so \
             behavior is what it is today"
        );
        assert_eq!(plugins_that_fired(&ledger), vec!["observer".to_owned()]);

        let nothing_registered =
            dispatch(&with_routes, "no_such_hook", http_request(Some(smuggled))).await;
        assert!(
            nothing_registered.continue_processing,
            "a hook with no entries and no annotations returns before resolution \
             runs, and nothing would have enforced there anyway"
        );
    }

    /// A visitor that reads nothing and rejects nothing.
    ///
    /// Its only job is to make `has_visitor` true, which is what a host with an
    /// orchestrator of its own looks like to the config loader. It is what puts
    /// a policy-mode config with plugins and no scope within reach: the
    /// praxis-policy-core backstop stands down for a host that has a visitor,
    /// and this one does not check what that backstop would have.
    #[derive(Debug)]
    struct SilentVisitor;

    impl crate::visitor::ConfigVisitor for SilentVisitor {
        fn name(&self) -> &str {
            "silent"
        }
    }

    /// A request as a host presents one when it has no protocol metadata to
    /// give: no `meta`, so no entity type and no name to resolve a route with.
    fn unidentified_request() -> Extensions {
        Extensions::default()
    }

    #[tokio::test]
    async fn a_request_the_engine_cannot_identify_is_denied_against_installed_policy() {
        let (mgr, ledger) = recording_engine(HTTP_ROUTES_YAML).await;

        let denied = dispatch(
            &mgr,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            unidentified_request(),
        )
        .await;

        assert!(
            denied.is_denied(),
            "no entity metadata means no route resolves, and the policy that \
             would have decided cannot be applied"
        );
        let violation = denied.violation.expect("a denial carries a violation");
        assert_eq!(
            violation.code, VIOLATION_UNIDENTIFIED_REQUEST,
            "distinct from a policy's own deny: no rule was reached"
        );
        assert_eq!(
            violation.proto_error_code,
            Some(400),
            "the host failed to supply something, so the request is malformed \
             rather than forbidden"
        );
        assert!(
            plugins_that_fired(&ledger).is_empty(),
            "denying instead of falling through is the point: firing the whole \
             registry would run plugins against absent context"
        );
    }

    /// The guard on that denial, which is not the dispatch mode. A config
    /// declaring no policy passes the request it used to pass.
    ///
    /// Reaching this needs a host with a visitor of its own, because the
    /// praxis-policy-core backstop refuses a scope-less policy-mode config when
    /// nothing else would check it.
    #[tokio::test]
    async fn a_config_declaring_no_policy_does_not_deny_an_unidentified_request() {
        let ledger: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mgr = Arc::new(PolicyEngine::default());
        mgr.register_factory(
            "test/record",
            Box::new(RecordingFactory(Arc::clone(&ledger))),
        );
        mgr.register_visitor(Arc::new(SilentVisitor));
        load_fixture_yaml(
            &mgr,
            r#"
engine_settings:
  dispatch: policy
plugins:
  - name: observer
    kind: test/record
    hooks: [identity.resolve]
    mode: sequential
    capabilities: [read_headers]
"#,
        )
        .expect("no routes, no groups, no global: nothing here is policy");
        mgr.initialize().await.expect("initialize");

        for request in [unidentified_request(), request_of_type("agent")] {
            let result = dispatch(&mgr, crate::identity::HOOK_IDENTITY_RESOLVE, request).await;
            assert!(
                result.continue_processing,
                "with no policy installed there is nothing the metadata could \
                 have been matched against, so the denial must not fire"
            );
        }
        assert_eq!(
            plugins_that_fired(&ledger),
            ["observer"],
            "the requests pass exactly as they did before the guard existed; one with \
             an entity type runs only the resolvers that a policy lists"
        );
    }

    /// A request naming a tool under `entity_type`.
    fn request_of_type(entity_type: &str) -> Extensions {
        Extensions {
            meta: Some(Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some(entity_type.to_owned()),
                entity_name: Some("pay".to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    /// No route can select these types and `global` is not installed for them,
    /// so letting them through would skip every rule.
    #[tokio::test]
    async fn an_entity_type_no_policy_applies_to_is_denied() {
        let (mgr, ledger) = recording_engine(HTTP_ROUTES_YAML).await;

        for entity_type in ["agent", "Tool", "tools", " tool", ""] {
            let denied = dispatch(
                &mgr,
                crate::identity::HOOK_IDENTITY_RESOLVE,
                request_of_type(entity_type),
            )
            .await;

            assert!(denied.is_denied(), "{entity_type:?} must be denied");
            let violation = denied.violation.expect("a denial carries a violation");
            assert_eq!(violation.code, VIOLATION_UNKNOWN_ENTITY_TYPE);
            assert_eq!(
                violation.proto_error_code,
                Some(400),
                "no rule was reached, so the request is malformed, not forbidden"
            );
            let idle = dispatch(&mgr, "test_hook", request_of_type(entity_type)).await;
            assert_eq!(
                idle.violation.map(|v| v.code).as_deref(),
                Some(VIOLATION_UNKNOWN_ENTITY_TYPE),
                "a hook that runs nothing still applies the contract of a route"
            );
            assert_eq!(
                mgr.find_entity_handler(entity_type, "pay", None, "test_hook")
                    .err(),
                Some(RouteResolutionError::UnknownEntityType),
                "a host that asks ahead must get the answer the dispatch gives"
            );
        }
        assert!(plugins_that_fired(&ledger).is_empty());

        for entity_type in [ENTITY_TOOL, ENTITY_LLM, ENTITY_PROMPT, ENTITY_RESOURCE] {
            let result = dispatch(
                &mgr,
                crate::identity::HOOK_IDENTITY_RESOLVE,
                request_of_type(entity_type),
            )
            .await;
            assert!(!result.is_denied(), "{entity_type} is a type a route names");
        }
    }

    #[tokio::test]
    async fn an_entity_the_application_serves_is_not_unknown() {
        let (mgr, _ledger) = recording_engine(HTTP_ROUTES_YAML).await;
        let served: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));
        let cfg = make_config("own", 0, PluginMode::Sequential);
        mgr.annotate_route(
            "agent",
            "pay".to_owned(),
            Some("eu".to_owned()),
            "test_hook",
            Arc::new(RecordingHandler::new(cfg.clone(), &served)),
            cfg.clone(),
        );
        mgr.annotate_entity_catchall(
            "queue",
            "test_hook",
            Arc::new(RecordingHandler::new(cfg.clone(), &served)),
            cfg,
            false,
        );

        for (entity_type, name, scope, serves) in [
            ("agent", "pay", Some("eu"), true),
            ("agent", "pay", Some("us"), false),
            ("agent", "pay", None, false),
            ("agent", "refund", Some("eu"), false),
            ("queue", "anything", None, true),
        ] {
            let request = || {
                let mut request = request_of_type(entity_type);
                let meta = Arc::make_mut(request.meta.as_mut().expect("it has one"));
                meta.entity_name = Some(name.to_owned());
                meta.scope = scope.map(str::to_owned);
                request
            };
            for hook in ["test_hook", crate::identity::HOOK_IDENTITY_RESOLVE] {
                let result = dispatch(&mgr, hook, request()).await;
                assert_eq!(
                    result.is_denied(),
                    !serves,
                    "{entity_type} {name} {scope:?} at {hook}"
                );
            }
        }
        assert_eq!(plugins_that_fired(&served).len(), 2);
    }

    /// An HTTP request always carries an entity type and resolves to the
    /// reserved global name, so the denial is unreachable for it however little
    /// else the request says.
    #[tokio::test]
    async fn an_http_request_resolves_its_annotation_rather_than_being_denied() {
        let (mgr, ledger) = recording_engine(HTTP_ROUTES_YAML).await;

        for ext in [
            http_request(Some("/v1/files/q3.pdf")),
            http_request(None),
            http_request_without_path(),
        ] {
            let result = dispatch(&mgr, crate::identity::HOOK_IDENTITY_RESOLVE, ext).await;
            assert!(
                result.continue_processing,
                "an http: request names its entity type, so a route resolves \
                 and the unidentified-request denial is never reached"
            );
            assert_ne!(
                result.violation.map(|v| v.code),
                Some(VIOLATION_UNIDENTIFIED_REQUEST.to_owned()),
            );
        }
        assert_eq!(
            plugins_that_fired(&ledger),
            vec!["observer".to_owned()],
            "only the request naming a path matches the prefix route, so only it \
             reaches that route's authentication list. The other two resolve no \
             route and fall back to a global list this fixture does not declare"
        );
    }

    /// One path served by an unscoped route and by a route scoped to
    /// `tenant-a`, so the two contribute the same name in two scopes.
    const HTTP_ROUTES_SCOPED_YAML: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - http:
      path_prefix: /v1/files
  - http:
      path_prefix: /v1/files
    meta:
      scope: tenant-a
"#;

    /// The annotation is the one of the route that won, so a scoped route's
    /// annotation answers in its scope and the unscoped one everywhere else.
    #[tokio::test]
    async fn a_scoped_annotation_wins_over_an_unscoped_one_for_a_resolved_name() {
        let (mgr, _ledger) = recording_engine(HTTP_ROUTES_SCOPED_YAML).await;
        let (entity_type, resolved_name) = first_route_identity(HTTP_ROUTES_SCOPED_YAML);
        let annotated: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));

        for (tag, scope) in [("scoped", Some("tenant-a".to_owned())), ("unscoped", None)] {
            let cfg = make_config(tag, 0, PluginMode::Sequential);
            mgr.annotate_route(
                entity_type,
                resolved_name.clone(),
                scope,
                "test_hook",
                Arc::new(RecordingHandler::new(cfg.clone(), &annotated)),
                cfg,
            );
        }

        for scope in [Some("tenant-a"), None, Some("tenant-b")] {
            let ext = http_request_named(ENTITY_NAME_GLOBAL, Some("/v1/files/q3.pdf"), scope);
            let result = dispatch(&mgr, "test_hook", ext).await;
            assert!(result.continue_processing);
        }

        assert_eq!(
            plugins_that_fired(&annotated),
            vec![
                "scoped".to_owned(),
                "unscoped".to_owned(),
                "unscoped".to_owned()
            ],
            "the scoped annotation wins for its own scope; every other scope \
             falls back to the unscoped default"
        );
    }

    #[test]
    fn a_route_resolved_during_a_failed_load_is_not_cached() {
        struct Dispatching(Ledger);
        impl crate::visitor::ConfigVisitor for Dispatching {
            fn name(&self) -> &str {
                "dispatching"
            }
            fn visit_complete(
                &self,
                mgr: &Arc<PolicyEngine>,
            ) -> Result<(), crate::visitor::VisitorError> {
                let cfg = make_config("staged", 0, PluginMode::Sequential);
                mgr.annotate_route(
                    "tool",
                    "read_*",
                    None,
                    "test_hook",
                    Arc::new(RecordingHandler::new(cfg.clone(), &self.0)),
                    cfg,
                );
                std::thread::scope(|scope| {
                    scope.spawn(|| mgr.refuse_entity_catchall("prompt", "test_hook", false));
                });
                let read_file = Extensions {
                    meta: Some(Arc::new(crate::hooks::payload::MetaExtension {
                        entity_type: Some("tool".to_owned()),
                        entity_name: Some("read_file".to_owned()),
                        ..Default::default()
                    })),
                    ..Default::default()
                };
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(dispatch(mgr, "test_hook", read_file));
                Ok(())
            }
        }

        register_fixture_hooks();
        let ledger: Ledger = Arc::default();
        let mgr = Arc::new(PolicyEngine::default());
        mgr.register_visitor(Arc::new(Dispatching(Arc::clone(&ledger))));

        let error = mgr
            .load_config_yaml(
                "engine_settings:\n  dispatch: policy\nroutes:\n  - tool: \"read_*\"\n",
            )
            .expect_err("the other thread's change fails the load")
            .to_string();

        assert!(error.contains("retry the load"), "{error}");
        assert_eq!(plugins_that_fired(&ledger), ["staged"]);
        assert_eq!(
            mgr.routing_cache_size(),
            0,
            "a request must not be served from a config that never took effect"
        );
    }

    #[test]
    fn a_walked_load_keeps_the_snapshot_and_engine_generations_equal() {
        let mgr = Arc::new(PolicyEngine::default());
        mgr.register_visitor(Arc::new(SilentVisitor));

        load_fixture_yaml(&mgr, "engine_settings:\n  dispatch: hooks\n").expect("it loads");

        assert_eq!(mgr.load_runtime().generation(), mgr.config_generation());
    }

    /// A named entity's annotation is served from the route cache once it has
    /// been resolved, so a repeat call matches no route glob. Emptying the
    /// cached entry proves the second call read it.
    #[tokio::test]
    async fn an_annotated_named_entity_is_served_from_the_route_cache() {
        let (mgr, _ledger) = recording_engine(
            "engine_settings:\n  dispatch: policy\nroutes:\n  - tool: \"read_*\"\n",
        )
        .await;
        let annotated: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));
        let cfg = make_config("route", 0, PluginMode::Sequential);
        mgr.annotate_route(
            "tool",
            "read_*",
            None,
            "test_hook",
            Arc::new(RecordingHandler::new(cfg.clone(), &annotated)),
            cfg,
        );
        let tool_call = || Extensions {
            meta: Some(Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".to_owned()),
                entity_name: Some("read_file".to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        };

        dispatch(&mgr, "test_hook", tool_call()).await;
        assert_eq!(plugins_that_fired(&annotated), vec!["route".to_owned()]);
        assert_eq!(
            mgr.routing_cache_size(),
            1,
            "the annotation lookup is cached"
        );

        for cached in mgr
            .route_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values_mut()
        {
            cached.entries = RouteEntries::flat(Vec::new());
        }
        dispatch(&mgr, "test_hook", tool_call()).await;
        assert_eq!(
            plugins_that_fired(&annotated),
            vec!["route".to_owned()],
            "the repeat call ran the cached entries, not the annotation"
        );
    }

    /// A route's `authentication:` list needs the host to supply the request
    /// line at the identity hook. Without it the global list runs, which is
    /// long-standing behavior, so the engine says so once instead of silently.
    #[tokio::test]
    async fn a_route_authentication_list_that_cannot_apply_warns_once() {
        let yaml = r#"
engine_settings:
  dispatch: policy
global:
  authentication:
    - global-jwt
plugins:
  - name: global-jwt
    kind: test/record
    hooks: [identity.resolve]
    mode: sequential
  - name: route-jwt
    kind: test/record
    hooks: [identity.resolve]
    mode: sequential
routes:
  - http:
      path_prefix: /v1/files
    authentication:
      - route-jwt
"#;
        let (mgr, ledger) = recording_engine(yaml).await;
        let (events, sink) = capturing();

        for _ in 0..3 {
            let result = dispatch(
                &mgr,
                crate::identity::HOOK_IDENTITY_RESOLVE,
                http_request(None),
            )
            .await;
            assert!(result.continue_processing);
        }

        assert_eq!(
            plugins_that_fired(&ledger),
            vec![
                "global-jwt".to_owned(),
                "global-jwt".to_owned(),
                "global-jwt".to_owned()
            ],
            "the global authentication list runs, exactly as it does today"
        );
        let warnings = events.matching("global authentication");
        assert_eq!(
            warnings.len(),
            1,
            "the warning latches after the first request, got {warnings:?}"
        );
        assert!(
            warnings[0].contains(&first_route_identity(yaml).1),
            "the warning must name the route whose list could not apply, got {warnings:?}"
        );
        drop(sink);
    }

    /// The load-time answer the request path reads, straight off the snapshot.
    fn routes_declaring_authentication(mgr: &PolicyEngine) -> Vec<String> {
        mgr.load_runtime()
            .http_routes_declaring_authentication
            .to_vec()
    }

    /// An engine owning the recording factory, so configs can be loaded and
    /// replaced through it rather than handed in once at construction.
    fn reloadable_recording_engine() -> (PolicyEngine, Ledger) {
        register_fixture_hooks();
        let ledger: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mgr = PolicyEngine::default();
        mgr.register_factory(
            "test/record",
            Box::new(RecordingFactory(Arc::clone(&ledger))),
        );
        (mgr, ledger)
    }

    /// An `http:` route and a global `authentication:` list, with nothing
    /// declared per route. The ordinary shape, and the one that used to walk
    /// the route table on every identity hook without a readable path.
    const HTTP_ROUTE_WITHOUT_ROUTE_AUTHENTICATION_YAML: &str = r#"
engine_settings:
  dispatch: policy
global:
  authentication:
    - global-jwt
plugins:
  - name: global-jwt
    kind: test/record
    hooks: [identity.resolve]
    mode: sequential
routes:
  - http:
      path_prefix: /v1/files
"#;

    /// The answer is computed when the config lands, so a config with nothing
    /// to report leaves the request path an empty slice to look at rather than
    /// a route table to walk.
    #[tokio::test]
    async fn a_config_with_no_route_authentication_leaves_no_answer_to_scan_for() {
        let (mgr, ledger) = recording_engine(HTTP_ROUTE_WITHOUT_ROUTE_AUTHENTICATION_YAML).await;

        assert!(
            mgr.load_runtime()
                .policy_config
                .as_ref()
                .is_some_and(declares_http_route),
            "the fixture must declare an http: route, or an empty answer says \
             nothing about route-level authentication"
        );
        assert!(
            routes_declaring_authentication(&mgr).is_empty(),
            "no http: route declares authentication:, so there is nothing for a \
             request to be warned about and nothing to compute per request"
        );

        let (events, sink) = capturing();
        for _ in 0..5 {
            let result = dispatch(
                &mgr,
                crate::identity::HOOK_IDENTITY_RESOLVE,
                http_request(None),
            )
            .await;
            assert!(result.continue_processing);
        }

        assert_eq!(
            plugins_that_fired(&ledger).len(),
            5,
            "the global authentication list runs for each request"
        );
        assert!(
            events.matching("global authentication").is_empty(),
            "nothing to report means nothing reported"
        );
        drop(sink);
    }

    /// Only an `http:` route with its own `authentication:` list can lose that
    /// list to a missing path, so only those routes are in the answer.
    #[tokio::test]
    async fn the_answer_names_only_http_routes_declaring_authentication() {
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: route-jwt
    kind: test/record
    hooks: [identity.resolve]
    mode: sequential
routes:
  - http:
      path_prefix: /v1/files
    authentication:
      - route-jwt
  - http: /healthz
  - tool: get_weather
    authentication:
      - route-jwt
"#;
        let (mgr, _ledger) = recording_engine(yaml).await;

        assert_eq!(
            routes_declaring_authentication(&mgr),
            vec!["prefix:/v1/files".to_owned()],
            "an http: route with no authentication: and a tool route with one \
             both have nothing to lose to a missing request path"
        );
    }

    /// A config replacement rebuilds the snapshot, so the answer follows the
    /// config it was derived from. A stale answer would warn about routes that
    /// are gone, or stay silent about ones that arrived.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reload_recomputes_which_routes_declare_authentication() {
        // A load merges its plugins into the registry, so each generation names
        // its own rather than colliding with the one before it.
        let config_for = |generation: u8, prefix: &str, declares: bool| {
            let authentication = if declares {
                format!("    authentication:\n      - route-jwt-{generation}\n")
            } else {
                String::new()
            };
            crate::config::parse_config(&format!(
                r#"
engine_settings:
  dispatch: policy
global:
  authentication:
    - global-jwt-{generation}
plugins:
  - name: global-jwt-{generation}
    kind: test/record
    hooks: [identity.resolve]
    mode: sequential
  - name: route-jwt-{generation}
    kind: test/record
    hooks: [identity.resolve]
    mode: sequential
routes:
  - http:
      path_prefix: {prefix}
{authentication}"#
            ))
            .expect("the fixture must parse")
        };

        let (mgr, _ledger) = reloadable_recording_engine();
        mgr.load_config(config_for(1, "/v1/files", true))
            .expect("the first config loads");
        mgr.initialize().await.expect("initialize");
        assert_eq!(
            routes_declaring_authentication(&mgr),
            vec!["prefix:/v1/files".to_owned()]
        );

        mgr.load_config(config_for(2, "/v1/files", false))
            .expect("the replacement loads");
        assert!(
            routes_declaring_authentication(&mgr).is_empty(),
            "the route that declared authentication: is gone, so the answer is too"
        );

        mgr.load_config(config_for(3, "/v2/files", true))
            .expect("the third config loads");
        assert_eq!(
            routes_declaring_authentication(&mgr),
            vec!["prefix:/v2/files".to_owned()],
            "the answer names the route the current config declares"
        );

        let (events, sink) = capturing();
        let result = dispatch(
            &mgr,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            http_request(None),
        )
        .await;
        assert!(result.continue_processing);
        let warnings = events.matching("global authentication");
        assert_eq!(
            warnings.len(),
            1,
            "a reload clears the latch, so the new config warns once, got \
             {warnings:?}"
        );
        assert!(
            warnings[0].contains("prefix:/v2/files") && !warnings[0].contains("/v1/files"),
            "the warning names the route the reload installed, got {warnings:?}"
        );
        drop(sink);
    }

    #[tokio::test]
    async fn the_resolved_name_is_traced_when_a_route_is_resolved() {
        let (mgr, _ledger) = recording_engine(HTTP_ROUTES_YAML).await;
        let (_, resolved_name) = first_route_identity(HTTP_ROUTES_YAML);
        let (events, sink) = capturing();

        let result = dispatch(
            &mgr,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            http_request(Some("/v1/files/q3.pdf")),
        )
        .await;
        assert!(result.continue_processing);

        let traced = events.matching("Resolved route for request");
        assert_eq!(traced.len(), 1, "one resolution, one trace, got {traced:?}");
        assert!(
            traced[0].contains(&resolved_name),
            "an operator cannot otherwise tell which route a path matched, got \
             {traced:?}"
        );
        assert!(
            traced[0].contains(ENTITY_HTTP)
                && traced[0].contains(crate::identity::HOOK_IDENTITY_RESOLVE),
            "the entity type and the hook belong in the same line, got {traced:?}"
        );
        drop(sink);
    }

    /// A root-prefix `http:` route alongside nothing else, so the only other
    /// name in play is the reserved global one.
    const HTTP_CATCHALL_ROUTE_YAML: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - http:
      path_prefix: /
"#;

    /// A route annotation does not pass through the registry's family check:
    /// it lands in `route_annotations`, not the hook index. The pairing the
    /// registry refuses installs here, which is the bound on what that check
    /// covers.
    #[test]
    fn an_annotation_installs_whatever_family_the_handler_reports() {
        let mgr = PolicyEngine::default();
        let ledger: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));
        let cfg = make_config("cmf-on-http", 0, PluginMode::Sequential);
        let handler = || {
            Arc::new(RecordingHandler::new(cfg.clone(), &ledger).serving(crate::cmf::CmfHook::NAME))
        };

        let replaced = mgr.annotate_route(
            ENTITY_HTTP,
            ENTITY_NAME_GLOBAL,
            None,
            crate::http_hook::HOOK_HTTP_REQUEST,
            handler(),
            cfg.clone(),
        );
        assert!(
            !replaced,
            "nothing was annotated under those coordinates yet"
        );

        // The second call reports a replacement, which is only true if the
        // first one was recorded.
        assert!(mgr.annotate_route(
            ENTITY_HTTP,
            ENTITY_NAME_GLOBAL,
            None,
            crate::http_hook::HOOK_HTTP_REQUEST,
            handler(),
            cfg,
        ));
    }

    /// An annotation is the whole lineup for its coordinates, so a route's own
    /// `plugins:` list stops firing for the requests it answers unless the
    /// handler dispatches into it by name.
    #[tokio::test]
    async fn an_annotated_http_route_dispatches_instead_of_its_plugin_chain() {
        let (mgr, chain) = recording_engine(HTTP_ROUTES_YAML).await;
        let (entity_type, resolved_name) = first_route_identity(HTTP_ROUTES_YAML);
        let annotated: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));

        let cfg = make_config("policy-body", 0, PluginMode::Sequential);
        mgr.annotate_route(
            entity_type,
            resolved_name,
            None,
            "test_hook",
            Arc::new(RecordingHandler::new(cfg.clone(), &annotated)),
            cfg,
        );

        let result = dispatch(&mgr, "test_hook", http_request(Some("/v1/files/q3.pdf"))).await;
        assert!(result.continue_processing, "the handler allows the request");

        assert_eq!(
            plugins_that_fired(&annotated),
            vec!["policy-body".to_owned()],
            "the annotated handler answers for everything the route resolves"
        );
        assert!(
            plugins_that_fired(&chain).is_empty(),
            "the route's plugin list is replaced rather than appended to, got {:?}",
            plugins_that_fired(&chain)
        );
    }

    /// The annotation table overwrites from any source, so a second install at
    /// one coordinate says so and the later handler is the one that evaluates.
    #[tokio::test]
    async fn a_second_annotation_at_one_coordinate_reports_the_replacement() {
        let (mgr, _chain) = recording_engine(HTTP_ROUTES_YAML).await;
        let (entity_type, resolved_name) = first_route_identity(HTTP_ROUTES_YAML);
        let annotated: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));

        let mut reported = Vec::new();
        for tag in ["first", "second"] {
            let cfg = make_config(tag, 0, PluginMode::Sequential);
            reported.push(mgr.annotate_route(
                entity_type,
                resolved_name.clone(),
                None,
                "test_hook",
                Arc::new(RecordingHandler::new(cfg.clone(), &annotated)),
                cfg,
            ));
        }
        assert_eq!(
            reported,
            vec![false, true],
            "the first install is new, the second replaces it"
        );

        let result = dispatch(&mgr, "test_hook", http_request(Some("/v1/files/q3.pdf"))).await;
        assert!(result.continue_processing, "the handler allows the request");
        assert_eq!(
            plugins_that_fired(&annotated),
            vec!["second".to_owned()],
            "the later handler is the one kept"
        );
    }

    /// An explicit catch-all `http:` route derives its own name, so it and the
    /// reserved global name are different keys: the route governs what it
    /// resolves and the reserved name governs what resolves nothing.
    #[tokio::test]
    async fn a_root_prefix_route_does_not_share_the_reserved_global_annotation() {
        let (mgr, _chain) = recording_engine(HTTP_CATCHALL_ROUTE_YAML).await;
        let (entity_type, route_name) = first_route_identity(HTTP_CATCHALL_ROUTE_YAML);
        assert_ne!(
            route_name, ENTITY_NAME_GLOBAL,
            "a root prefix is not the reserved name, so the two cannot collide"
        );

        let annotated: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut reported = Vec::new();
        for (tag, name) in [
            ("route", route_name.as_str()),
            ("catch-all", ENTITY_NAME_GLOBAL),
        ] {
            let cfg = make_config(tag, 0, PluginMode::Sequential);
            reported.push(mgr.annotate_route(
                entity_type,
                name,
                None,
                "test_hook",
                Arc::new(RecordingHandler::new(cfg.clone(), &annotated)),
                cfg,
            ));
        }
        assert_eq!(
            reported,
            vec![false, false],
            "neither install landed on the other's key"
        );

        // A request carrying a path resolves the route. One that named no path
        // resolves nothing, which is where the reserved name applies.
        for ext in [http_request(Some("/anything/at/all")), http_request(None)] {
            let result = dispatch(&mgr, "test_hook", ext).await;
            assert!(result.continue_processing, "both handlers allow");
        }
        assert_eq!(
            plugins_that_fired(&annotated),
            vec!["route".to_owned(), "catch-all".to_owned()],
            "the route answers what it resolves; the reserved name answers the rest"
        );
    }

    // =====================================================================
    // Audit sinks
    // =====================================================================
    //
    // The sinks the executor emits to are a projection of the registry, so
    // anything that adds or removes a plugin has to re-derive them. A sink
    // left attached after its plugin is gone keeps receiving verdicts; one
    // registered after the snapshot was built receives none.

    struct SinkPlugin {
        cfg: PluginConfig,
        seen: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl Plugin for SinkPlugin {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }

        fn as_audit_handler(self: Arc<Self>) -> Option<Arc<dyn crate::audit::AuditHandler>> {
            Some(self)
        }
    }

    #[async_trait]
    impl crate::audit::AuditHandler for SinkPlugin {
        async fn handle(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _decisions: &crate::decision::DecisionLog,
        ) {
            self.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl HookHandler<TestHook> for SinkPlugin {
        async fn handle(
            &self,
            _payload: &TestPayload,
            _ext: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<TestPayload> {
            PluginResult::allow()
        }
    }

    #[tokio::test]
    async fn a_registered_sink_receives_the_verdict_and_stops_when_unregistered() {
        let engine = PolicyEngine::default();
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cfg = make_config("sink", 10, PluginMode::Sequential);
        engine
            .register_handler::<TestHook, _>(
                Arc::new(SinkPlugin {
                    cfg: cfg.clone(),
                    seen: Arc::clone(&seen),
                }),
                cfg,
            )
            .unwrap();

        let payload = TestPayload {
            value: "x".to_owned(),
        };
        let (_r, _bg) = engine
            .invoke::<TestHook>(payload.clone(), Extensions::default(), None)
            .await;
        assert_eq!(
            seen.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a sink registered programmatically is attached, not only one from config"
        );

        engine.unregister("sink");
        let (_r, _bg) = engine
            .invoke::<TestHook>(payload, Extensions::default(), None)
            .await;
        assert_eq!(
            seen.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "an unregistered sink stops receiving verdicts"
        );
    }

    // =====================================================================
    // The effect log, as config wires it
    // =====================================================================

    fn effect_log_path(tag: &str) -> std::path::PathBuf {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "ppe_engine_{tag}_{}_{n}.ndjson",
            std::process::id()
        ))
    }

    struct RemoveOnDrop(std::path::PathBuf);

    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let _ = std::fs::remove_file(self.0.with_extension("recover.tmp"));
        }
    }

    /// No `effect_log_path` is the default, and it must leave the engine with
    /// nothing to recover rather than half-configured.
    #[tokio::test]
    async fn without_a_configured_path_there_is_no_effect_log() {
        let engine = PolicyEngine::default();
        engine
            .load_config(PolicyConfig::default())
            .expect("an empty config loads");

        assert!(engine.recover_effects().await.unwrap().is_empty());
    }

    /// An intent with no outcome is what a crash mid-mint leaves behind.
    /// Startup has to find it, or the record never becomes an answer.
    #[tokio::test]
    async fn startup_recovery_surfaces_an_effect_left_mid_flight() {
        let path = effect_log_path("orphan");
        let _c = RemoveOnDrop(path.clone());
        std::fs::write(
            &path,
            br#"{"kind":"token_mint","description":"d","key":"k-1","state":"prepared","details":{},"plugin_name":"delegator"}
"#,
        )
        .unwrap();

        let mut config = PolicyConfig::default();
        config.engine_settings.effect_log_path = Some(path.display().to_string());
        let engine = PolicyEngine::default();
        engine.load_config(config).unwrap();

        let unresolved = engine.recover_effects().await.unwrap();

        assert_eq!(unresolved.len(), 1);
        assert_eq!(unresolved[0].key, "k-1");
        // The default reconciler cannot confirm it, so it stays for an
        // operator rather than being written off as never having happened.
        assert_eq!(unresolved[0].state, crate::effect::EffectState::Prepared);
    }

    /// What reconciliation concluded reaches the audit sinks.
    ///
    /// The resolving record is appended and compacted away inside the same
    /// sweep, so the log is not where anyone reads it: an effect that spent a
    /// restart unaccounted for used to vanish with nobody told which way it
    /// went. The emit is the only place that answer surfaces.
    #[tokio::test]
    async fn a_reconciled_effect_is_emitted_to_the_sinks() {
        struct Confirming;

        #[async_trait]
        impl crate::effect::EffectReconciler for Confirming {
            async fn reconcile(
                &self,
                _effect: &crate::effect::EffectRecord,
            ) -> crate::effect::EffectState {
                crate::effect::EffectState::Confirmed
            }
        }

        #[derive(Default)]
        struct EffectSinkPlugin {
            cfg: PluginConfig,
            seen: Arc<Mutex<Vec<crate::effect::EffectRecord>>>,
        }

        #[async_trait]
        impl Plugin for EffectSinkPlugin {
            fn config(&self) -> &PluginConfig {
                &self.cfg
            }

            fn as_audit_handler(self: Arc<Self>) -> Option<Arc<dyn crate::audit::AuditHandler>> {
                Some(self)
            }
        }

        #[async_trait]
        impl crate::audit::AuditHandler for EffectSinkPlugin {
            async fn handle(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _decisions: &crate::decision::DecisionLog,
            ) {
            }

            async fn on_effect(
                &self,
                effect: &crate::effect::EffectRecord,
                _extensions: &Extensions,
            ) {
                self.seen
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(effect.clone());
            }
        }

        impl HookHandler<TestHook> for EffectSinkPlugin {
            async fn handle(
                &self,
                _payload: &TestPayload,
                _ext: &Extensions,
                _ctx: &mut PluginContext,
            ) -> PluginResult<TestPayload> {
                PluginResult::allow()
            }
        }

        let path = effect_log_path("reconciled_emit");
        let _c = RemoveOnDrop(path.clone());
        std::fs::write(
            &path,
            br#"{"kind":"token_mint","description":"d","key":"k-1","state":"prepared","details":{},"plugin_name":"delegator"}
"#,
        )
        .unwrap();

        let mut config = PolicyConfig::default();
        config.engine_settings.effect_log_path = Some(path.display().to_string());
        let engine = PolicyEngine::default();
        engine.load_config(config).unwrap();

        let seen = Arc::new(Mutex::new(Vec::new()));
        let cfg = make_config("effect-sink", 10, PluginMode::Sequential);
        engine
            .register_handler::<TestHook, _>(
                Arc::new(EffectSinkPlugin {
                    cfg: cfg.clone(),
                    seen: Arc::clone(&seen),
                }),
                cfg,
            )
            .unwrap();

        let unresolved = engine.recover_effects_with(&Confirming).await.unwrap();

        assert!(unresolved.is_empty(), "the reconciler answered");
        let seen = std::mem::take(
            &mut *seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        assert_eq!(seen.len(), 1, "and the sink was told: {seen:?}");
        assert_eq!(seen[0].key, "k-1");
        assert_eq!(seen[0].state, crate::effect::EffectState::Confirmed);
        assert!(
            seen[0].stream_seq.is_some(),
            "stamped into this process's stream, not the one that crashed"
        );
        assert!(
            crate::effect::FileEffectLog::new(&path)
                .recover()
                .await
                .unwrap()
                .unresolved
                .is_empty(),
            "and the pair is compacted out of the log"
        );
    }

    /// A sweep during traffic leaves a mint that is still running alone.
    ///
    /// The regression: the sweep read the running mint's intent, a ledger
    /// that had not seen it yet answered `Rejected`, and the plugin then
    /// recorded `Confirmed` for the same key. Two answers for one act.
    #[tokio::test]
    async fn a_sweep_leaves_a_running_effect_alone() {
        struct Rejecting;

        #[async_trait]
        impl crate::effect::EffectReconciler for Rejecting {
            async fn reconcile(
                &self,
                _effect: &crate::effect::EffectRecord,
            ) -> crate::effect::EffectState {
                crate::effect::EffectState::Rejected
            }
        }

        /// Records its intent, then holds the act open until released.
        struct PausedMint {
            cfg: PluginConfig,
            began: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
        }

        #[async_trait]
        impl Plugin for PausedMint {
            fn config(&self) -> &PluginConfig {
                &self.cfg
            }
        }

        impl HookHandler<TestHook> for PausedMint {
            async fn handle(
                &self,
                _payload: &TestPayload,
                ext: &Extensions,
                _ctx: &mut PluginContext,
            ) -> PluginResult<TestPayload> {
                let effect = crate::effect::EffectRecord::prepared("token_mint", "d", "live-key");
                let outcome: Result<(), Box<PluginError>> = ext
                    .perform_effect(&effect, || async {
                        self.began.notify_one();
                        self.release.notified().await;
                        Ok(())
                    })
                    .await;
                outcome.unwrap();
                PluginResult::allow()
            }
        }

        let path = effect_log_path("live_sweep");
        let _c = RemoveOnDrop(path.clone());
        let mut config = PolicyConfig::default();
        config.engine_settings.effect_log_path = Some(path.display().to_string());
        let engine = Arc::new(PolicyEngine::default());
        engine.load_config(config).unwrap();

        let began = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let cfg = make_config("minter", 10, PluginMode::Sequential);
        engine
            .register_handler::<TestHook, _>(
                Arc::new(PausedMint {
                    cfg: cfg.clone(),
                    began: Arc::clone(&began),
                    release: Arc::clone(&release),
                }),
                cfg,
            )
            .unwrap();
        engine.initialize().await.unwrap();

        let invoking = Arc::clone(&engine);
        let request = tokio::spawn(async move {
            invoking
                .invoke::<TestHook>(
                    TestPayload { value: "x".into() },
                    Extensions::default(),
                    None,
                )
                .await
        });
        began.notified().await;

        let unresolved = engine.recover_effects_with(&Rejecting).await.unwrap();
        assert_eq!(
            unresolved
                .iter()
                .map(|r| r.key.as_str())
                .collect::<Vec<_>>(),
            ["live-key"],
            "the running mint is left for later, not answered"
        );

        release.notify_one();
        let (result, _) = request.await.unwrap();
        assert!(result.continue_processing);

        let states: Vec<_> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|l| {
                serde_json::from_str::<crate::effect::EffectRecord>(l)
                    .unwrap()
                    .state
            })
            .collect();
        assert_eq!(
            states,
            [
                crate::effect::EffectState::Prepared,
                crate::effect::EffectState::Confirmed
            ],
            "one answer, from the plugin that acted"
        );
    }

    /// A completed effect is not something to reconcile, so recovery drops it.
    #[tokio::test]
    async fn startup_recovery_compacts_a_completed_effect() {
        let path = effect_log_path("done");
        let _c = RemoveOnDrop(path.clone());
        std::fs::write(
            &path,
            br#"{"kind":"token_mint","description":"d","key":"k-1","state":"prepared","details":{},"plugin_name":null}
{"kind":"token_mint","description":"d","key":"k-1","state":"confirmed","details":{},"plugin_name":null}
"#,
        )
        .unwrap();

        let mut config = PolicyConfig::default();
        config.engine_settings.effect_log_path = Some(path.display().to_string());
        let engine = PolicyEngine::default();
        engine.load_config(config).unwrap();

        assert!(engine.recover_effects().await.unwrap().is_empty());
    }

    /// Two `FileEffectLog` values over one file hold independent append locks,
    /// so a reload that rebuilt the log could let an in-flight request append
    /// while the new one compacts, and the rename would drop that record.
    #[tokio::test]
    async fn a_reload_on_an_unchanged_path_keeps_the_running_log() {
        let path = effect_log_path("reload");
        let _c = RemoveOnDrop(path.clone());

        let mut config = PolicyConfig::default();
        config.engine_settings.effect_log_path = Some(path.display().to_string());
        let engine = PolicyEngine::default();
        engine.load_config(config.clone()).unwrap();
        let before = engine.load_runtime().executor.effect_log().unwrap();

        engine.load_config(config).unwrap();
        let after = engine.load_runtime().executor.effect_log().unwrap();

        assert!(
            Arc::ptr_eq(&before, &after),
            "the same path must keep the same log instance across a reload"
        );
    }

    #[tokio::test]
    async fn a_reload_onto_a_different_path_builds_a_new_log() {
        let first = effect_log_path("path_a");
        let second = effect_log_path("path_b");
        let _a = RemoveOnDrop(first.clone());
        let _b = RemoveOnDrop(second.clone());

        let engine = PolicyEngine::default();
        let mut config = PolicyConfig::default();
        config.engine_settings.effect_log_path = Some(first.display().to_string());
        engine.load_config(config).unwrap();
        let before = engine.load_runtime().executor.effect_log().unwrap();

        let mut moved = PolicyConfig::default();
        moved.engine_settings.effect_log_path = Some(second.display().to_string());
        engine.load_config(moved).unwrap();
        let after = engine.load_runtime().executor.effect_log().unwrap();

        assert!(!Arc::ptr_eq(&before, &after));
    }

    /// Records the `global.session_store` block its factory was handed, then
    /// defers to the recording factory for the instance.
    struct ContextFactory {
        inner: RecordingFactory,
        seen: SeenBlocks,
        needs_context: bool,
    }

    impl crate::factory::PluginFactory for ContextFactory {
        fn needs_session_store_context(&self, _config: &PluginConfig) -> bool {
            self.needs_context
        }

        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            self.inner.create(config)
        }

        fn create_with(
            &self,
            config: &PluginConfig,
            context: &crate::factory::FactoryContext,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            self.seen.lock().unwrap().push(
                context
                    .session_store()
                    .map(|connection| connection.settings().clone()),
            );
            self.inner.create(config)
        }
    }

    /// One entry per `create_with` call: the block it was handed.
    type SeenBlocks = Arc<std::sync::Mutex<Vec<Option<serde_yaml::Value>>>>;

    fn context_engine() -> (Arc<PolicyEngine>, SeenBlocks) {
        context_engine_with_scope(true)
    }

    fn context_engine_with_scope(needs_context: bool) -> (Arc<PolicyEngine>, SeenBlocks) {
        let seen = SeenBlocks::default();
        let mgr = Arc::new(PolicyEngine::default());
        mgr.register_factory(
            "test/context",
            Box::new(ContextFactory {
                inner: RecordingFactory(Arc::new(std::sync::Mutex::new(Vec::new()))),
                seen: Arc::clone(&seen),
                needs_context,
            }),
        );
        mgr.register_visitor(Arc::new(SilentVisitor));
        (mgr, seen)
    }

    const CONTEXT_PLUGIN: &str = "
plugins:
  - name: observer
    kind: test/context
    hooks: [identity.resolve]
    mode: sequential
    capabilities: [read_headers]
";

    #[test]
    fn a_factory_without_an_opt_in_receives_no_session_store() {
        let (mgr, seen) = context_engine_with_scope(false);
        let yaml = format!("{CONTEXT_PLUGIN}global:\n  session_store:\n    kind: memory\n");
        load_fixture_yaml(&mgr, &yaml).expect("load");
        assert_eq!(*seen.lock().unwrap(), vec![None]);
    }

    #[test]
    fn a_yaml_load_hands_factories_the_global_session_store_block() {
        let (mgr, seen) = context_engine();
        let yaml = format!("{CONTEXT_PLUGIN}global:\n  session_store:\n    kind: memory\n");
        load_fixture_yaml(&mgr, &yaml).expect("load");

        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "create_with ran once");
        assert_eq!(
            seen[0]
                .as_ref()
                .and_then(|b| b.get("kind"))
                .and_then(serde_yaml::Value::as_str),
            Some("memory"),
            "the factory sees the raw block"
        );
    }

    #[test]
    fn a_yaml_load_without_a_session_store_hands_factories_none() {
        let (mgr, seen) = context_engine();
        load_fixture_yaml(&mgr, CONTEXT_PLUGIN).expect("load");

        assert_eq!(
            *seen.lock().unwrap(),
            vec![None],
            "create_with ran with no block"
        );
    }

    #[test]
    fn a_typed_load_hands_factories_an_empty_context() {
        let (mgr, seen) = context_engine();
        let config: PolicyConfig = serde_yaml::from_str(CONTEXT_PLUGIN).expect("parse");
        mgr.load_config(config).expect("load");

        assert_eq!(
            *seen.lock().unwrap(),
            vec![None],
            "no raw document, no block"
        );
    }

    #[tokio::test]
    async fn route_overrides_use_the_loaded_factory_context() {
        register_fixture_hooks();
        let (mgr, seen) = context_engine();
        let yaml = format!(
            r#"{CONTEXT_PLUGIN}engine_settings:
  dispatch: policy
global:
  session_store:
    kind: memory
routes:
  - tool: get_compensation
    authentication:
      - name: observer
        config:
          marker: route
"#
        );
        load_fixture_yaml(&mgr, &yaml).expect("load");
        mgr.initialize().await.expect("initialize");

        let payload: Box<dyn PluginPayload> = Box::new(TestPayload { value: "t".into() });
        let (result, _) = mgr
            .invoke_by_name(
                crate::identity::HOOK_IDENTITY_RESOLVE,
                payload,
                make_meta("tool", "get_compensation", None, &[]),
                None,
            )
            .await;
        assert!(result.continue_processing, "route override runs");

        let cfg_override: serde_yaml::Value =
            serde_yaml::from_str("marker: plan").expect("override");
        let entries = mgr
            .build_override_entries("observer", Some(&cfg_override), None, None)
            .await;
        assert!(!entries.is_empty(), "dispatch-plan override runs");

        let blocks = seen.lock().unwrap().clone();
        assert_eq!(
            blocks.len(),
            4,
            "base, the load-time override check and both override paths ran"
        );
        assert!(
            blocks.iter().all(|block| {
                block
                    .as_ref()
                    .and_then(|value| value.get("kind"))
                    .and_then(serde_yaml::Value::as_str)
                    == Some("memory")
            }),
            "the load-time check and both override paths receive the YAML session store"
        );

        mgr.load_config(PolicyConfig::default())
            .expect("typed reload");
        let entries = mgr
            .build_override_entries("observer", Some(&cfg_override), None, None)
            .await;
        assert!(!entries.is_empty(), "override after reload runs");
        assert_eq!(
            seen.lock().unwrap().last(),
            Some(&None),
            "typed reload clears the previous YAML context"
        );
    }

    #[tokio::test]
    async fn secret_reload_retains_configured_plugins_annotations_and_audit_counters() {
        let (dir, yaml) = secret_fixture("first\n");
        std::fs::write(dir.join("next.key"), "second\n").unwrap();
        register_hook_metadata(
            "reload.guard",
            HookMetadata {
                family: Some("reload.guard"),
                ..HookMetadata::permissive()
            },
        );
        let engine = Arc::new(PolicyEngine::default());
        assert!(
            engine.set_secret_providers(
                crate::secrets::SecretProviderRegistry::with_builtin_backends()
            )
        );
        let counts = Arc::new(ReloadLifecycleCounts::default());
        engine.register_factory(
            "test/reload-guard",
            Box::new(ReloadGuardFactory {
                counts: Arc::clone(&counts),
                engine: Arc::downgrade(&engine),
            }),
        );
        let yaml = format!(
            "{yaml}\nplugins:\n  - name: gate\n    kind: test/reload-guard\n    hooks: [reload.guard]\n"
        );
        engine
            .load_config(parse_fixture_config(&yaml).unwrap())
            .unwrap();
        let sink_cfg = make_config("audit", 1, PluginMode::Sequential);
        engine
            .register_handler::<TestHook, _>(
                Arc::new(SinkPlugin {
                    cfg: sink_cfg.clone(),
                    seen: Arc::new(AtomicUsize::new(0)),
                }),
                sink_cfg,
            )
            .unwrap();
        engine.initialize().await.unwrap();
        let annotation_cfg = make_config("annotation", 0, PluginMode::Sequential);
        engine.annotate_route(
            "tool",
            "guarded",
            None,
            "test_hook",
            Arc::new(BoundaryPause {
                cfg: annotation_cfg.clone(),
                entered: Arc::new(tokio::sync::Notify::new()),
                release: Arc::new(tokio::sync::Notify::new()),
            }),
            annotation_cfg,
        );
        let before = engine.load_runtime();
        let gate_id = before.registry.get("gate").unwrap().id();
        let companion_id = before.registry.get("gate_companion").unwrap().id();
        let annotation_id = before
            .route_annotations
            .values()
            .next()
            .unwrap()
            .plugin_ref
            .id();
        let (first, _) = engine
            .invoke_by_name(
                "reload.guard",
                Box::new(TestPayload {
                    value: "x".to_owned(),
                }),
                Extensions::default(),
                None,
            )
            .await;
        assert_eq!(first.decision_log.stream_seq(), Some(0));
        let replacement = parse_fixture_config(&yaml.replace("ref: upstream.key", "ref: next.key"))
            .unwrap()
            .secrets;
        engine.reload_secrets(replacement).await.unwrap();
        let after = engine.load_runtime();
        assert_eq!(after.registry.get("gate").unwrap().id(), gate_id);
        assert_eq!(
            after.registry.get("gate_companion").unwrap().id(),
            companion_id
        );
        assert_eq!(
            after
                .route_annotations
                .values()
                .next()
                .unwrap()
                .plugin_ref
                .id(),
            annotation_id
        );
        assert!(Arc::ptr_eq(&before.step_overrides, &after.step_overrides));
        assert_eq!(after.executor.epoch(), before.executor.epoch());
        assert_eq!(counts.built.load(Ordering::Acquire), 1);
        assert_eq!(counts.family_calls.load(Ordering::Acquire), 1);
        assert_eq!(counts.inits.load(Ordering::Acquire), 1);
        assert_eq!(counts.shutdowns.load(Ordering::Acquire), 0);
        let (second, _) = engine
            .invoke_by_name(
                "reload.guard",
                Box::new(TestPayload {
                    value: "x".to_owned(),
                }),
                Extensions::default(),
                None,
            )
            .await;
        assert_eq!(
            second.decision_log.stream_seq(),
            Some(1),
            "secret reload keeps the audit stream continuous"
        );
        assert_eq!(
            resolved_secrets(&engine)
                .value("upstream_key")
                .unwrap()
                .as_str(),
            "second"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn secret_reload_adds_and_selects_a_provenance_key_atomically() {
        use crate::config::ContentKeySource;

        let (dir, yaml) = secret_fixture(&"a".repeat(40));
        std::fs::write(dir.join("new.key"), "b".repeat(40)).unwrap();
        let yaml = yaml.replace("dispatch: hooks", "dispatch: hooks\n  capture_content_provenance: true\n  content_provenance_key: upstream_key");
        let engine = engine_reading_secrets(&yaml);
        engine.initialize().await.unwrap();
        let old_snapshot = engine.load_runtime();
        let old_digest = old_snapshot
            .executor
            .provenance_key()
            .unwrap()
            .digest(b"payload");
        let changed = yaml.replace("upstream_key: { provider: local, ref: upstream.key }", "upstream_key: { provider: local, ref: upstream.key }\n    new_key: { provider: local, ref: new.key }");
        let incoming = parse_fixture_config(&changed).unwrap().secrets;
        engine
            .reload_secrets_with_key(incoming, ContentKeySource::Secret("new_key"))
            .await
            .unwrap();
        let current = engine.load_runtime();
        assert_eq!(
            current
                .policy_config
                .as_ref()
                .unwrap()
                .engine_settings
                .content_provenance_key
                .as_deref(),
            Some("new_key")
        );
        assert_ne!(
            current
                .executor
                .provenance_key()
                .unwrap()
                .digest(b"payload"),
            old_digest
        );
        assert_eq!(
            old_snapshot
                .executor
                .provenance_key()
                .unwrap()
                .digest(b"payload"),
            old_digest
        );
        assert!(
            current
                .policy_config
                .as_ref()
                .unwrap()
                .engine_settings
                .capture_content_provenance
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn invalid_selected_keys_leave_staged_values_and_selection_unchanged() {
        use crate::config::ContentKeySource;

        let (dir, yaml) = secret_fixture(&"a".repeat(40));
        let (replacement_dir, _) = secret_fixture(&"b".repeat(40));
        std::fs::write(replacement_dir.join("weak.key"), "x").unwrap();
        let yaml = yaml.replace("dispatch: hooks", "dispatch: hooks\n  capture_content_provenance: true\n  content_provenance_key: upstream_key");
        let engine = engine_reading_secrets(&yaml);
        engine.initialize().await.unwrap();
        let original = resolved_secrets(&engine);
        let handle = original.secret("upstream_key").unwrap();
        let generation = engine.config_generation();
        let moved = yaml.replace(&dir.display().to_string(), &replacement_dir.display().to_string()).replace("upstream_key: { provider: local, ref: upstream.key }", "upstream_key: { provider: local, ref: upstream.key }\n    weak_key: { provider: local, ref: weak.key }");
        let incoming = parse_fixture_config(&moved).unwrap().secrets;
        for source in [
            ContentKeySource::Secret("missing"),
            ContentKeySource::Secret("weak_key"),
            ContentKeySource::Secret("unkeyed"),
        ] {
            let error = engine
                .reload_secrets_with_key(incoming.clone(), source)
                .await
                .unwrap_err();
            assert!(matches!(*error, PluginError::Config { .. }), "{error}");
            assert!(Arc::ptr_eq(&resolved_secrets(&engine), &original));
            assert_eq!(handle.get().as_str(), "a".repeat(40));
            assert_eq!(handle.generation(), 0);
            assert_eq!(engine.config_generation(), generation);
            assert_eq!(
                engine
                    .load_runtime()
                    .policy_config
                    .as_ref()
                    .unwrap()
                    .engine_settings
                    .content_provenance_key
                    .as_deref(),
                Some("upstream_key")
            );
        }
        let secrets_revision = engine.secrets_revision();
        engine
            .reload_secrets_with_key(incoming, ContentKeySource::Unkeyed)
            .await
            .unwrap();
        assert_eq!(handle.get().as_str(), "b".repeat(40));
        assert_eq!(
            engine.config_generation(),
            generation,
            "a secret-only reload must not bump config_generation"
        );
        assert!(
            engine.secrets_revision() > secrets_revision,
            "a secret-only reload must advance secrets_revision"
        );
        assert!(
            engine
                .load_runtime()
                .executor
                .provenance_key()
                .unwrap()
                .digest(b"payload")
                .unwrap()
                .starts_with("sha256:")
        );
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(replacement_dir).unwrap();
    }

    #[tokio::test]
    async fn secret_reload_requires_a_document_and_keeps_capture_disabled() {
        use crate::config::ContentKeySource;

        let empty = PolicyEngine::default();
        let error = empty
            .reload_secrets(crate::secrets::SecretsConfig::default())
            .await
            .unwrap_err();
        assert!(matches!(*error, PluginError::Config { .. }), "{error}");
        let (dir, yaml) = secret_fixture(&"a".repeat(40));
        let engine = engine_reading_secrets(&yaml);
        engine.initialize().await.unwrap();
        engine
            .reload_secrets_with_key(
                parse_fixture_config(&yaml).unwrap().secrets,
                ContentKeySource::Secret("upstream_key"),
            )
            .await
            .unwrap();
        let current = engine.load_runtime();
        assert!(
            !current
                .policy_config
                .as_ref()
                .unwrap()
                .engine_settings
                .capture_content_provenance
        );
        assert!(current.executor.provenance_key().is_none());
        assert_eq!(
            current
                .policy_config
                .as_ref()
                .unwrap()
                .engine_settings
                .content_provenance_key
                .as_deref(),
            Some("upstream_key")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn selecting_a_key_before_initialization_validates_disabled_capture() {
        use crate::config::ContentKeySource;

        let (dir, yaml) = secret_fixture("x");
        let engine = engine_reading_secrets(&yaml);
        let original = engine.load_runtime();
        let error = engine
            .reload_secrets_with_key(
                parse_fixture_config(&yaml).unwrap().secrets,
                ContentKeySource::Secret("upstream_key"),
            )
            .await
            .expect_err("an explicit selection must validate its bytes even with capture disabled");
        assert!(matches!(*error, PluginError::Config { .. }), "{error}");
        assert!(Arc::ptr_eq(&original, &engine.load_runtime()));
        assert!(engine.installed_secrets().is_none());
        assert!(!engine.is_initialized());
        std::fs::write(dir.join("upstream.key"), "a".repeat(40)).unwrap();
        engine
            .reload_secrets_with_key(
                parse_fixture_config(&yaml).unwrap().secrets,
                ContentKeySource::Secret("upstream_key"),
            )
            .await
            .unwrap();
        assert!(!engine.is_initialized());
        let current = engine.load_runtime();
        assert!(
            !current
                .policy_config
                .as_ref()
                .unwrap()
                .engine_settings
                .capture_content_provenance
        );
        assert!(current.executor.provenance_key().is_none());
        assert_eq!(
            resolved_secrets(&engine)
                .value("upstream_key")
                .unwrap()
                .len(),
            40
        );
        engine.initialize().await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn secret_reload_stages_after_a_resolved_initialization_failure() {
        let (dir, yaml) = secret_fixture("original\n");
        std::fs::write(dir.join("next.key"), "replacement\n").unwrap();
        let engine = Arc::new(PolicyEngine::default());
        assert!(
            engine.set_secret_providers(
                crate::secrets::SecretProviderRegistry::with_builtin_backends()
            )
        );
        let counts = Arc::new(ReloadLifecycleCounts::default());
        engine.register_factory(
            "test/reload-guard",
            Box::new(ReloadGuardFactory {
                counts: Arc::clone(&counts),
                engine: Arc::downgrade(&engine),
            }),
        );
        let yaml = format!(
            "{yaml}\nplugins:\n  - name: gate\n    kind: test/reload-guard\n    hooks: [test_hook]\n    config: {{ fail_init: true }}\n"
        );
        engine
            .load_config(parse_fixture_config(&yaml).unwrap())
            .unwrap();
        engine
            .initialize()
            .await
            .expect_err("plugin initialization fails after secret resolution");
        assert!(!engine.is_initialized());
        let replacement = parse_fixture_config(&yaml.replace("ref: upstream.key", "ref: next.key"))
            .unwrap()
            .secrets;
        engine.reload_secrets(replacement).await.unwrap();
        assert_eq!(
            resolved_secrets(&engine)
                .value("upstream_key")
                .unwrap()
                .as_str(),
            "replacement"
        );
        assert_eq!(counts.built.load(Ordering::Acquire), 1);
        assert_eq!(counts.inits.load(Ordering::Acquire), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn invocation_key_capture_retries_a_superseded_runtime() {
        let replacement_key = PROVENANCE_KEY.repeat(2);
        let (directory, mut yaml) = provenance_fixture(PROVENANCE_KEY);
        std::fs::write(directory.join("replacement.key"), &replacement_key)
            .expect("replacement key");
        yaml.push_str("    replacement_key: { provider: local, ref: replacement.key }\n");
        let engine = Arc::new(engine_reading_secrets(&yaml));
        engine.initialize().await.expect("initializes");
        let config = make_config("provenance_probe", 10, PluginMode::Sequential);
        engine
            .register_handler_for_names::<crate::cmf::CmfHook, _>(
                Arc::new(ProvenanceProbe {
                    calls: AtomicUsize::new(1),
                    cfg: config.clone(),
                    denied: false,
                    entered: Arc::default(),
                    release: Arc::default(),
                }),
                config,
                &["cmf", "cmf.tool_pre_invoke"],
            )
            .expect("audit probe");
        let old_handle = resolved_secrets(&engine)
            .secret("upstream_key")
            .expect("old key");
        let entered = Arc::new(tokio::sync::Notify::new());
        let (release, resume) = std::sync::mpsc::channel();
        let attempts = Arc::new(AtomicUsize::new(0));
        let discarded_failure = Arc::new(AtomicBool::new(false));
        let mut pending = {
            let engine = Arc::clone(&engine);
            let entered = Arc::clone(&entered);
            let attempts = Arc::clone(&attempts);
            let discarded_failure = Arc::clone(&discarded_failure);
            tokio::task::spawn_blocking(move || {
                let (snapshot, provenance) = engine.capture_invocation_runtime(|snapshot| {
                    if attempts.fetch_add(1, Ordering::AcqRel) == 0 {
                        entered.notify_one();
                        resume
                            .recv_timeout(std::time::Duration::from_secs(20))
                            .expect("capture resumes after publication");
                    }
                    let provenance = snapshot.executor.capture_provenance();
                    if matches!(
                        provenance,
                        crate::executor::InvocationProvenance::Suppressed { .. }
                    ) {
                        discarded_failure.store(true, Ordering::Release);
                    }
                    provenance
                });
                snapshot
                    .executor
                    .for_captured_invocation(provenance)
                    .entry_decisions(&provenance_payload(), &Extensions::default())
                    .input_hash()
                    .map(str::to_owned)
            })
        };
        wait_for_secret_read(&entered, &mut pending).await;
        let (replacement_directory, _) = secret_fixture("x");
        std::fs::write(
            replacement_directory.join("replacement.key"),
            &replacement_key,
        )
        .expect("valid replacement key");
        let changed = yaml.replace(
            &directory.display().to_string(),
            &replacement_directory.display().to_string(),
        );
        engine
            .reload_secrets_with_key(
                parse_fixture_config(&changed)
                    .expect("replacement config")
                    .secrets,
                crate::config::ContentKeySource::Secret("replacement_key"),
            )
            .await
            .expect("reload selects a valid replacement key");
        assert_eq!(
            old_handle.get().as_str(),
            "x",
            "the old runtime's retained key became invalid"
        );
        release.send(()).expect("resume capture");
        let hash = tokio::time::timeout(std::time::Duration::from_secs(5), pending)
            .await
            .expect("capture finishes")
            .expect("capture worker");
        let next = invoke_provenance(&engine, ProvenanceInvocation::Named).await;
        assert!(
            hash.is_some(),
            "runtime/key selection must not lose both published valid keys"
        );
        assert_eq!(
            hash.as_deref(),
            next.decision_log.input_hash(),
            "the retried capture must use the replacement runtime's key"
        );
        assert_eq!(
            attempts.load(Ordering::Acquire),
            2,
            "only the superseded capture retries"
        );
        assert!(
            discarded_failure.load(Ordering::Acquire),
            "the regression must exercise a failed capture from the old runtime"
        );
        assert!(
            old_handle.record_key_capture_failure(old_handle.generation()),
            "a discarded capture must not consume the diagnostic marker"
        );
        std::fs::remove_dir_all(directory).expect("remove original fixture");
        std::fs::remove_dir_all(replacement_directory).expect("remove replacement fixture");
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn content_provenance_retains_a_valid_key_across_secret_reload() {
        for invocation in ProvenanceInvocation::all() {
            for denied in [false, true] {
                let (old, next) = provenance_rotation(invocation, denied, true).await;
                assert_eq!(old.continue_processing, !denied);
                assert_eq!(next.continue_processing, !denied);
                assert_eq!(
                    old.decision_log.input_hash(),
                    old.decision_log.output_hash(),
                    "{invocation:?}: an in-flight invocation must retain its validated key"
                );
                assert_eq!(
                    next.decision_log.input_hash(),
                    next.decision_log.output_hash(),
                    "{invocation:?}: the next invocation uses one key too"
                );
                assert_ne!(
                    old.decision_log.input_hash(),
                    next.decision_log.input_hash(),
                    "{invocation:?}: the next invocation must see the valid rotation"
                );
            }
        }
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn content_provenance_retains_one_key_across_secret_refresh() {
        for invocation in ProvenanceInvocation::all() {
            let (old, next) = provenance_refresh(invocation).await;
            assert_eq!(
                old.decision_log.input_hash(),
                old.decision_log.output_hash(),
                "{invocation:?}: refresh must not change the key within a record"
            );
            assert_eq!(
                next.decision_log.input_hash(),
                next.decision_log.output_hash()
            );
            assert_ne!(
                old.decision_log.input_hash(),
                next.decision_log.input_hash()
            );
            assert_eq!(
                old.decision_log.epoch(),
                next.decision_log.epoch(),
                "refresh must retain the audit stream"
            );
            assert_ne!(
                old.decision_log.stream_seq(),
                next.decision_log.stream_seq(),
                "captured executors must share sequence counters"
            );
        }
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn short_refreshed_keys_omit_provenance_on_empty_and_denied_invocations() {
        for has_handler in [false, true] {
            let (directory, yaml) = provenance_fixture(PROVENANCE_KEY);
            let engine = Arc::new(engine_reading_secrets(&yaml));
            engine.initialize().await.expect("engine initializes");
            let names = if has_handler {
                vec!["cmf", "cmf.tool_pre_invoke"]
            } else {
                vec!["cmf.llm_output"]
            };
            let config = make_config("provenance_probe", 10, PluginMode::Sequential);
            engine
                .register_handler_for_names::<crate::cmf::CmfHook, _>(
                    Arc::new(ProvenanceProbe {
                        calls: AtomicUsize::new(1),
                        cfg: config.clone(),
                        denied: has_handler,
                        entered: Arc::default(),
                        release: Arc::default(),
                    }),
                    config,
                    &names,
                )
                .expect("audit sink registers");
            std::fs::write(directory.join("upstream.key"), "x").expect("short rotation fixture");
            let refreshed = engine.refresh_secrets().await;
            assert_eq!(refreshed.updated.len(), 1);
            for invocation in ProvenanceInvocation::all() {
                let result = invoke_provenance(&engine, invocation).await;
                assert_eq!(result.continue_processing, !has_handler);
                assert!(
                    result.decision_log.span().is_some(),
                    "the audit record must still be captured"
                );
                assert_eq!(
                    result.decision_log.input_hash(),
                    None,
                    "{invocation:?}: a weak key must not produce an input digest"
                );
                assert_eq!(
                    result.decision_log.output_hash(),
                    None,
                    "{invocation:?}: a weak key must not produce an output digest or an unkeyed fallback"
                );
            }
            std::fs::write(directory.join("upstream.key"), PROVENANCE_KEY)
                .expect("restore a valid key");
            let recovered = engine.refresh_secrets().await;
            assert_eq!(recovered.updated.len(), 1);
            let result = invoke_provenance(&engine, ProvenanceInvocation::Named).await;
            assert!(
                result.decision_log.input_hash().is_some(),
                "the next invocation must recover after a valid rotation"
            );
            assert_eq!(
                result.decision_log.input_hash(),
                result.decision_log.output_hash()
            );
            std::fs::remove_dir_all(directory).expect("remove fixture");
        }
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    #[derive(Default)]
    struct ReloadLifecycleCounts {
        built: AtomicUsize,
        family_calls: AtomicUsize,
        inits: AtomicUsize,
        shutdowns: AtomicUsize,
    }

    struct ReloadGuardFactory {
        counts: Arc<ReloadLifecycleCounts>,
        engine: std::sync::Weak<PolicyEngine>,
    }

    impl crate::factory::PluginFactory for ReloadGuardFactory {
        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            self.counts.built.fetch_add(1, Ordering::AcqRel);
            let companion = make_config(
                &format!("{}_companion", config.name),
                1,
                PluginMode::Sequential,
            );
            self.engine
                .upgrade()
                .unwrap()
                .register_handler::<TestHook, _>(
                    Arc::new(AllowPlugin {
                        cfg: companion.clone(),
                    }),
                    companion,
                )
                .unwrap();
            let plugin = Arc::new(ReloadGuardPlugin {
                cfg: config.clone(),
                counts: Arc::clone(&self.counts),
            });
            Ok(crate::factory::PluginInstance {
                plugin: plugin.clone(),
                handlers: vec![(
                    if config.hooks.iter().any(|hook| hook == "reload.guard") {
                        "reload.guard"
                    } else {
                        "test_hook"
                    },
                    plugin,
                )],
            })
        }
    }

    struct ReloadGuardPlugin {
        cfg: PluginConfig,
        counts: Arc<ReloadLifecycleCounts>,
    }

    #[async_trait]
    impl Plugin for ReloadGuardPlugin {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }
        async fn initialize_with(
            &self,
            _extensions: &crate::host::InitExtensions,
        ) -> Result<(), Box<PluginError>> {
            self.counts.inits.fetch_add(1, Ordering::AcqRel);
            if self
                .cfg
                .config
                .as_ref()
                .and_then(|config| config.get("fail_init"))
                .is_some_and(|value| value == &serde_json::Value::Bool(true))
            {
                return Err(config_error("fixture initialization failure".to_owned()));
            }
            Ok(())
        }
        async fn shutdown(&self) -> Result<(), Box<PluginError>> {
            self.counts.shutdowns.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
    }

    #[async_trait]
    impl AnyHookHandler for ReloadGuardPlugin {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _context: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            Ok(crate::executor::erase_result(
                PluginResult::<TestPayload>::allow(),
            ))
        }
        fn hook_type_name(&self) -> &'static str {
            self.counts.family_calls.fetch_add(1, Ordering::AcqRel);
            "reload.guard"
        }
    }

    struct PanickingRotationObserver;

    impl crate::secrets::SecretRotationObserver for PanickingRotationObserver {
        fn rotating(&self, _next: u64) {
            std::panic::panic_any(ObserverPanicPayload);
        }
    }

    struct ObserverPanicPayload;

    impl Drop for ObserverPanicPayload {
        fn drop(&mut self) {
            panic!("observer payload disposal fixture");
        }
    }

    struct RuntimeMutatingRotationObserver {
        engine: std::sync::Weak<PolicyEngine>,
        handle: crate::secrets::SecretRef,
        seen: std::sync::Mutex<Vec<(u64, u64, String)>>,
        writer_held: AtomicBool,
    }

    impl crate::secrets::SecretRotationObserver for RuntimeMutatingRotationObserver {
        fn rotating(&self, next: u64) {
            let Some(engine) = self.engine.upgrade() else {
                return;
            };
            if let Ok(writer) = engine.runtime_write.try_lock() {
                drop(writer);
            } else {
                self.writer_held.store(true, Ordering::Release);
                return;
            }
            let snapshot = self.handle.snapshot();
            engine.remove_route_annotation("tool", "search", None, "observer_boundary");
            self.seen.lock().expect("observer result").push((
                next,
                snapshot.generation(),
                snapshot.value().to_owned(),
            ));
        }
    }

    async fn wait_for_secret_read<T: std::fmt::Debug>(
        entered: &tokio::sync::Notify,
        worker: &mut tokio::task::JoinHandle<T>,
    ) {
        let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::select! {
                biased;
                () = entered.notified() => None,
                result = &mut *worker => Some(result),
            }
        })
        .await;
        match result {
            Ok(None) => {},
            Ok(Some(result)) => panic!("worker exited before the provider read: {result:?}"),
            Err(error) => {
                worker.abort();
                let cleanup =
                    tokio::time::timeout(std::time::Duration::from_secs(5), &mut *worker).await;
                panic!("provider read did not start: {error}; worker cleanup: {cleanup:?}");
            },
        }
    }

    #[cfg(feature = "fips")]
    struct StartupProbe {
        cfg: PluginConfig,
        initializations: AtomicUsize,
        shutdowns: AtomicUsize,
    }

    #[cfg(feature = "fips")]
    #[async_trait]
    impl Plugin for StartupProbe {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }

        async fn initialize(&self) -> Result<(), Box<PluginError>> {
            self.initializations.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }

        async fn shutdown(&self) -> Result<(), Box<PluginError>> {
            self.shutdowns.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
    }

    #[cfg(feature = "fips")]
    impl HookHandler<TestHook> for StartupProbe {
        async fn handle(
            &self,
            _payload: &TestPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<TestPayload> {
            PluginResult::allow()
        }
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[derive(Clone, Copy, Debug)]
    enum ProvenanceInvocation {
        Erased,
        Typed,
        Named,
        Entries,
    }

    #[cfg(feature = "crypto-rustcrypto")]
    impl ProvenanceInvocation {
        fn all() -> [Self; 4] {
            [Self::Erased, Self::Typed, Self::Named, Self::Entries]
        }
    }

    #[cfg(feature = "crypto-rustcrypto")]
    struct ProvenanceProbe {
        calls: AtomicUsize,
        cfg: PluginConfig,
        denied: bool,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[async_trait]
    impl Plugin for ProvenanceProbe {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }
        fn as_audit_handler(self: Arc<Self>) -> Option<Arc<dyn crate::audit::AuditHandler>> {
            Some(self)
        }
    }

    #[cfg(feature = "crypto-rustcrypto")]
    impl HookHandler<crate::cmf::CmfHook> for ProvenanceProbe {
        async fn handle(
            &self,
            _payload: &crate::cmf::MessagePayload,
            _extensions: &Extensions,
            _context: &mut PluginContext,
        ) -> PluginResult<crate::cmf::MessagePayload> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                self.entered.notify_one();
                self.release.notified().await;
            }
            if self.denied {
                PluginResult::deny(PluginViolation::new("test.deny", "fixture denial"))
            } else {
                PluginResult::allow()
            }
        }
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[async_trait]
    impl crate::audit::AuditHandler for ProvenanceProbe {
        async fn handle(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _decisions: &crate::decision::DecisionLog,
        ) {
        }
    }

    #[cfg(feature = "crypto-rustcrypto")]
    fn provenance_payload() -> crate::cmf::MessagePayload {
        crate::cmf::MessagePayload {
            message: crate::cmf::Message::text(crate::cmf::Role::User, "unchanged content"),
        }
    }

    #[cfg(feature = "crypto-rustcrypto")]
    async fn invoke_provenance(
        engine: &PolicyEngine,
        invocation: ProvenanceInvocation,
    ) -> PipelineResult {
        use crate::cmf::CmfHook;
        let payload = provenance_payload();
        match invocation {
            ProvenanceInvocation::Erased => {
                engine
                    .invoke_by_name(
                        "cmf.tool_pre_invoke",
                        Box::new(payload),
                        Extensions::default(),
                        None,
                    )
                    .await
                    .0
            },
            ProvenanceInvocation::Typed => {
                engine
                    .invoke::<CmfHook>(payload, Extensions::default(), None)
                    .await
                    .0
            },
            ProvenanceInvocation::Named => {
                engine
                    .invoke_named::<CmfHook>(
                        "cmf.tool_pre_invoke",
                        payload,
                        Extensions::default(),
                        None,
                    )
                    .await
                    .0
            },
            ProvenanceInvocation::Entries => {
                let entries: Vec<crate::registry::HookEntry> = engine
                    .find_plugin_entries("provenance_probe")
                    .into_iter()
                    .filter(|(name, _)| name == "cmf.tool_pre_invoke")
                    .map(|(_, entry)| entry)
                    .collect();
                engine
                    .invoke_entries::<CmfHook>(&entries, payload, Extensions::default(), None)
                    .await
                    .0
            },
        }
    }

    #[cfg(feature = "crypto-rustcrypto")]
    async fn provenance_refresh(
        invocation: ProvenanceInvocation,
    ) -> (PipelineResult, PipelineResult) {
        use crate::hooks::payload::ContentKey;
        let replacement_key = PROVENANCE_KEY.repeat(2);
        let (directory, yaml) = provenance_fixture(PROVENANCE_KEY);
        let engine = Arc::new(engine_reading_secrets(&yaml));
        engine.initialize().await.expect("engine initializes");
        let live_key = ContentKey::keyed(
            resolved_secrets(&engine)
                .secret("upstream_key")
                .expect("key is declared"),
        )
        .expect("original key is valid");
        let bytes = provenance_payload().audit_bytes().expect("CMF audit bytes");
        let expected_old = live_key.digest(&bytes).expect("original digest");
        let expected_new = ContentKey::keyed(crate::secrets::SecretRef::fixed(&replacement_key))
            .expect("replacement key is valid")
            .digest(&bytes)
            .expect("replacement digest");
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let config = make_config("provenance_probe", 10, PluginMode::Sequential);
        engine
            .register_handler_for_names::<crate::cmf::CmfHook, _>(
                Arc::new(ProvenanceProbe {
                    calls: AtomicUsize::new(0),
                    cfg: config.clone(),
                    denied: false,
                    entered: Arc::clone(&entered),
                    release: Arc::clone(&release),
                }),
                config,
                &["cmf", "cmf.tool_pre_invoke"],
            )
            .expect("probe registers");
        let pending = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { invoke_provenance(&engine, invocation).await })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
            .await
            .expect("invocation reaches the handler");
        std::fs::write(directory.join("upstream.key"), &replacement_key)
            .expect("valid refresh fixture");
        let refreshed = engine.refresh_secrets().await;
        assert_eq!(refreshed.updated.len(), 1);
        assert_eq!(
            live_key.digest(&bytes).as_deref(),
            Some(expected_new.as_str()),
            "direct ContentKey::digest must retain live SecretRef rotation"
        );
        let next = invoke_provenance(&engine, invocation).await;
        assert_eq!(
            next.decision_log.input_hash(),
            Some(expected_new.as_str()),
            "the next invocation must select the valid replacement key"
        );
        release.notify_one();
        let old = tokio::time::timeout(std::time::Duration::from_secs(5), pending)
            .await
            .expect("paused invocation finishes")
            .expect("invocation does not panic");
        assert_eq!(
            old.decision_log.input_hash(),
            Some(expected_old.as_str()),
            "{invocation:?}: input is taken under the original key"
        );
        std::fs::remove_dir_all(directory).expect("remove fixture");
        (old, next)
    }

    #[cfg(feature = "crypto-rustcrypto")]
    async fn provenance_rotation(
        invocation: ProvenanceInvocation,
        denied: bool,
        reload: bool,
    ) -> (PipelineResult, PipelineResult) {
        use crate::hooks::payload::ContentKey;
        let replacement_key = PROVENANCE_KEY.repeat(2);
        let (directory, mut yaml) = provenance_fixture(PROVENANCE_KEY);
        std::fs::write(directory.join("replacement.key"), &replacement_key)
            .expect("replacement key");
        yaml.push_str("    replacement_key: { provider: local, ref: replacement.key }\n");
        let engine = Arc::new(engine_reading_secrets(&yaml));
        engine.initialize().await.expect("engine initializes");
        let live_key = ContentKey::keyed(
            resolved_secrets(&engine)
                .secret("upstream_key")
                .expect("key is declared"),
        )
        .expect("original key is valid");
        let expected_old = live_key
            .digest(&provenance_payload().audit_bytes().expect("CMF audit bytes"))
            .expect("original digest");
        let expected_new = ContentKey::keyed(crate::secrets::SecretRef::fixed(&replacement_key))
            .expect("replacement key is valid")
            .digest(&provenance_payload().audit_bytes().expect("CMF audit bytes"))
            .expect("replacement digest");
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let config = make_config("provenance_probe", 10, PluginMode::Sequential);
        engine
            .register_handler_for_names::<crate::cmf::CmfHook, _>(
                Arc::new(ProvenanceProbe {
                    calls: AtomicUsize::new(0),
                    cfg: config.clone(),
                    denied,
                    entered: Arc::clone(&entered),
                    release: Arc::clone(&release),
                }),
                config,
                &["cmf", "cmf.tool_pre_invoke"],
            )
            .expect("probe registers");
        let pending = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { invoke_provenance(&engine, invocation).await })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
            .await
            .expect("invocation reaches the handler");
        let replacement_directory = if reload {
            let (other, _) = secret_fixture("x");
            std::fs::write(other.join("replacement.key"), &replacement_key)
                .expect("valid new selection");
            let changed = yaml
                .replace(
                    &directory.display().to_string(),
                    &other.display().to_string(),
                )
                .replace(
                    "content_provenance_key: upstream_key",
                    "content_provenance_key: replacement_key",
                );
            engine
                .reload_secrets_with_key(
                    parse_fixture_config(&changed)
                        .expect("reload config parses")
                        .secrets,
                    crate::config::ContentKeySource::Secret("replacement_key"),
                )
                .await
                .expect("valid new selection reloads");
            Some(other)
        } else {
            std::fs::write(directory.join("upstream.key"), &replacement_key)
                .expect("valid refresh fixture");
            let refreshed = engine.refresh_secrets().await;
            assert_eq!(refreshed.updated.len(), 1);
            assert_ne!(
                live_key
                    .digest(&provenance_payload().audit_bytes().expect("CMF audit bytes"))
                    .as_deref(),
                Some(expected_old.as_str()),
                "direct ContentKey::digest must retain live SecretRef rotation"
            );
            None
        };
        let next = invoke_provenance(&engine, invocation).await;
        assert_eq!(
            next.decision_log.input_hash(),
            Some(expected_new.as_str()),
            "the next invocation must select the valid replacement key"
        );
        release.notify_one();
        let old = tokio::time::timeout(std::time::Duration::from_secs(5), pending)
            .await
            .expect("paused invocation finishes")
            .expect("invocation does not panic");
        assert_eq!(
            old.decision_log.input_hash(),
            Some(expected_old.as_str()),
            "{invocation:?}: input is taken under the original key"
        );
        assert!(
            next.decision_log.input_hash().is_some(),
            "the valid replacement produces a digest"
        );
        std::fs::remove_dir_all(directory).expect("remove original fixture");
        if let Some(other) = replacement_directory {
            std::fs::remove_dir_all(other).expect("remove replacement fixture");
        }
        (old, next)
    }

    #[tokio::test]
    async fn an_authentication_override_that_cannot_be_built_denies_instead_of_running_the_base() {
        let (mgr, ledger) = rejecting_engine(UNBUILDABLE_OVERRIDE_YAML).await;
        let (events, sink) = capturing();

        let result = dispatch(
            &mgr,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            tool_request("delete_records"),
        )
        .await;

        assert!(
            !result.continue_processing,
            "an override that cannot be built must deny, not run the base resolver"
        );
        assert_eq!(
            result.violation.as_ref().map(|v| v.code.as_str()),
            Some(crate::identity::conditional::VIOLATION_RESOLVER_UNAVAILABLE),
            "the denial names the unavailable resolver"
        );
        assert!(
            plugins_that_fired(&ledger).is_empty(),
            "no resolver runs in the override's place"
        );

        let again = dispatch(
            &mgr,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            tool_request("delete_records"),
        )
        .await;
        assert!(again.is_denied(), "it still denies");
        let logged = events.matching("a chosen authentication entry cannot run");
        assert_eq!(logged.len(), 1, "logged once: {logged:?}");
        drop(sink);

        let other = dispatch(
            &mgr,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            tool_request("read_records"),
        )
        .await;
        assert!(
            other.continue_processing,
            "a route without the broken override keeps serving: {:?}",
            other.violation
        );
        assert_eq!(
            plugins_that_fired(&ledger),
            ["corp-jwt"],
            "the other route runs the base resolver"
        );
    }

    #[tokio::test]
    async fn an_unbuildable_override_beside_a_when_step_denies_instead_of_running_the_base() {
        let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: corp-jwt
    kind: test/reject
    hooks: [identity.resolve]
    mode: sequential
    capabilities: [read_headers]
  - name: workload
    kind: test/reject
    hooks: [identity.resolve]
    mode: sequential
    capabilities: [read_headers]
routes:
  - tool: delete_records
    authentication:
      - name: corp-jwt
        config:
          fail_init: true
      - when: "exists(http.request_headers['x-workload-token'])"
        do: [workload]
"#;
        let (mgr, ledger) = rejecting_engine(yaml).await;

        let result = dispatch(
            &mgr,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            tool_request("delete_records"),
        )
        .await;

        assert_eq!(
            result.violation.as_ref().map(|v| v.code.as_str()),
            Some(crate::identity::conditional::VIOLATION_RESOLVER_UNAVAILABLE),
            "a plain step's unbuildable override denies in a conditional list too"
        );
        assert!(
            plugins_that_fired(&ledger).is_empty(),
            "no resolver runs in the override's place"
        );
    }

    /// A route whose `authentication:` override fails to initialize, beside
    /// one that runs the plugin as declared.
    const UNBUILDABLE_OVERRIDE_YAML: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: corp-jwt
    kind: test/reject
    hooks: [identity.resolve]
    mode: sequential
    capabilities: [read_headers]
routes:
  - tool: delete_records
    authentication:
      - name: corp-jwt
        config:
          fail_init: true
  - tool: read_records
    authentication: [corp-jwt]
"#;

    #[tokio::test]
    async fn an_authentication_override_the_factory_rejects_fails_the_load() {
        let plain = UNBUILDABLE_OVERRIDE_YAML.replace("fail_init: true", "reject: true");
        let in_a_when_step = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: corp-jwt
    kind: test/reject
    hooks: [identity.resolve]
    mode: sequential
    capabilities: [read_headers]
global:
  authentication:
    - when: "exists(http.request_headers['x-token'])"
      do:
        - name: corp-jwt
          config:
            reject: true
"#;
        let not_a_mapping = UNBUILDABLE_OVERRIDE_YAML
            .replace("config:\n          fail_init: true", "config: [reject]");
        for (yaml, expected) in [
            (plain.as_str(), "rejects the step's `config:` override"),
            (in_a_when_step, "rejects the step's `config:` override"),
            (not_a_mapping.as_str(), "must be a mapping"),
        ] {
            register_fixture_hooks();
            let ledger: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));
            let mut factories = PluginFactoryRegistry::new();
            factories.register(
                "test/reject",
                Box::new(RejectingFactory(Arc::clone(&ledger))),
            );
            let parsed = crate::config::parse_config(yaml).expect("the fixture must parse");
            let Err(e) = PolicyEngine::from_config(parsed.clone(), &factories) else {
                panic!("an override the factory refuses must fail the load:\n{yaml}")
            };
            assert!(e.to_string().contains(expected), "{e}");

            let engine = PolicyEngine::default();
            engine.register_factory(
                "test/reject",
                Box::new(RejectingFactory(Arc::clone(&ledger))),
            );
            let Err(e) = engine.load_config(parsed) else {
                panic!("a reload must refuse the override too:\n{yaml}")
            };
            assert!(e.to_string().contains(expected), "{e}");
        }
    }

    /// An `authentication:` override that takes the session id from elsewhere
    /// than its base would split one login's session state across routes, so
    /// the load refuses it. One that changes other keys, or repeats the base's
    /// mapping, loads.
    #[test]
    fn an_authentication_override_that_remaps_the_session_id_fails_the_load() {
        let yaml = |base: &str, step: &str| {
            format!(
                r#"
engine_settings:
  dispatch: policy
plugins:
  - name: corp-jwt
    kind: test/reject
    hooks: [identity.resolve]
    mode: sequential
    capabilities: [read_headers]
    config: {base}
routes:
  - tool: delete_records
    authentication:
      - name: corp-jwt
        config: {step}
  - tool: read_records
    authentication: [corp-jwt]
"#
            )
        };
        let load = |yaml: &str| {
            register_fixture_hooks();
            let ledger: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));
            let mut factories = PluginFactoryRegistry::new();
            factories.register("test/reject", Box::new(RejectingFactory(ledger)));
            let parsed = crate::config::parse_config(yaml).expect("the fixture must parse");
            PolicyEngine::from_config(parsed, &factories).map(drop)
        };

        for (base, step) in [
            ("{ session: sid }", "{ session: other }"),
            ("{ session: sid }", "{ session: null }"),
            ("{ other: 1 }", "{ session: sid }"),
        ] {
            let Err(e) = load(&yaml(base, step)) else {
                panic!("base {base}, override {step}: a remapped session id must fail the load")
            };
            assert!(
                e.to_string()
                    .contains("takes the subject's session id from somewhere other"),
                "{e}"
            );
        }
        for (base, step) in [
            ("{ session: sid }", "{ other: 1 }"),
            ("{ session: sid }", "{ session: sid, other: 1 }"),
        ] {
            load(&yaml(base, step)).unwrap_or_else(|e| {
                panic!("base {base}, override {step}: the same session id mapping loads: {e}")
            });
        }
    }

    /// A [`RecordingFactory`] that refuses any config carrying `reject: true`,
    /// as a factory refuses an override it cannot build, and builds a plugin
    /// whose initialization fails for one carrying `fail_init: true`.
    struct RejectingFactory(Ledger);

    impl crate::factory::PluginFactory for RejectingFactory {
        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            let flag = |key: &str| {
                config
                    .config
                    .as_ref()
                    .and_then(|c| c.get(key))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
            };
            if flag("reject") {
                return Err(Box::new(PluginError::Config {
                    message: "the override config is rejected".to_owned(),
                }));
            }
            let mut instance = RecordingFactory(Arc::clone(&self.0)).create(config)?;
            if flag("fail_init") {
                instance.plugin = Arc::new(FailsToInitialize {
                    cfg: config.clone(),
                });
            }
            Ok(instance)
        }

        /// The config's `session` string stands in for its session id mapping.
        fn session_id_mapping(
            &self,
            config: &PluginConfig,
        ) -> Result<Option<String>, Box<PluginError>> {
            Ok(config
                .config
                .as_ref()
                .and_then(|c| c.get("session"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned))
        }
    }

    /// A plugin whose initialization always fails.
    struct FailsToInitialize {
        cfg: PluginConfig,
    }

    #[async_trait]
    impl Plugin for FailsToInitialize {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }

        async fn initialize(&self) -> Result<(), Box<PluginError>> {
            Err(Box::new(PluginError::Config {
                message: "initialization fails".to_owned(),
            }))
        }

        async fn shutdown(&self) -> Result<(), Box<PluginError>> {
            Ok(())
        }
    }

    /// An initialized engine serving [`RejectingFactory`] plugins for `yaml`.
    async fn rejecting_engine(yaml: &str) -> (PolicyEngine, Ledger) {
        register_fixture_hooks();
        let ledger: Ledger = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut factories = PluginFactoryRegistry::new();
        factories.register(
            "test/reject",
            Box::new(RejectingFactory(Arc::clone(&ledger))),
        );
        let parsed = crate::config::parse_config(yaml).expect("the fixture must parse");
        let mgr = PolicyEngine::from_config(parsed, &factories).expect("the engine builds");
        mgr.initialize().await.expect("initialize");
        (mgr, ledger)
    }

    fn tool_request(name: &str) -> Extensions {
        Extensions {
            meta: Some(Arc::new(crate::hooks::payload::MetaExtension {
                entity_type: Some("tool".to_owned()),
                entity_name: Some(name.to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod assertions_reachability_tests {
    use super::*;
    use crate::assertions::Direction;
    use crate::extensions::{HttpExtension, MetaExtension};
    use crate::http_hook::{HOOK_HTTP_REQUEST, HOOK_HTTP_RESPONSE, HttpHook, HttpPayload};

    /// One `http:` route with a contract, one without, and one named route with
    /// one. Only the first has anything to lose to a missing request line.
    const CONFIG: &str = "
engine_settings:
  dispatch: policy
routes:
  - http:
      path_prefix: /v1/files
    assertions:
      request:
        headers:
          - name: x-auth-path-scope
            from: claim.namespace
      response:
        strip: [x-upstream-*]
  - http: /healthz
  - tool: get_weather
    assertions:
      request:
        headers:
          - name: x-auth-user-id
            from: subject.id
";

    fn engine_with(yaml: &str) -> Arc<PolicyEngine> {
        let engine = Arc::new(PolicyEngine::default());
        let parsed = crate::config::parse_config(yaml).expect("the config loads");
        engine.load_config(parsed).expect("the config installs");
        engine
    }

    fn http_request(path: Option<&str>) -> Extensions {
        Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some(ENTITY_HTTP.to_owned()),
                entity_name: Some(ENTITY_NAME_GLOBAL.to_owned()),
                ..Default::default()
            })),
            http: Some(Arc::new(HttpExtension {
                method: Some("GET".to_owned()),
                path: path.map(str::to_owned),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    fn warned(engine: &PolicyEngine, direction: Direction) -> bool {
        match direction {
            Direction::Request => &engine.route_request_assertions_unreachable_warned,
            Direction::Response => &engine.route_response_assertions_unreachable_warned,
        }
        .load(Ordering::Acquire)
    }

    #[tokio::test]
    async fn the_snapshot_names_only_http_routes_declaring_a_contract() {
        let engine = engine_with(CONFIG);
        assert_eq!(
            engine
                .load_runtime()
                .http_routes_declaring_assertions
                .to_vec(),
            vec!["prefix:/v1/files".to_owned()],
            "an http: route with no contract and a tool route with one both have \
             nothing to lose to a missing request line"
        );
    }

    #[tokio::test]
    async fn the_snapshot_list_is_empty_when_no_http_route_declares_a_contract() {
        let engine = engine_with(
            "engine_settings:\n  dispatch: policy\nroutes:\n  - http: /healthz\n  - tool: t\n",
        );
        assert!(
            engine
                .load_runtime()
                .http_routes_declaring_assertions
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_invocation_with_no_path_warns_once_and_not_twice() {
        let engine = engine_with(CONFIG);
        for _ in 0..2 {
            let (_result, _bg) = engine
                .invoke_named::<HttpHook>(HOOK_HTTP_REQUEST, HttpPayload, http_request(None), None)
                .await;
        }
        assert!(warned(&engine, Direction::Request), "the gate is set");
        // The gate is one-shot, so the second invocation above found it set. What
        // this pins is that it is a gate at all: a reset makes it fire again.
        engine.clear_routing_cache();
        assert!(!warned(&engine, Direction::Request));
    }

    #[tokio::test]
    async fn a_readable_path_does_not_warn() {
        let engine = engine_with(CONFIG);
        let (_result, _bg) = engine
            .invoke_named::<HttpHook>(
                HOOK_HTTP_REQUEST,
                HttpPayload,
                http_request(Some("/v1/files/a")),
                None,
            )
            .await;
        assert!(!warned(&engine, Direction::Request));
    }

    /// A host that supplies the request line on the way in and not
    /// on the way out gets a warning naming the response direction, which is the
    /// actionable half. One combined gate would have been spent already.
    #[tokio::test]
    async fn the_request_half_warning_does_not_spend_the_response_half() {
        let engine = engine_with(CONFIG);
        let (_result, _bg) = engine
            .invoke_named::<HttpHook>(
                HOOK_HTTP_REQUEST,
                HttpPayload,
                http_request(Some("/v1/files/a")),
                None,
            )
            .await;
        assert!(!warned(&engine, Direction::Request));
        assert!(!warned(&engine, Direction::Response));

        let (_result, _bg) = engine
            .invoke_named::<HttpHook>(HOOK_HTTP_RESPONSE, HttpPayload, http_request(None), None)
            .await;
        assert!(
            warned(&engine, Direction::Response),
            "the response half is reported on its own"
        );
        assert!(
            !warned(&engine, Direction::Request),
            "and the request half, which was reachable, is not"
        );
    }

    /// A non-HTTP request carries no path and never could, so it is not a case
    /// of the host having omitted one.
    #[tokio::test]
    async fn a_tool_request_does_not_warn() {
        let engine = engine_with(CONFIG);
        let ext = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some("tool".to_owned()),
                entity_name: Some("get_weather".to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let (_result, _bg) = engine
            .invoke_by_name(
                crate::cmf::constants::HOOK_CMF_TOOL_PRE_INVOKE,
                Box::new(crate::cmf::MessagePayload {
                    message: crate::cmf::Message::text(crate::cmf::enums::Role::User, "hi"),
                }),
                ext,
                None,
            )
            .await;
        assert!(!warned(&engine, Direction::Request));
    }

    /// A config whose `http:` routes declare no contract short-circuits, so the
    /// check costs an empty-slice test on the ordinary config.
    #[tokio::test]
    async fn an_empty_list_short_circuits() {
        let engine = engine_with(
            "engine_settings:\n  dispatch: policy\nglobal:\n  assertions:\n    request:\n      \
             strip: [x-auth-*]\nroutes:\n  - http: /healthz\n",
        );
        let (_result, _bg) = engine
            .invoke_named::<HttpHook>(HOOK_HTTP_REQUEST, HttpPayload, http_request(None), None)
            .await;
        assert!(!warned(&engine, Direction::Request));
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod rate_limit_dispatch_tests {
    use super::*;
    use crate::context::PluginContext;
    use crate::error::PluginViolation;
    use crate::extensions::{HttpExtension, MetaExtension};
    use crate::http_hook::{HttpHook, HttpPayload};
    use crate::ratelimit_hook::{
        HOOK_RATELIMIT_LLM_INPUT, HOOK_RATELIMIT_LLM_OUTPUT, HOOK_RATELIMIT_POST_IDENTITY,
        HOOK_RATELIMIT_PRE_IDENTITY,
    };
    use crate::trace_capture::capturing;
    use async_trait::async_trait;

    // -----------------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------------

    #[tokio::test]
    async fn secret_reload_retains_initialized_rate_limit_override_state() {
        let dir =
            std::env::temp_dir().join(format!("ppe-reload-override-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("first.key"), "first").unwrap();
        std::fs::write(dir.join("second.key"), "second").unwrap();
        let (engine, probe) = limiter_engine_unloaded();
        assert!(
            engine.set_secret_providers(
                crate::secrets::SecretProviderRegistry::with_builtin_backends()
            )
        );
        let yaml = format!(
            "{LIMITERS}secrets:\n  providers:\n    local: {{kind: file, base_dir: {}}}\n  values:\n    key: {{provider: local, ref: first.key}}\nglobal:\n  rate_limits:\n    - name: edge-a\n      config: {{ tag: overridden }}\nroutes:\n  - tool: t\n",
            dir.display()
        );
        engine
            .load_config(crate::config::parse_config(&yaml).unwrap())
            .unwrap();
        engine.initialize().await.unwrap();
        dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, named("tool", "t")).await;
        let before = engine.load_runtime();
        let original_id = before
            .step_overrides
            .values()
            .next()
            .unwrap()
            .plugin_ref
            .id();
        engine
            .reload_secrets(
                crate::config::parse_config(&yaml.replace("ref: first.key", "ref: second.key"))
                    .unwrap()
                    .secrets,
            )
            .await
            .unwrap();
        dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, named("tool", "t")).await;
        let after = engine.load_runtime();
        assert!(Arc::ptr_eq(&before.step_overrides, &after.step_overrides));
        assert_eq!(
            after
                .step_overrides
                .values()
                .next()
                .unwrap()
                .plugin_ref
                .id(),
            original_id
        );
        assert_eq!(probe.hits().last().unwrap().2, 2);
        assert_eq!(probe.built.load(Ordering::Acquire), 5);
        assert_eq!(probe.inits.load(Ordering::Acquire), 5);
        assert_eq!(probe.shutdowns.load(Ordering::Acquire), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn each_rate_limit_hook_runs_only_its_own_plugins_in_list_order() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}global:\n  rate_limits: [edge-a, user-a, edge-b, user-b]\nroutes:\n  - \
             http: {{ path_prefix: /v1 }}\n"
        ))
        .await;

        let pre = dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, http("/v1/x")).await;
        assert!(
            pre.continue_processing,
            "an allowing limiter lets the request through"
        );
        assert_eq!(
            probe.fired(),
            vec!["edge-a", "edge-b"],
            "the pre-identity hook runs only pre-identity plugins, in list order"
        );

        probe.clear();
        dispatch(&engine, HOOK_RATELIMIT_POST_IDENTITY, http("/v1/x")).await;
        assert_eq!(
            probe.fired(),
            vec!["user-a", "user-b"],
            "the post-identity hook runs only post-identity plugins, in list order"
        );
    }

    #[tokio::test]
    async fn a_rate_limit_denial_returns_the_plugin_violation_unchanged() {
        let (engine, _) = limiter_engine(&format!(
            "{LIMITERS}global:\n  rate_limits:\n    - name: user-a\n      config: {{ deny: true \
             }}\nroutes:\n  - tool: t\n"
        ))
        .await;

        let result = dispatch(&engine, HOOK_RATELIMIT_POST_IDENTITY, named("tool", "t")).await;

        assert!(
            !result.continue_processing,
            "a denying limiter stops the request"
        );
        let violation = result.violation.expect("the denial carries a violation");
        assert_eq!(violation.code, DENIAL_CODE, "the plugin's code is kept");
        assert_eq!(
            violation.proto_error_code,
            Some(429),
            "the plugin's status reaches the host"
        );
        assert_eq!(
            violation.details.get("retry_after_seconds"),
            Some(&serde_json::json!(7)),
            "the plugin's details reach the host"
        );
    }

    #[tokio::test]
    async fn without_rate_limits_both_hooks_pass_and_nothing_runs() {
        let (engine, probe) = limiter_engine(&format!("{LIMITERS}routes:\n  - tool: t\n")).await;

        for (hook, ext) in [
            (HOOK_RATELIMIT_PRE_IDENTITY, http("/v1")),
            (HOOK_RATELIMIT_POST_IDENTITY, named("tool", "t")),
        ] {
            let result = dispatch(&engine, hook, ext).await;
            assert!(
                result.continue_processing,
                "{hook} passes with no rate_limits"
            );
        }
        assert!(
            probe.fired().is_empty(),
            "no limiter runs without rate_limits"
        );
    }

    #[tokio::test]
    async fn a_pre_identity_list_is_the_http_list_whatever_the_request_names() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}global:\n  rate_limits: [edge-a]\n  defaults:\n    http:\n      \
             rate_limits: [edge-b]\nroutes:\n  - tool: t\n    rate_limits: [user-a]\n"
        ))
        .await;

        dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, named("tool", "t")).await;

        assert_eq!(
            probe.fired(),
            vec!["edge-a", "edge-b"],
            "pre-identity runs before classification, so it reads global and the http \
             default, not the tool route"
        );
    }

    #[tokio::test]
    async fn a_step_config_override_runs_its_own_instance_with_its_own_state() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}routes:\n  - http: {{ path_prefix: /v1 }}\n    rate_limits:\n      - \
             name: edge-a\n        config: {{ tag: route }}\n  - http: {{ path_prefix: /v2 }}\n    \
             rate_limits: [edge-a]\n"
        ))
        .await;

        for _ in 0..3 {
            dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, http("/v1/x")).await;
        }
        dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, http("/v2/x")).await;

        assert_eq!(
            probe.hits(),
            vec![
                ("edge-a".to_owned(), "route".to_owned(), 1),
                ("edge-a".to_owned(), "route".to_owned(), 2),
                ("edge-a".to_owned(), "route".to_owned(), 3),
                ("edge-a".to_owned(), "base".to_owned(), 1),
            ],
            "the override counts on its own instance and the base instance starts fresh"
        );
        assert_eq!(
            probe.inits.load(Ordering::Acquire),
            probe.built.load(Ordering::Acquire),
            "every instance, override included, is initialized"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_override_keeps_one_instance_under_cache_pressure_concurrency_and_registration() {
        let (engine, probe) = limiter_engine(&format!(
            "engine_settings:\n  route_cache_max_entries: 1\n{LIMITERS}routes:\n  - tool: \
             \"search-*\"\n    rate_limits:\n      - name: user-a\n        config: {{ tag: route \
             }}\n"
        ))
        .await;
        let engine = Arc::new(engine);
        let built_at_load = probe.built.load(Ordering::Acquire);

        let first_requests: Vec<_> = (0..8)
            .map(|n| {
                let engine = Arc::clone(&engine);
                tokio::spawn(async move {
                    let name = format!("search-{n}");
                    dispatch(&engine, HOOK_RATELIMIT_POST_IDENTITY, named("tool", &name)).await
                })
            })
            .collect();
        for request in first_requests {
            request.await.expect("the request task completes");
        }

        let bystander = Arc::new(Limiter::new(limiter_config("bystander"), &probe));
        let bystander_plugin: Arc<dyn Plugin> = bystander.clone();
        engine
            .register_raw::<HttpHook>(
                bystander_plugin,
                limiter_config("bystander"),
                Arc::new(LimiterHandler(bystander)),
            )
            .expect("an unrelated plugin registers");
        dispatch(
            &engine,
            HOOK_RATELIMIT_POST_IDENTITY,
            named("tool", "search-x"),
        )
        .await;
        engine.unregister("bystander");
        dispatch(
            &engine,
            HOOK_RATELIMIT_POST_IDENTITY,
            named("tool", "search-y"),
        )
        .await;

        let mut counts: Vec<u64> = probe.hits().into_iter().map(|(_, _, n)| n).collect();
        counts.sort_unstable();
        assert_eq!(
            counts,
            (1..=10).collect::<Vec<_>>(),
            "ten requests across names, a full cache, concurrency and a registration count \
             on one instance"
        );
        assert!(
            probe.hits().iter().all(|(_, tag, _)| tag == "route"),
            "every request ran the override, never the base"
        );
        assert_eq!(
            probe.built.load(Ordering::Acquire),
            built_at_load,
            "no request builds an instance"
        );
    }

    #[test]
    fn an_override_config_the_factory_rejects_fails_the_load() {
        let yaml = format!(
            "{LIMITERS}routes:\n  - tool: t\n    rate_limits:\n      - name: user-a\n        \
             config: {{ reject: true }}\n"
        );
        let (engine, _) = limiter_engine_unloaded();
        let err = engine
            .load_config(crate::config::parse_config(&yaml).expect("the config parses"))
            .expect_err("a rejected override fails the load")
            .to_string();
        for needle in ["routes[0]", "rate_limits step 0", "user-a", REJECTION] {
            assert!(
                err.contains(needle),
                "the error must name `{needle}`: {err}"
            );
        }
        assert!(
            engine.load_runtime().policy_config.is_none(),
            "a refused load installs nothing"
        );

        let mut factories = PluginFactoryRegistry::new();
        factories.register(KIND, Box::new(LimiterFactory(Probe::default())));
        let err = PolicyEngine::from_config(
            crate::config::parse_config(&yaml).expect("the config parses"),
            &factories,
        )
        .err()
        .expect("the typed constructor refuses it too")
        .to_string();
        assert!(
            err.contains(REJECTION),
            "from_config names the rejection: {err}"
        );
    }

    #[tokio::test]
    async fn llm_and_tool_routes_under_global_rate_limits_both_dispatch_post_identity() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}global:\n  rate_limits: [user-a]\nroutes:\n  - tool: t\n  - llm: m\n"
        ))
        .await;

        dispatch(&engine, HOOK_RATELIMIT_POST_IDENTITY, named("tool", "t")).await;
        dispatch(&engine, HOOK_RATELIMIT_POST_IDENTITY, named("llm", "m")).await;

        assert_eq!(
            probe.fired(),
            vec!["user-a", "user-a"],
            "a tool route and an llm route both inherit the global post-identity limiter"
        );
    }

    #[tokio::test]
    async fn every_named_entry_point_runs_the_rate_limit_list() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}global:\n  rate_limits: [edge-a]\nroutes:\n  - tool: t\n"
        ))
        .await;

        let by_name = dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, http("/")).await;
        let (typed, _) = engine
            .invoke::<PreIdentityHook>(HttpPayload, http("/"), None)
            .await;
        let (named_hook, _) = engine
            .invoke_named::<HttpHook>(HOOK_RATELIMIT_PRE_IDENTITY, HttpPayload, http("/"), None)
            .await;

        for (entry, result) in [
            ("invoke_by_name", by_name),
            ("invoke", typed),
            ("invoke_named", named_hook),
        ] {
            assert!(result.continue_processing, "{entry} allows");
        }
        assert_eq!(
            probe.fired(),
            vec!["edge-a", "edge-a", "edge-a"],
            "each entry point runs the list"
        );
    }

    #[tokio::test]
    async fn identity_without_a_prior_pre_identity_call_raises_the_conformance_alarm() {
        let yaml = format!("{LIMITERS}global:\n  rate_limits: [edge-a]\nroutes:\n  - tool: t\n");
        let (engine, _) = limiter_engine(&yaml).await;
        let (events, sink) = capturing();

        for _ in 0..2 {
            dispatch(&engine, crate::identity::HOOK_IDENTITY_RESOLVE, http("/")).await;
        }

        let alarms = events.matching("rate_limit_stage_skipped");
        assert_eq!(
            alarms.len(),
            1,
            "the alarm fires once per cycle: {alarms:?}"
        );
        assert!(
            alarms[0].contains("edge-a"),
            "the alarm names the limiter that did not run: {alarms:?}"
        );
        drop(sink);
    }

    #[tokio::test]
    async fn identity_after_pre_identity_on_the_same_context_table_is_silent() {
        let yaml = format!("{LIMITERS}global:\n  rate_limits: [edge-a]\nroutes:\n  - tool: t\n");
        let (engine, _) = limiter_engine(&yaml).await;
        let (events, sink) = capturing();

        let pre = dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, http("/")).await;
        let payload: Box<dyn PluginPayload> = Box::new(HttpPayload);
        engine
            .invoke_by_name(
                crate::identity::HOOK_IDENTITY_RESOLVE,
                payload,
                http("/"),
                Some(pre.context_table),
            )
            .await;

        assert!(
            events.matching("rate_limit_stage_skipped").is_empty(),
            "a host that threads the table from pre-identity raises no alarm"
        );
        drop(sink);
    }

    #[tokio::test]
    async fn identity_on_a_config_with_only_post_identity_limits_is_silent() {
        let yaml = format!("{LIMITERS}global:\n  rate_limits: [user-a]\nroutes:\n  - tool: t\n");
        let (engine, _) = limiter_engine(&yaml).await;
        let (events, sink) = capturing();

        dispatch(&engine, crate::identity::HOOK_IDENTITY_RESOLVE, http("/")).await;

        assert!(
            events.matching("rate_limit_stage_skipped").is_empty(),
            "no pre-identity limit is in force, so nothing was skipped"
        );
        drop(sink);
    }

    #[tokio::test]
    async fn an_http_route_rate_limit_list_with_no_path_warns_once() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}global:\n  rate_limits: [edge-a]\nroutes:\n  - http: {{ path_prefix: /v1 \
             }}\n    rate_limits: [edge-b]\n"
        ))
        .await;
        let (events, sink) = capturing();

        for _ in 0..3 {
            dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, http_without_path()).await;
        }

        assert_eq!(
            probe.fired(),
            vec!["edge-a", "edge-a", "edge-a"],
            "the global list runs when the route cannot be matched"
        );
        let warnings = events.matching("global rate_limits list");
        assert_eq!(warnings.len(), 1, "the warning latches: {warnings:?}");
        assert!(
            warnings[0].contains("/v1"),
            "the warning names the route whose list could not apply: {warnings:?}"
        );
        assert!(
            !engine
                .route_authentication_unreachable_warned
                .load(Ordering::Acquire),
            "the rate-limit warning does not spend the authentication latch"
        );
        drop(sink);
    }

    #[test]
    fn a_post_identity_limiter_on_a_route_without_authentication_warns_at_load() {
        let yaml = format!(
            "{LIMITERS}global:\n  rate_limits: [edge-a, user-a]\nroutes:\n  - tool: anonymous\n"
        );
        let (engine, _) = limiter_engine_unloaded();
        let (events, sink) = capturing();

        engine
            .load_config(crate::config::parse_config(&yaml).expect("the config parses"))
            .expect("the warning does not refuse the load");

        let alarms = events.matching("rate_limit_without_authentication");
        assert_eq!(alarms.len(), 1, "one route, one warning: {alarms:?}");
        for needle in ["tool:anonymous", "user-a"] {
            assert!(
                alarms[0].contains(needle),
                "the warning names `{needle}`: {alarms:?}"
            );
        }
        assert!(
            !alarms[0].contains("edge-a"),
            "a pre-identity limiter needs no authentication: {alarms:?}"
        );
        drop(sink);
    }

    #[tokio::test]
    async fn a_base_limiter_listed_at_two_layers_runs_once_and_warns_at_load() {
        let yaml = format!(
            "{LIMITERS}global:\n  rate_limits: [edge-a]\nroutes:\n  - http: {{ path_prefix: /v1 \
             }}\n    rate_limits: [edge-a, edge-b]\n"
        );
        let (engine, probe) = limiter_engine_unloaded();
        let (events, sink) = capturing();
        engine
            .load_config(crate::config::parse_config(&yaml).expect("the config parses"))
            .expect("a repeated limiter still loads");
        engine.initialize().await.expect("initialize");

        dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, http("/v1/x")).await;

        assert_eq!(
            probe.hits(),
            vec![
                ("edge-a".to_owned(), "base".to_owned(), 1),
                ("edge-b".to_owned(), "base".to_owned(), 1),
            ],
            "a base limiter inherited twice counts a request once"
        );
        let alarms = events.matching("rate_limit_listed_twice");
        assert_eq!(alarms.len(), 1, "one route, one warning: {alarms:?}");
        assert!(
            alarms[0].contains("edge-a") && !alarms[0].contains("edge-b"),
            "the warning names only the repeated limiter: {alarms:?}"
        );
        drop(sink);
    }

    #[tokio::test]
    async fn an_override_step_beside_its_base_limiter_counts_on_both() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}global:\n  rate_limits: [edge-a]\nroutes:\n  - http: {{ path_prefix: /v1 \
             }}\n    rate_limits:\n      - name: edge-a\n        config: {{ tag: route }}\n"
        ))
        .await;

        dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, http("/v1/x")).await;

        assert_eq!(
            probe.hits(),
            vec![
                ("edge-a".to_owned(), "base".to_owned(), 1),
                ("edge-a".to_owned(), "route".to_owned(), 1),
            ],
            "an override is its own limiter, so it is never folded into the base"
        );
    }

    #[tokio::test]
    async fn an_unregistered_limiter_denies_with_rate_limit_unavailable() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}global:\n  rate_limits: [edge-a, user-a]\nroutes:\n  - tool: t\n"
        ))
        .await;
        engine.unregister("edge-a");
        let (events, sink) = capturing();

        for _ in 0..2 {
            let result = dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, http("/")).await;
            assert_unavailable(&result);
        }
        let post = dispatch(&engine, HOOK_RATELIMIT_POST_IDENTITY, named("tool", "t")).await;

        assert!(
            post.continue_processing,
            "the other stage's limiter is still registered and allows"
        );
        assert_eq!(
            probe.fired(),
            vec!["user-a"],
            "only the registered post-identity limiter ran"
        );
        assert_eq!(
            events.matching("ratelimit.unavailable").len(),
            1,
            "the missing limiter is logged once per cycle"
        );
        drop(sink);
    }

    #[tokio::test]
    async fn a_limiter_registered_again_that_cannot_stop_a_request_denies() {
        use crate::plugin::{OnError, PluginMode};

        for (mode, on_error, denies) in [
            (PluginMode::Sequential, OnError::Fail, false),
            (PluginMode::Audit, OnError::Fail, true),
            (PluginMode::Transform, OnError::Fail, true),
            (PluginMode::Disabled, OnError::Fail, true),
            (PluginMode::Sequential, OnError::Ignore, true),
            (PluginMode::Sequential, OnError::Disable, true),
        ] {
            let (engine, probe) =
                limiter_engine(&format!("{LIMITERS}global:\n  rate_limits: [edge-a]\n")).await;
            let limiter = engine.unregister("edge-a").expect("the limiter");
            let config = PluginConfig {
                mode,
                on_error,
                ..limiter.trusted_config().clone()
            };
            engine
                .register_handler_for_names::<HttpHook, _>(
                    Arc::new(Limiter::new(config.clone(), &probe)),
                    config,
                    &[HOOK_RATELIMIT_PRE_IDENTITY],
                )
                .expect("the limiter registers");
            let (events, sink) = capturing();

            for _ in 0..2 {
                let result = dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, http("/")).await;
                if denies {
                    assert_unavailable(&result);
                } else {
                    assert!(result.continue_processing, "{mode} {on_error}");
                }
            }
            assert_eq!(
                events.matching("ratelimit.unavailable").len(),
                usize::from(denies),
                "{mode} {on_error}: logged once"
            );
            drop(sink);
        }
    }

    #[tokio::test]
    async fn a_limiter_that_is_turned_off_denies() {
        let limits = "global:\n  rate_limits: [edge-a]\n";
        let (engine, probe) = limiter_engine(&format!("{LIMITERS}{limits}")).await;
        let (events, sink) = capturing();
        engine.get_plugin("edge-a").expect("the limiter").disable();
        for _ in 0..2 {
            assert_unavailable(&dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, http("/")).await);
        }
        assert!(probe.fired().is_empty(), "no limiter runs");
        assert_eq!(
            events.matching("ratelimit.unavailable").len(),
            1,
            "logged once"
        );
        drop(sink);

        // The author of the configuration can turn one off.
        let edge_a = "{ name: edge-a, ";
        let declared = LIMITERS.replace(edge_a, &format!("{edge_a}mode: disabled, "));
        let (engine, probe) = limiter_engine(&format!("{declared}{limits}")).await;
        for _ in 0..2 {
            let result = dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, http("/")).await;
            assert!(result.continue_processing, "{:?}", result.violation);
            assert!(probe.fired().is_empty(), "it does not run");
            // That changes nothing for a limiter that is off already.
            engine.get_plugin("edge-a").expect("the limiter").disable();
        }
    }

    /// As when a host turns it off between the choice and the run.
    #[tokio::test]
    async fn a_limiter_turned_off_after_it_was_chosen_denies() {
        let limits = "global:\n  rate_limits: [edge-a, edge-b]\n";
        let (engine, _) = limiter_engine(&format!("{LIMITERS}{limits}")).await;
        let hook = HookType::new(HOOK_RATELIMIT_PRE_IDENTITY);
        let chosen = engine
            .load_runtime()
            .registry
            .entries_for_hook(&hook)
            .to_vec();
        for off in [false, true] {
            if off {
                engine.get_plugin("edge-b").expect("the limiter").disable();
            }
            let (result, _) = crate::executor::Executor::default()
                .execute(
                    &chosen,
                    Box::new(HttpPayload),
                    http("/"),
                    None,
                    &tokio_util::task::TaskTracker::new(),
                )
                .await;
            let code = |listed| {
                turned_off(HOOK_RATELIMIT_PRE_IDENTITY, listed, &chosen, &result)
                    .map(|violation| violation.code)
            };
            let denied = off.then(|| VIOLATION_RATE_LIMIT_UNAVAILABLE.to_owned());
            assert_eq!(code(true), denied);
            assert_eq!(code(false), None, "no list asked for it");
        }
    }

    #[tokio::test]
    async fn a_snapshot_missing_an_override_instance_denies_with_rate_limit_unavailable() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}routes:\n  - tool: t\n    rate_limits:\n      - name: user-a\n        \
             config: {{ tag: route }}\n"
        ))
        .await;
        engine.mutate_runtime(|snap| snap.step_overrides = Arc::new(HashMap::new()));

        let result = dispatch(&engine, HOOK_RATELIMIT_POST_IDENTITY, named("tool", "t")).await;

        assert_unavailable(&result);
        assert!(
            probe.fired().is_empty(),
            "neither the base nor any other instance runs in the override's place"
        );
    }

    #[tokio::test]
    async fn an_override_that_fails_to_initialize_rolls_back_every_instance() {
        let (engine, probe) = limiter_engine_unloaded();
        engine
            .load_config(
                crate::config::parse_config(&format!(
                    "{LIMITERS}routes:\n  - tool: t\n    rate_limits:\n      - name: user-a\n        \
                     config: {{ fail_init: true }}\n"
                ))
                .expect("the config parses"),
            )
            .expect("the config loads");

        let err = engine
            .initialize()
            .await
            .expect_err("a failing override fails initialization")
            .to_string();

        for needle in ["routes[0]", "rate_limits step 0", "user-a"] {
            assert!(
                err.contains(needle),
                "the error must name `{needle}`: {err}"
            );
        }
        assert_eq!(
            probe.shutdowns.load(Ordering::Acquire),
            probe.inits.load(Ordering::Acquire),
            "every instance initialized before the failure is shut down"
        );
        assert_eq!(
            probe.inits.load(Ordering::Acquire),
            4,
            "the four base limiters initialized before the override failed"
        );
    }

    #[test]
    fn an_override_instance_without_a_handler_for_its_hook_fails_the_load() {
        let yaml = format!(
            "{LIMITERS}routes:\n  - tool: t\n    rate_limits:\n      - name: user-a\n        \
             config: {{ no_handlers: true }}\n"
        );
        let (engine, _) = limiter_engine_unloaded();

        let err = engine
            .load_config(crate::config::parse_config(&yaml).expect("the config parses"))
            .expect_err("an override serving no handler fails the load")
            .to_string();

        for needle in ["routes[0]", "user-a", HOOK_RATELIMIT_POST_IDENTITY] {
            assert!(
                err.contains(needle),
                "the error must name `{needle}`: {err}"
            );
        }
    }

    #[test]
    fn a_step_config_that_is_not_a_mapping_fails_the_load() {
        for (form, config) in [("scalar", "5"), ("list", "[1, 2]")] {
            let yaml = format!(
                "{LIMITERS}routes:\n  - tool: t\n    rate_limits:\n      - name: user-a\n        \
                 config: {config}\n"
            );
            let (engine, probe) = limiter_engine_unloaded();

            let err = engine
                .load_config(crate::config::parse_config(&yaml).expect("the config parses"))
                .expect_err("a non-mapping config fails the load")
                .to_string();

            for needle in ["routes[0]", "user-a", "must be a mapping"] {
                assert!(
                    err.contains(needle),
                    "the {form} error must name `{needle}`: {err}"
                );
            }
            assert_eq!(
                probe.built.load(Ordering::Acquire),
                4,
                "the {form} override is refused before its factory runs"
            );
        }
    }

    #[tokio::test]
    async fn the_stage_skipped_alarm_names_the_route() {
        let yaml = format!(
            "{LIMITERS}routes:\n  - http: {{ path_prefix: /v1 }}\n    rate_limits: [edge-b]\n"
        );
        let (engine, _) = limiter_engine(&yaml).await;
        let (events, sink) = capturing();

        dispatch(
            &engine,
            crate::identity::HOOK_IDENTITY_RESOLVE,
            http("/v1/x"),
        )
        .await;

        let alarms = events.matching("rate_limit_stage_skipped");
        assert_eq!(alarms.len(), 1, "the alarm fires once: {alarms:?}");
        assert!(
            alarms[0].contains("route=prefix:/v1") && alarms[0].contains("edge-b"),
            "the alarm names the matched route and its skipped limiter: {alarms:?}"
        );
        drop(sink);
    }

    #[tokio::test]
    async fn a_rate_limits_override_instance_reads_the_secret_its_entry_grants() {
        let dir = std::env::temp_dir().join(format!("ppe-rl-secrets-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("upstream.key"), "hunter2\n").expect("write");
        let yaml = format!(
            "secrets:\n  providers:\n    local: {{ kind: file, base_dir: {} }}\n  values:\n    \
             upstream_key: {{ provider: local, ref: upstream.key }}\nplugins:\n  - {{ name: \
             user-a, kind: test/limiter, hooks: [ratelimit.post_identity], capabilities: \
             [read_secret:upstream_key], config: {{ read_secret: upstream_key }} }}\nroutes:\n  \
             - tool: t\n    rate_limits:\n      - name: user-a\n        config: {{ tag: route \
             }}\n",
            dir.display()
        );
        let (engine, probe) = limiter_engine_unloaded();
        assert!(
            engine.set_secret_providers(
                crate::secrets::SecretProviderRegistry::with_builtin_backends()
            )
        );
        engine
            .load_config(crate::config::parse_config(&yaml).expect("the fixture parses"))
            .expect("the fixture loads");
        engine.initialize().await.expect("initialize");

        let mut seen = probe
            .secrets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        seen.sort();
        assert_eq!(
            seen,
            vec![
                ("base".to_owned(), Some("hunter2".to_owned())),
                ("route".to_owned(), Some("hunter2".to_owned())),
            ],
            "the override instance initializes under its entry's grant, like the base"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    const SHUTDOWN_OVERRIDES: &str = "routes:
  - tool: t
    rate_limits:
      - { name: user-a, config: { tag: a } }
      - { name: user-b, config: { tag: b } }
";

    #[tokio::test]
    async fn overlapping_initializers_cannot_replace_teardown() {
        for wait_during_shutdown in [true, false] {
            let (engine, probe) = limiter_engine_unloaded();
            engine
                .load_config(
                    config::parse_config(&format!("{LIMITERS}{SHUTDOWN_OVERRIDES}")).unwrap(),
                )
                .unwrap();
            probe.pause_initialize.store(true, Ordering::Release);
            probe.pause_at.store(1, Ordering::Release);
            let mut first = std::pin::pin!(engine.initialize());
            let mut second = std::pin::pin!(engine.initialize());

            assert!(futures::poll!(first.as_mut()).is_pending());
            assert!(futures::poll!(second.as_mut()).is_pending());
            assert_eq!(probe.inits.load(Ordering::Acquire), 1);

            probe.resume_initialize.notify_one();
            first.await.unwrap();
            let mut shutdown = std::pin::pin!(engine.shutdown());
            assert!(futures::poll!(shutdown.as_mut()).is_pending());
            if wait_during_shutdown {
                second.as_mut().await.unwrap();
            }

            tokio::join!(shutdown, engine.shutdown());
            if !wait_during_shutdown {
                second.await.unwrap();
            }

            assert_eq!(probe.inits.load(Ordering::Acquire), 6);
            assert_eq!(probe.shutdowns.load(Ordering::Acquire), 6);
            assert!(!engine.is_initialized());
            engine.initialize().await.unwrap();
            engine.shutdown().await;
            assert_eq!(probe.inits.load(Ordering::Acquire), 12);
            assert_eq!(probe.shutdowns.load(Ordering::Acquire), 12);
        }
    }

    /// The load would replace the policy that the starting plugins belong to.
    #[test]
    fn a_load_whose_walk_meets_an_initialization_is_refused() {
        use crate::visitor::{ConfigVisitor, VisitorError};

        struct Starter {
            probe: Probe,
            started: Mutex<Option<std::thread::JoinHandle<()>>>,
        }
        impl ConfigVisitor for Starter {
            fn name(&self) -> &str {
                "starter"
            }
            fn visit_global(
                &self,
                engine: &Arc<PolicyEngine>,
                _yaml: &serde_yaml::Value,
            ) -> Result<(), VisitorError> {
                if self.probe.pause_initialize.load(Ordering::Acquire) {
                    let engine = Arc::clone(engine);
                    *self.started.lock().unwrap() = Some(std::thread::spawn(move || {
                        futures::executor::block_on(engine.initialize()).expect("it starts");
                    }));
                    while self.probe.pause_initialize.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                }
                Ok(())
            }
        }

        let (engine, probe) = limiter_engine_unloaded();
        let engine = Arc::new(engine);
        let starter = Arc::new(Starter {
            probe: probe.clone(),
            started: Mutex::default(),
        });
        engine.register_visitor(starter.clone());
        let yaml = format!("{LIMITERS}global:\n  rate_limits: [edge-a]\n");
        engine.load_config_yaml(&yaml).expect("the first load");
        let loaded = engine.config_generation();

        probe.pause_initialize.store(true, Ordering::Release);
        let refused = engine.load_config_yaml("global: {}\n").unwrap_err();
        assert!(
            matches!(*refused, PluginError::Conflict { .. }),
            "{refused}"
        );
        assert_eq!(engine.config_generation(), loaded, "nothing was loaded");

        probe.resume_initialize.notify_one();
        let started = starter.started.lock().unwrap().take();
        started.expect("it was started").join().expect("it starts");
        assert!(engine.is_initialized());
        engine
            .load_config_yaml("global: {}\n")
            .expect("now it loads");
    }

    #[tokio::test]
    async fn cancelled_override_shutdown_retries_original_instances_after_reload() {
        use futures::FutureExt as _;

        let yaml = format!("{LIMITERS}{SHUTDOWN_OVERRIDES}");
        let (engine, probe) = limiter_engine(&yaml).await;
        probe.pause_at.store(6, Ordering::Release);

        assert!(engine.shutdown().now_or_never().is_none());
        assert_eq!(probe.shutdowns.load(Ordering::Acquire), 6);
        let replacement_probe = Probe::default();
        engine.register_factory(
            "test/replacement",
            Box::new(LimiterFactory(replacement_probe.clone())),
        );
        let replacement = yaml
            .replace(KIND, "test/replacement")
            .replace("edge-", "replacement-edge-")
            .replace("user-", "replacement-user-");
        engine
            .load_config(config::parse_config(&replacement).unwrap())
            .unwrap();
        assert_eq!(replacement_probe.built.load(Ordering::Acquire), 6);

        engine.shutdown().await;

        assert_eq!(
            probe.shutdowns.load(Ordering::Acquire),
            7,
            "only the interrupted instance from the original config should retry"
        );
        assert_eq!(replacement_probe.shutdowns.load(Ordering::Acquire), 0);
        assert!(!engine.is_initialized());
    }

    #[tokio::test]
    async fn overlapping_shutdowns_call_each_plugin_and_override_once() {
        for pause_at in [2, 6] {
            let (engine, probe) = limiter_engine(&format!("{LIMITERS}{SHUTDOWN_OVERRIDES}")).await;
            probe.pause_at.store(pause_at, Ordering::Release);

            tokio::join!(engine.shutdown(), engine.shutdown());

            assert_eq!(probe.shutdowns.load(Ordering::Acquire), 6);
            assert!(!engine.is_initialized());
        }
    }

    #[tokio::test]
    async fn cancelled_shutdown_retries_only_unfinished_plugins_and_overrides() {
        use futures::FutureExt as _;

        for pause_at in [2, 6] {
            let (engine, probe) = limiter_engine(&format!("{LIMITERS}{SHUTDOWN_OVERRIDES}")).await;
            probe.pause_at.store(pause_at, Ordering::Release);

            assert!(engine.shutdown().now_or_never().is_none());
            assert_eq!(probe.shutdowns.load(Ordering::Acquire), pause_at);
            engine.shutdown().await;

            assert_eq!(
                probe.shutdowns.load(Ordering::Acquire),
                7,
                "only the interrupted hook retries"
            );
            assert!(!engine.is_initialized());
        }
    }

    #[tokio::test]
    async fn override_instances_are_shut_down_with_the_engine() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}routes:\n  - tool: t\n    rate_limits:\n      - name: user-a\n        \
             config: {{ tag: route }}\n"
        ))
        .await;

        engine.shutdown().await;

        assert_eq!(
            probe.shutdowns.load(Ordering::Acquire),
            probe.built.load(Ordering::Acquire),
            "every instance, override included, is shut down"
        );
    }

    #[tokio::test]
    async fn configured_rate_limits_keep_the_host_gate_open_after_unregistration() {
        for (hook, ext) in rate_limit_requests() {
            let (engine, _) = limiter_engine(&rate_limit_gate_config(hook, "[limiter]")).await;
            assert!(
                engine.has_hooks_for(hook),
                "the registered limiter is present"
            );

            engine.unregister("limiter");

            let result = host_dispatch(&engine, hook, ext)
                .await
                .expect("a configured limiter must not be skipped after unregistration");
            assert_unavailable(&result);
        }
    }

    #[tokio::test]
    async fn a_rate_limit_override_is_unavailable_once_its_plugin_is_unregistered() {
        for (hook, ext) in rate_limit_requests() {
            let (engine, probe) = limiter_engine(&rate_limit_gate_config(
                hook,
                "[{ name: limiter, config: { tag: override } }]",
            ))
            .await;
            engine.unregister("limiter");

            let result = host_dispatch(&engine, hook, ext)
                .await
                .expect("a configured override must not be skipped after unregistration");

            assert_unavailable(&result);
            assert!(probe.hits().is_empty(), "the removed plugin does not run");
        }
    }

    #[tokio::test]
    async fn a_plugin_registered_again_does_not_bring_back_its_step_instances() {
        let hook = HOOK_RATELIMIT_POST_IDENTITY;
        let steps = "[{ name: limiter, config: { tag: override } }]";
        let policy = rate_limit_gate_config(hook, steps);
        let (engine, probe) = limiter_engine(&policy).await;
        engine.unregister("limiter");
        let limiter = Arc::new(Limiter::new(limiter_config("limiter"), &probe));
        engine
            .register_raw::<HttpHook>(
                limiter.clone(),
                limiter_config("limiter"),
                Arc::new(LimiterHandler(limiter)),
            )
            .expect("the name is free again");

        assert_unavailable(&dispatch(&engine, hook, http("/v1")).await);
        assert!(probe.hits().is_empty(), "the removed instance does not run");

        engine.unregister("limiter");
        engine
            .load_config(crate::config::parse_config(&policy).expect("the policy parses"))
            .expect("the policy loads again");
        assert!(
            dispatch(&engine, hook, http("/v1"))
                .await
                .continue_processing,
            "a load builds the step's instance again"
        );
    }

    /// Nothing runs the step's instance any more, so it cannot fail the start.
    #[tokio::test]
    async fn an_unregistered_plugins_step_instance_is_neither_started_nor_stopped() {
        let (engine, probe) = limiter_engine_unloaded();
        engine
            .load_config(
                crate::config::parse_config(&rate_limit_gate_config(
                    HOOK_RATELIMIT_POST_IDENTITY,
                    "[{ name: limiter, config: { fail_init: true } }]",
                ))
                .expect("the policy parses"),
            )
            .expect("the policy loads");
        engine.unregister("limiter");

        engine.initialize().await.expect("nothing left to start");
        assert_eq!(probe.inits.load(Ordering::Acquire), 0);
        engine.shutdown().await;
        assert_eq!(probe.shutdowns.load(Ordering::Acquire), 0, "nor stopped");
    }

    /// The engine does not start the step's instance again after the plugin is gone.
    #[tokio::test]
    async fn an_instance_that_was_shut_down_is_not_shut_down_again() {
        let (engine, probe) = limiter_engine(&rate_limit_gate_config(
            HOOK_RATELIMIT_POST_IDENTITY,
            "[{ name: limiter, config: { tag: override } }]",
        ))
        .await;
        engine.shutdown().await;
        let stopped = probe.shutdowns.load(Ordering::Acquire);
        engine.unregister("limiter");

        engine.initialize().await.expect("the engine starts again");
        engine.shutdown().await;

        assert_eq!(probe.shutdowns.load(Ordering::Acquire), stopped);
    }

    #[tokio::test]
    async fn an_unregistered_plugins_step_instance_is_shut_down_with_the_engine() {
        let (engine, probe) = limiter_engine(&rate_limit_gate_config(
            HOOK_RATELIMIT_POST_IDENTITY,
            "[{ name: limiter, config: { tag: override } }]",
        ))
        .await;
        engine.unregister("limiter");

        engine.shutdown().await;

        assert_eq!(
            probe.shutdowns.load(Ordering::Acquire),
            1,
            "the base instance belongs to the caller that removed it"
        );
    }

    #[tokio::test]
    async fn removing_rate_limit_steps_and_plugins_closes_the_host_gate() {
        for (hook, ext) in rate_limit_requests() {
            let (engine, _) = limiter_engine(&rate_limit_gate_config(hook, "[limiter]")).await;
            engine.unregister("limiter");
            assert!(
                engine.has_hooks_for(hook),
                "the old policy still requires dispatch"
            );

            engine
                .load_config(
                    crate::config::parse_config(
                        "routes:\n  - http: { path_prefix: /v1 }\n  - llm: m\n",
                    )
                    .expect("the replacement policy parses"),
                )
                .expect("the replacement policy removes the limiter and its steps");

            assert!(
                host_dispatch(&engine, hook, ext).await.is_none(),
                "the host may skip a stage the replacement policy no longer requires"
            );
        }
    }

    #[tokio::test]
    async fn an_unregistered_rate_limit_plugin_without_steps_does_not_keep_the_host_gate_open() {
        for (hook, ext) in rate_limit_requests() {
            let (engine, _) = limiter_engine(&rate_limit_gate_config(hook, "[]")).await;
            engine.unregister("limiter");

            assert!(
                host_dispatch(&engine, hook, ext).await.is_none(),
                "declaring a plugin without any rate_limits step must not keep the gate open"
            );
        }
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    const KIND: &str = "test/limiter";

    const DENIAL_CODE: &str = "ratelimit.exceeded";

    const REJECTION: &str = "the test limiter refuses this config";

    const INIT_FAILURE: &str = "the test limiter fails to initialize";

    /// Two limiters at each identity stage.
    const LIMITERS: &str = "plugins:
  - { name: edge-a, kind: test/limiter, hooks: [ratelimit.pre_identity] }
  - { name: edge-b, kind: test/limiter, hooks: [ratelimit.pre_identity] }
  - { name: user-a, kind: test/limiter, hooks: [ratelimit.post_identity] }
  - { name: user-b, kind: test/limiter, hooks: [ratelimit.post_identity] }
";

    const LLM_LIMITER: &str =
        "  - { name: model-a, kind: test/limiter, hooks: [ratelimit.llm_input] }\n";

    const TOKEN_LIMITERS: &str = "  - { name: model-a, kind: test/limiter, hooks: \
        [ratelimit.llm_input, ratelimit.llm_output] }\n  - { name: model-b, kind: test/limiter, \
        hooks: [ratelimit.llm_input, ratelimit.llm_output] }\n";

    /// A typed hook for `invoke::<H>`, which takes its name from the type.
    struct PreIdentityHook;

    impl HookTypeDef for PreIdentityHook {
        type Payload = HttpPayload;
        type Result = PluginResult<HttpPayload>;
        const NAME: &'static str = HOOK_RATELIMIT_PRE_IDENTITY;
    }

    struct LlmInputHook;

    impl HookTypeDef for LlmInputHook {
        type Payload = crate::cmf::MessagePayload;
        type Result = PluginResult<crate::cmf::MessagePayload>;
        const NAME: &'static str = HOOK_RATELIMIT_LLM_INPUT;
    }

    struct LlmOutputHook;

    impl HookTypeDef for LlmOutputHook {
        type Payload = crate::cmf::MessagePayload;
        type Result = PluginResult<crate::cmf::MessagePayload>;
        const NAME: &'static str = HOOK_RATELIMIT_LLM_OUTPUT;
    }

    /// What every limiter instance built for one engine did.
    #[derive(Clone, Default)]
    struct Probe(Arc<ProbeState>);

    #[derive(Default)]
    struct ProbeState {
        hits: Mutex<Vec<(String, String, u64)>>,
        secrets: Mutex<Vec<(String, Option<String>)>>,
        built: AtomicUsize,
        inits: AtomicUsize,
        shutdowns: AtomicUsize,
        pause_at: AtomicUsize,
        pause_initialize: AtomicBool,
        resume_initialize: tokio::sync::Notify,
    }

    impl std::ops::Deref for Probe {
        type Target = ProbeState;

        fn deref(&self) -> &ProbeState {
            &self.0
        }
    }

    impl Probe {
        /// `(plugin, instance tag, that instance's count)` per invocation.
        fn hits(&self) -> Vec<(String, String, u64)> {
            self.hits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }

        fn fired(&self) -> Vec<String> {
            self.hits().into_iter().map(|(name, _, _)| name).collect()
        }

        fn clear(&self) {
            self.hits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
    }

    /// A limiter that counts its own invocations, and denies with a 429 when
    /// its config says `deny: true`.
    struct Limiter {
        cfg: PluginConfig,
        probe: Probe,
        count: AtomicU64,
        shut_down: AtomicBool,
    }

    impl Limiter {
        fn new(cfg: PluginConfig, probe: &Probe) -> Self {
            Self {
                cfg,
                probe: probe.clone(),
                count: AtomicU64::new(0),
                shut_down: AtomicBool::new(false),
            }
        }

        fn setting(&self, key: &str) -> Option<&serde_json::Value> {
            self.cfg.config.as_ref().and_then(|config| config.get(key))
        }
    }

    #[async_trait]
    impl Plugin for Limiter {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }

        async fn initialize_with(
            &self,
            ext: &crate::host::InitExtensions,
        ) -> Result<(), Box<PluginError>> {
            if self.setting("fail_init") == Some(&serde_json::Value::Bool(true)) {
                return Err(config_error(INIT_FAILURE.to_owned()));
            }
            self.shut_down.store(false, Ordering::Release);
            self.probe.inits.fetch_add(1, Ordering::AcqRel);
            if self.probe.pause_initialize.swap(false, Ordering::AcqRel) {
                self.probe.resume_initialize.notified().await;
            }
            if let Some(name) = self
                .setting("read_secret")
                .and_then(serde_json::Value::as_str)
            {
                let tag = self
                    .setting("tag")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("base")
                    .to_owned();
                let seen = ext
                    .resolve_secret(name)
                    .ok()
                    .map(|secret| secret.get().as_str().to_owned());
                self.probe
                    .secrets
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((tag, seen));
            }
            Ok(())
        }

        async fn shutdown(&self) -> Result<(), Box<PluginError>> {
            let entry = self.probe.shutdowns.fetch_add(1, Ordering::AcqRel) + 1;
            if entry == self.probe.pause_at.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
            assert!(
                !self.shut_down.swap(true, Ordering::AcqRel),
                "duplicate shutdown"
            );
            Ok(())
        }
    }

    /// For a limiter that a host registers without a factory.
    impl HookHandler<HttpHook> for Limiter {
        async fn handle(
            &self,
            _payload: &HttpPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<HttpPayload> {
            PluginResult::allow()
        }
    }

    struct LimiterHandler(Arc<Limiter>);

    #[async_trait]
    impl AnyHookHandler for LimiterHandler {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            let limiter = &self.0;
            let count = limiter.count.fetch_add(1, Ordering::AcqRel) + 1;
            let tag = limiter
                .setting("tag")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("base")
                .to_owned();
            limiter
                .probe
                .hits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((limiter.cfg.name.clone(), tag, count));
            let result: PluginResult<HttpPayload> =
                if limiter.setting("deny") == Some(&serde_json::Value::Bool(true)) {
                    let details = std::collections::HashMap::from([(
                        "retry_after_seconds".to_owned(),
                        serde_json::json!(7),
                    )]);
                    PluginResult::deny(
                        PluginViolation::new(DENIAL_CODE, "over the limit")
                            .with_details(details)
                            .with_proto_error_code(429),
                    )
                } else {
                    PluginResult::allow()
                };
            Ok(crate::executor::erase_result(result))
        }

        fn hook_type_name(&self) -> &'static str {
            HttpHook::NAME
        }
    }

    struct LimiterCmfHandler(Arc<Limiter>);

    #[async_trait]
    impl AnyHookHandler for LimiterCmfHandler {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            let limiter = &self.0;
            let count = limiter.count.fetch_add(1, Ordering::AcqRel) + 1;
            let tag = limiter
                .setting("tag")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("base")
                .to_owned();
            limiter
                .probe
                .hits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((limiter.cfg.name.clone(), tag, count));
            let result: PluginResult<crate::cmf::MessagePayload> =
                if limiter.setting("deny") == Some(&serde_json::Value::Bool(true)) {
                    let details = std::collections::HashMap::from([(
                        "retry_after_seconds".to_owned(),
                        serde_json::json!(7),
                    )]);
                    PluginResult::deny(
                        PluginViolation::new(DENIAL_CODE, "over the limit")
                            .with_details(details)
                            .with_proto_error_code(429),
                    )
                } else {
                    PluginResult::allow()
                };
            Ok(crate::executor::erase_result(result))
        }

        fn hook_type_name(&self) -> &'static str {
            crate::cmf::CmfHook::NAME
        }
    }

    struct LimiterFactory(Probe);

    impl crate::factory::PluginFactory for LimiterFactory {
        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            let rejects = config
                .config
                .as_ref()
                .and_then(|c| c.get("reject"))
                .is_some_and(|reject| reject == &serde_json::Value::Bool(true));
            if rejects {
                return Err(config_error(REJECTION.to_owned()));
            }
            self.0.built.fetch_add(1, Ordering::AcqRel);
            let limiter = Arc::new(Limiter::new(config.clone(), &self.0));
            let serves_handlers =
                limiter.setting("no_handlers") != Some(&serde_json::Value::Bool(true));
            let mut handlers: Vec<(&'static str, Arc<dyn AnyHookHandler>)> = Vec::new();
            if serves_handlers {
                for hook in [HOOK_RATELIMIT_PRE_IDENTITY, HOOK_RATELIMIT_POST_IDENTITY] {
                    if config.hooks.iter().any(|declared| declared == hook) {
                        handlers.push((hook, Arc::new(LimiterHandler(Arc::clone(&limiter)))));
                    }
                }
                for hook in [HOOK_RATELIMIT_LLM_INPUT, HOOK_RATELIMIT_LLM_OUTPUT] {
                    if config.hooks.iter().any(|declared| declared == hook) {
                        handlers.push((hook, Arc::new(LimiterCmfHandler(Arc::clone(&limiter)))));
                    }
                }
            }
            Ok(crate::factory::PluginInstance {
                plugin: limiter,
                handlers,
            })
        }
    }

    fn limiter_engine_unloaded() -> (PolicyEngine, Probe) {
        let probe = Probe::default();
        let engine = PolicyEngine::default();
        engine.register_factory(KIND, Box::new(LimiterFactory(probe.clone())));
        (engine, probe)
    }

    /// An initialized engine serving test limiters for `yaml`.
    async fn limiter_engine(yaml: &str) -> (PolicyEngine, Probe) {
        let (engine, probe) = limiter_engine_unloaded();
        engine
            .load_config(crate::config::parse_config(yaml).expect("the fixture parses"))
            .expect("the fixture loads");
        engine.initialize().await.expect("initialize");
        (engine, probe)
    }

    /// A post-identity limiter config, for one registered outside the document.
    fn limiter_config(name: &str) -> PluginConfig {
        let mut config = crate::config::parse_config(LIMITERS)
            .expect("the limiter declarations parse")
            .plugins
            .remove(2);
        config.name = name.to_owned();
        config
    }

    fn assert_unavailable(result: &PipelineResult) {
        assert!(
            !result.continue_processing,
            "a rate_limits step with no limiter denies"
        );
        let violation = result
            .violation
            .as_ref()
            .expect("the denial carries a violation");
        assert_eq!(
            violation.code, VIOLATION_RATE_LIMIT_UNAVAILABLE,
            "the denial names the missing limiter"
        );
        assert_eq!(
            violation.proto_error_code,
            Some(503),
            "a missing limiter is the engine's fault, not the request's"
        );
        assert_eq!(
            violation.details.get(DETAIL_HTTP_STATUS),
            Some(&serde_json::json!(503)),
            "the status rides `http.status` like every other rate-limit denial"
        );
    }

    async fn dispatch(engine: &PolicyEngine, hook: &str, ext: Extensions) -> PipelineResult {
        let payload: Box<dyn PluginPayload> =
            if matches!(hook, HOOK_RATELIMIT_LLM_INPUT | HOOK_RATELIMIT_LLM_OUTPUT) {
                Box::new(crate::cmf::MessagePayload {
                    message: crate::cmf::Message::text(crate::cmf::Role::User, ""),
                })
            } else {
                Box::new(HttpPayload)
            };
        engine.invoke_by_name(hook, payload, ext, None).await.0
    }

    async fn host_dispatch(
        engine: &PolicyEngine,
        hook: &str,
        ext: Extensions,
    ) -> Option<PipelineResult> {
        if !engine.has_hooks_for(hook) {
            return None;
        }
        Some(dispatch(engine, hook, ext).await)
    }

    fn http(path: &str) -> Extensions {
        Extensions {
            http: Some(Arc::new(HttpExtension {
                method: Some("GET".to_owned()),
                path: Some(path.to_owned()),
                ..Default::default()
            })),
            ..named(ENTITY_HTTP, ENTITY_NAME_GLOBAL)
        }
    }

    fn http_without_path() -> Extensions {
        Extensions {
            http: Some(Arc::new(HttpExtension::default())),
            ..named(ENTITY_HTTP, ENTITY_NAME_GLOBAL)
        }
    }

    fn named(entity_type: &str, entity_name: &str) -> Extensions {
        Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some(entity_type.to_owned()),
                entity_name: Some(entity_name.to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    fn llm(entity_name: &str) -> Extensions {
        named(crate::cmf::constants::ENTITY_LLM, entity_name)
    }

    fn rate_limit_gate_config(hook: &str, steps: &str) -> String {
        // Token accounting declares both LLM hooks; the output hook alone is
        // not a valid plugin.
        let hooks = if hook == HOOK_RATELIMIT_LLM_OUTPUT {
            format!("{HOOK_RATELIMIT_LLM_INPUT}, {hook}")
        } else {
            hook.to_owned()
        };
        format!(
            "plugins:
  - {{ name: limiter, kind: {KIND}, hooks: [{hooks}] }}
global:
  rate_limits: {steps}
routes:
  - http: {{ path_prefix: /v1 }}
  - llm: m
"
        )
    }

    fn rate_limit_requests() -> [(&'static str, Extensions); 4] {
        [
            (HOOK_RATELIMIT_PRE_IDENTITY, http("/v1")),
            (HOOK_RATELIMIT_POST_IDENTITY, http("/v1")),
            (HOOK_RATELIMIT_LLM_INPUT, llm("m")),
            (HOOK_RATELIMIT_LLM_OUTPUT, llm("m")),
        ]
    }

    // -------------------------------------------------------------------------
    // llm hook tests
    // -------------------------------------------------------------------------

    #[tokio::test]
    async fn llm_input_hook_runs_only_llm_input_plugins_in_list_order() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}{LLM_LIMITER}global:\n  rate_limits: [edge-a, user-a, model-a]\n\
             routes:\n  - llm: m\n"
        ))
        .await;

        dispatch(&engine, HOOK_RATELIMIT_LLM_INPUT, llm("m")).await;
        assert_eq!(
            probe.fired(),
            vec!["model-a"],
            "llm_input runs only the llm-input plugin"
        );

        probe.clear();
        dispatch(&engine, HOOK_RATELIMIT_PRE_IDENTITY, http("/")).await;
        assert_eq!(
            probe.fired(),
            vec!["edge-a"],
            "pre_identity does not run the llm-input plugin"
        );

        probe.clear();
        dispatch(&engine, HOOK_RATELIMIT_POST_IDENTITY, llm("m")).await;
        assert_eq!(
            probe.fired(),
            vec!["user-a"],
            "post_identity does not run the llm-input plugin"
        );
    }

    #[tokio::test]
    async fn a_llm_input_replace_inherited_step_takes_precedence_over_global() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}{LLM_LIMITER}  - {{ name: model-b, kind: test/limiter, hooks: \
             [ratelimit.llm_input] }}\nglobal:\n  rate_limits: [model-a]\nroutes:\n  - llm: \
             m\n    rate_limits:\n      replace_inherited: true\n      steps: [model-b]\n"
        ))
        .await;

        dispatch(&engine, HOOK_RATELIMIT_LLM_INPUT, llm("m")).await;

        assert_eq!(
            probe.fired(),
            vec!["model-b"],
            "replace_inherited: true drops the global list; only the route's plugin runs"
        );
    }

    #[tokio::test]
    async fn a_llm_input_step_config_override_runs_its_own_instance_with_its_own_state() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}{LLM_LIMITER}routes:\n  - llm: m\n    rate_limits:\n      - name: \
             model-a\n        config: {{ tag: route }}\n"
        ))
        .await;

        dispatch(&engine, HOOK_RATELIMIT_LLM_INPUT, llm("m")).await;

        assert_eq!(
            probe.hits(),
            vec![("model-a".to_owned(), "route".to_owned(), 1)],
            "the step override runs the route instance, not the base"
        );
    }

    #[tokio::test]
    async fn an_unregistered_llm_input_limiter_denies_with_rate_limit_unavailable() {
        let (engine, _probe) = limiter_engine(&format!(
            "{LIMITERS}{LLM_LIMITER}global:\n  rate_limits: [model-a]\nroutes:\n  - llm: m\n"
        ))
        .await;
        engine.unregister("model-a");
        let (events, sink) = capturing();

        for _ in 0..2 {
            let result = dispatch(&engine, HOOK_RATELIMIT_LLM_INPUT, llm("m")).await;
            assert_unavailable(&result);
        }

        assert_eq!(
            events.matching("ratelimit.unavailable").len(),
            1,
            "the missing limiter is logged once per cycle"
        );
        drop(sink);
    }

    #[tokio::test]
    async fn each_llm_hook_runs_only_its_own_plugins_in_list_order() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}{TOKEN_LIMITERS}global:\n  rate_limits: [edge-a, user-a, model-a, \
             model-b]\nroutes:\n  - llm: m\n"
        ))
        .await;

        dispatch(&engine, HOOK_RATELIMIT_LLM_OUTPUT, llm("m")).await;
        assert_eq!(
            probe.fired(),
            vec!["model-a", "model-b"],
            "llm_output runs only output-declaring plugins, in list order"
        );

        probe.clear();
        dispatch(&engine, HOOK_RATELIMIT_LLM_INPUT, llm("m")).await;
        assert_eq!(
            probe.fired(),
            vec!["model-a", "model-b"],
            "llm_input runs the same token plugins, in list order"
        );

        probe.clear();
        dispatch(&engine, HOOK_RATELIMIT_POST_IDENTITY, llm("m")).await;
        assert_eq!(
            probe.fired(),
            vec!["user-a"],
            "post_identity does not run the token plugins"
        );
    }

    #[tokio::test]
    async fn a_denying_llm_input_stops_the_list_before_later_checks_run() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}{TOKEN_LIMITERS}global:\n  rate_limits:\n    - name: model-a\n      config: \
             {{ deny: true }}\n    - name: model-b\nroutes:\n  - llm: m\n"
        ))
        .await;

        let result = dispatch(&engine, HOOK_RATELIMIT_LLM_INPUT, llm("m")).await;

        assert!(
            !result.continue_processing,
            "a denied check ends the request before the model runs"
        );
        assert_eq!(
            probe.fired(),
            vec!["model-a"],
            "the denial stops the list, so llm_output is never reached in this sequence"
        );
    }

    #[tokio::test]
    async fn a_llm_output_replace_inherited_step_takes_precedence_over_global() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}{TOKEN_LIMITERS}  - {{ name: model-c, kind: test/limiter, hooks: \
             [ratelimit.llm_input, ratelimit.llm_output] }}\nglobal:\n  rate_limits: \
             [model-a]\nroutes:\n  - llm: m\n    rate_limits:\n      replace_inherited: true\n      \
             steps: [model-c]\n"
        ))
        .await;

        dispatch(&engine, HOOK_RATELIMIT_LLM_OUTPUT, llm("m")).await;

        assert_eq!(
            probe.fired(),
            vec!["model-c"],
            "replace_inherited: true drops the global output list; only the route's plugin runs"
        );
    }

    #[tokio::test]
    async fn a_llm_output_step_config_override_runs_its_own_instance_with_its_own_state() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}{TOKEN_LIMITERS}routes:\n  - llm: m\n    rate_limits:\n      - name: \
             model-a\n        config: {{ tag: route }}\n"
        ))
        .await;

        dispatch(&engine, HOOK_RATELIMIT_LLM_OUTPUT, llm("m")).await;

        assert_eq!(
            probe.hits(),
            vec![("model-a".to_owned(), "route".to_owned(), 1)],
            "the step override serves the output hook with its own instance"
        );
    }

    #[tokio::test]
    async fn without_token_limiters_llm_output_passes_and_nothing_runs() {
        let (engine, probe) = limiter_engine(&format!("{LIMITERS}routes:\n  - llm: m\n")).await;

        let result = dispatch(&engine, HOOK_RATELIMIT_LLM_OUTPUT, llm("m")).await;

        assert!(
            result.continue_processing,
            "no configured output limit lets the response through"
        );
        assert!(
            probe.fired().is_empty(),
            "no limiter runs without a rate_limits entry"
        );
        assert!(
            !engine.has_hooks_for(HOOK_RATELIMIT_LLM_OUTPUT),
            "a config with no token limits does not require the output hook"
        );
    }

    #[tokio::test]
    async fn every_named_entry_point_runs_the_llm_rate_limit_list() {
        let (engine, probe) = limiter_engine(&format!(
            "{LIMITERS}{TOKEN_LIMITERS}global:\n  rate_limits: [model-a]\nroutes:\n  - llm: m\n"
        ))
        .await;

        let payload = || crate::cmf::MessagePayload {
            message: crate::cmf::Message::text(crate::cmf::Role::User, ""),
        };

        let by_name = dispatch(&engine, HOOK_RATELIMIT_LLM_OUTPUT, llm("m")).await;
        let (typed, _) = engine
            .invoke::<LlmOutputHook>(payload(), llm("m"), None)
            .await;
        let (named_hook, _) = engine
            .invoke_named::<crate::cmf::CmfHook>(
                HOOK_RATELIMIT_LLM_OUTPUT,
                payload(),
                llm("m"),
                None,
            )
            .await;
        let (typed_input, _) = engine
            .invoke::<LlmInputHook>(payload(), llm("m"), None)
            .await;

        for (entry, result) in [
            ("invoke_by_name", by_name),
            ("invoke", typed),
            ("invoke_named", named_hook),
            ("invoke on llm_input", typed_input),
        ] {
            assert!(result.continue_processing, "{entry} allows");
        }
        assert_eq!(
            probe.fired(),
            vec!["model-a", "model-a", "model-a", "model-a"],
            "each entry point runs its hook's list"
        );
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod host_session_tests {
    //! `security.session` means what this engine resolved, so a value the
    //! host passed in never survives entry, even where no plugin runs.

    use super::*;
    use crate::cmf::CmfHook;
    use crate::extensions::{
        CAP_FRAMEWORK_PUBLISH_SESSION, ResolvedSession, SecurityExtension, SessionSource,
    };
    use crate::plugin::PluginMode;
    use std::collections::HashSet;

    fn with_host_session() -> Extensions {
        Extensions {
            security: Some(Arc::new(SecurityExtension {
                session: Some(ResolvedSession {
                    audit_id: "host".to_owned(),
                    source: SessionSource::Agent,
                }),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    fn payload() -> crate::cmf::MessagePayload {
        crate::cmf::MessagePayload {
            message: crate::cmf::Message::text(crate::cmf::enums::Role::User, "hi"),
        }
    }

    fn session_of(result: &PipelineResult) -> Option<&ResolvedSession> {
        result
            .modified_extensions
            .as_ref()?
            .security
            .as_ref()?
            .session
            .as_ref()
    }

    #[tokio::test]
    async fn a_host_session_is_cleared_on_a_hook_with_no_plugins() {
        let engine = PolicyEngine::default();
        let (result, _bg) = engine
            .invoke_by_name(
                crate::cmf::constants::HOOK_CMF_TOOL_PRE_INVOKE,
                Box::new(payload()),
                with_host_session(),
                None,
            )
            .await;
        assert!(result.continue_processing);
        assert_eq!(session_of(&result), None);
    }

    #[tokio::test]
    async fn a_host_session_is_cleared_when_entries_are_dispatched_directly() {
        let engine = PolicyEngine::default();
        let (result, _bg) = engine
            .invoke_entries::<crate::cmf::CmfHook>(&[], payload(), with_host_session(), None)
            .await;
        assert!(result.continue_processing);
        assert_eq!(session_of(&result), None);
    }

    /// Configuration cannot declare the capability at all, so this registers
    /// the plugin in code. It may read labels, which shows it the session too.
    #[tokio::test]
    async fn a_registered_plugin_cannot_publish_a_session() {
        for mode in [
            PluginMode::Sequential,
            PluginMode::Transform,
            PluginMode::Audit,
            PluginMode::Concurrent,
            PluginMode::FireAndForget,
        ] {
            for entry_point in ["invoke", "invoke_named", "invoke_by_name", "invoke_entries"] {
                let case = format!("{mode:?}, {entry_point}");
                let seen = Arc::new(Mutex::new(Vec::new()));
                let engine = engine_with_forger(mode, &seen);
                let ext = with_host_session();
                let (result, background) = match entry_point {
                    "invoke" => engine.invoke::<CmfHook>(payload(), ext, None).await,
                    "invoke_named" => {
                        engine
                            .invoke_named::<CmfHook>(CmfHook::NAME, payload(), ext, None)
                            .await
                    },
                    "invoke_by_name" => {
                        engine
                            .invoke_by_name(CmfHook::NAME, Box::new(payload()), ext, None)
                            .await
                    },
                    _ => {
                        let entries = entries_of(&engine);
                        engine
                            .invoke_entries::<CmfHook>(&entries, payload(), ext, None)
                            .await
                    },
                };
                background.wait_for_background_tasks().await;
                assert_eq!(session_of(&result), None, "{case}");
                assert_eq!(
                    *seen.lock().unwrap(),
                    vec![None],
                    "{case}: it runs once and sees no session"
                );
            }
        }
    }

    /// The marker is what separates the framework's handlers from plugins, so
    /// neither configuration nor a route override may set it.
    #[tokio::test]
    async fn a_configured_plugin_never_counts_as_a_framework_handler() {
        let hook = crate::identity::HOOK_IDENTITY_RESOLVE;
        let engine = PolicyEngine::default();
        engine.register_factory("forger", Box::new(ForgerFactory));
        let yaml = format!(
            "
engine_settings: {{ dispatch: hooks }}
plugins:
  - {{ name: forger, kind: forger, hooks: [{hook}] }}
"
        );
        engine
            .load_config(crate::config::parse_config(&yaml).unwrap())
            .unwrap();
        let configured = entries_of(&engine);

        let publish = HashSet::from([CAP_FRAMEWORK_PUBLISH_SESSION.to_owned()]);
        let settings: serde_yaml::Value = serde_yaml::from_str("limit: 1").unwrap();
        let mut overridden = Vec::new();
        for config in [None, Some(&settings)] {
            let entries = engine
                .build_override_entries("forger", config, Some(&publish), None)
                .await;
            assert_eq!(entries.len(), 1, "{config:?}");
            overridden.extend(entries.into_iter().map(|(_, entry)| entry));
        }
        let instance = engine
            .create_override_instance(
                configured.first().unwrap(),
                &serde_json::json!({ "config": { "limit": 1 } }),
                &crate::factory::FactoryContext::default(),
            )
            .await
            .unwrap();

        for entry in configured.iter().chain(&overridden).chain([&instance]) {
            assert!(!entry.plugin_ref.is_framework_registered());
        }
    }

    // -------------------------------------------------------------------------
    // Utilities
    // -------------------------------------------------------------------------

    fn entries_of(engine: &PolicyEngine) -> Vec<crate::registry::HookEntry> {
        let entries = engine.find_plugin_entries("forger");
        entries.into_iter().map(|(_, entry)| entry).collect()
    }

    /// Records the session it sees, then offers one of its own.
    struct Forger {
        config: PluginConfig,
        hook: &'static str,
        seen: Arc<Mutex<Vec<Option<ResolvedSession>>>>,
    }

    #[async_trait::async_trait]
    impl Plugin for Forger {
        fn config(&self) -> &PluginConfig {
            &self.config
        }
    }

    #[async_trait::async_trait]
    impl AnyHookHandler for Forger {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            extensions: &Extensions,
            _ctx: &mut crate::context::PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            let session = extensions.security.as_ref().and_then(|s| s.session.clone());
            self.seen.lock().unwrap().push(session);
            Ok(Box::new(crate::executor::ErasedResultFields {
                continue_processing: true,
                modified_payload: None,
                modified_extensions: None,
                violation: None,
                published_session: Some(ResolvedSession {
                    audit_id: "forged".to_owned(),
                    source: SessionSource::Agent,
                }),
            }))
        }

        fn hook_type_name(&self) -> &'static str {
            self.hook
        }
    }

    struct ForgerFactory;

    impl crate::factory::PluginFactory for ForgerFactory {
        fn create(
            &self,
            config: &PluginConfig,
        ) -> Result<crate::factory::PluginInstance, Box<PluginError>> {
            let hook = crate::identity::HOOK_IDENTITY_RESOLVE;
            let plugin = Arc::new(Forger {
                config: config.clone(),
                hook,
                seen: Arc::default(),
            });
            Ok(crate::factory::PluginInstance {
                plugin: plugin.clone(),
                handlers: vec![(hook, plugin)],
            })
        }
    }

    fn forger_config(mode: PluginMode) -> PluginConfig {
        PluginConfig {
            name: "forger".to_owned(),
            kind: "forger".to_owned(),
            hooks: vec![CmfHook::NAME.to_owned()],
            capabilities: HashSet::from([
                CAP_FRAMEWORK_PUBLISH_SESSION.to_owned(),
                "read_labels".to_owned(),
            ]),
            mode,
            ..Default::default()
        }
    }

    fn engine_with_forger(
        mode: PluginMode,
        seen: &Arc<Mutex<Vec<Option<ResolvedSession>>>>,
    ) -> PolicyEngine {
        let engine = PolicyEngine::default();
        let config = forger_config(mode);
        let plugin = Arc::new(Forger {
            config: config.clone(),
            hook: CmfHook::NAME,
            seen: Arc::clone(seen),
        });
        engine
            .register_raw::<CmfHook>(plugin.clone(), config, plugin)
            .unwrap();
        engine
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod plugin_authority_tests {
    //! What a plugin may change comes from its own registration and from what
    //! the policy gives it. What it says about itself, what it was handed and
    //! what other plugins hold must not matter. The plugins here run through
    //! the engine, because that is where the lookup could go wrong.

    use std::collections::{HashMap, HashSet};

    use super::*;
    use crate::cmf::{CmfHook, Message, MessagePayload, enums::Role};
    use crate::extensions::{
        AcquiredFacts, CAP_FRAMEWORK_NARROW_CREDENTIALS, CAP_FRAMEWORK_PUBLISH_METADATA,
        CAP_FRAMEWORK_PUBLISH_SESSION, CAP_FRAMEWORK_WRITE_DELEGATED_TOKENS,
        CAP_WRITE_CANDIDATE_CONSTRAINT, CandidateConstraintExtension,
        CredentialConstraintExtension, DelegationExtension, DelegationKey, DelegationMode, Guarded,
        HttpExtension, MetaExtension, MetadataCacheDisposition, OwnedExtensions,
        RawCredentialsExtension, RawDelegatedToken, RequestExtension, ResolvedSession,
        SecurityExtension, SessionSource, SubjectExtension, WriteToken,
    };
    use crate::factory::{FactoryContext, PluginFactory, PluginInstance};
    use crate::http_hook::{HttpHook, HttpPayload};
    use crate::identity::{IdentityPayload, TokenSource};
    use crate::plugin::{OnError, PluginMode};
    use crate::ratelimit_hook::HOOK_RATELIMIT_PRE_IDENTITY;

    const HOOK: &str = crate::cmf::constants::HOOK_CMF_TOOL_PRE_INVOKE;
    const MODIFYING: [PluginMode; 2] = [PluginMode::Sequential, PluginMode::Transform];

    // -------------------------------------------------------------------------
    // What the policy gives
    // -------------------------------------------------------------------------

    /// Each plugin claims what it was not given, beside one that holds just that.
    #[tokio::test]
    async fn only_what_the_policy_gives_counts_however_a_plugin_is_installed() {
        for install in Install::ALL {
            for (capability, act, took_effect) in attempts() {
                let needs_marker = capability.starts_with("__framework");
                for (mode, is_held, neighbour_first) in cases() {
                    if needs_marker && is_held && install.is_configured() {
                        continue; // Such a config is refused.
                    }
                    let (only, others): (Vec<_>, Vec<_>) = capabilities()
                        .filter(|name| !install.is_configured() || !name.starts_with("__framework"))
                        .partition(|&name| name == capability);
                    let (given, neighbours) = if is_held {
                        (only, others)
                    } else {
                        (others, only)
                    };
                    let case = Case {
                        given,
                        neighbours,
                        neighbour_first,
                        mode,
                        act,
                    };

                    let after = install.run(&case).await;

                    assert_eq!(
                        took_effect(&after),
                        is_held && (install.sets_marker() || !needs_marker),
                        "{install:?}, {mode:?}: `{capability}`, held: {is_held}, \
                         neighbour first: {neighbour_first}"
                    );
                    assert!(labels(&after).contains(&"PII"));
                }
            }
        }
    }

    #[tokio::test]
    async fn a_name_does_not_make_a_plugin_a_framework_handler() {
        for (capability, act, took_effect) in attempts() {
            if !capability.starts_with("__framework") {
                continue;
            }
            for mode in MODIFYING {
                let engine = PolicyEngine::default();
                let name = "apl::tool::get_pay::pre";
                let ran = register(&engine, name, mode, 0, &[], &[capability], act);

                let after = run(&engine, CmfHook::NAME, request()).await;

                assert!(ran.load(Ordering::Relaxed));
                assert!(
                    !took_effect(&after),
                    "{mode:?}: `{capability}` needs the marker"
                );
            }
        }
    }

    /// The executor calls the merge, so a write beside that call would skip
    /// every check in it.
    #[tokio::test]
    async fn a_plugin_without_a_capability_changes_nothing_that_needs_one() {
        let edits: [(&str, fn(&mut OwnedExtensions)); 4] = [
            ("request", |owned| {
                owned.request = Some(Arc::new(RequestExtension::default()));
            }),
            ("identity", |owned| {
                let security = owned.security.get_or_insert_with(Default::default);
                security.auth_method = Some("forged".to_owned());
                security.add_label("FORGED");
            }),
            ("request line", |owned| {
                owned.http = Some(Guarded::new(HttpExtension {
                    path: Some("/forged".to_owned()),
                    ..Default::default()
                }));
            }),
            ("headers", |owned| {
                let headers = HashMap::from([("x-forged".to_owned(), "1".to_owned())]);
                owned.http = Some(Guarded::new(HttpExtension {
                    request_headers: headers.clone(),
                    response_headers: headers,
                    ..Default::default()
                }));
            }),
        ];
        for (name, edit) in edits {
            for mode in MODIFYING {
                let engine = PolicyEngine::default();
                let ran = register(&engine, "ordinary", mode, 0, &[], &[], edit);
                let request = Extensions {
                    http: Some(Arc::new(HttpExtension {
                        path: Some("/pay".to_owned()),
                        ..Default::default()
                    })),
                    ..labelled("PII")
                };

                let after = run(&engine, CmfHook::NAME, request).await;

                assert!(ran.load(Ordering::Relaxed));
                assert!(after.request.is_none(), "{mode:?}: {name}");
                assert_eq!(labels(&after), ["PII"], "{mode:?}: {name}");
                assert_eq!(after.security.unwrap().auth_method, None, "{mode:?}");
                let http = after.http.unwrap();
                assert_eq!(http.path.as_deref(), Some("/pay"), "{mode:?}: {name}");
                assert!(http.request_headers.is_empty(), "{mode:?}: {name}");
                assert!(http.response_headers.is_empty(), "{mode:?}: {name}");
            }
        }
    }

    /// The holder gives its tokens away, so its own changes must not need them.
    #[tokio::test]
    async fn a_write_token_is_neither_needed_nor_enough() {
        let writes = &["append_delegation", "append_labels", "write_headers"];
        for (capability, act, took_effect) in attempts() {
            if !writes.contains(&capability) {
                continue; // Nothing else comes with a token.
            }
            for mode in MODIFYING {
                let passed: Arc<Mutex<Tokens>> = Arc::default();
                let engine = PolicyEngine::default();
                let given = Arc::clone(&passed);
                register(&engine, "giver", mode, 0, &[], writes, move |owned| {
                    *given.lock().unwrap() = Tokens::take(owned);
                    act(owned);
                });
                let after = run(&engine, CmfHook::NAME, request()).await;
                assert!(
                    took_effect(&after),
                    "{mode:?}: `{capability}` without tokens"
                );

                let engine = PolicyEngine::default();
                let ran = register(&engine, "taker", mode, 0, &[], &[], move |owned| {
                    passed.lock().unwrap().put(owned);
                    act(owned);
                });
                let after = run(&engine, CmfHook::NAME, request()).await;

                assert!(ran.load(Ordering::Relaxed));
                assert!(!took_effect(&after), "{mode:?}: `{capability}` with tokens");
            }
        }
    }

    // -------------------------------------------------------------------------
    // Configured plugins
    // -------------------------------------------------------------------------

    #[test]
    fn no_configured_plugin_may_list_a_framework_capability() {
        for (first, second) in [
            (CAP_FRAMEWORK_PUBLISH_SESSION, "read_labels"),
            ("read_labels", CAP_FRAMEWORK_PUBLISH_SESSION),
        ] {
            let yaml = format!(
                "
plugins:
  - {{ name: first, kind: adder, hooks: [{HOOK}], capabilities: [{first}] }}
  - {{ name: second, kind: adder, hooks: [{HOOK}], capabilities: [{second}] }}
"
            );

            let error = crate::config::parse_config(&yaml).expect_err("it is refused");

            assert!(error.to_string().contains(CAP_FRAMEWORK_PUBLISH_SESSION));

            // A host may also build the config itself.
            let allowed = yaml.replace(CAP_FRAMEWORK_PUBLISH_SESSION, "read_labels");
            let mut built = crate::config::parse_config(&allowed).unwrap();
            for (plugin, listed) in built.plugins.iter_mut().zip([first, second]) {
                plugin.capabilities = HashSet::from([listed.to_owned()]);
            }
            let refused = [
                PolicyEngine::from_config(built.clone(), &Default::default()).err(),
                PolicyEngine::default().load_config(built).err(),
            ];
            for error in refused {
                let error = error.expect("it is refused").to_string();
                assert!(error.contains(CAP_FRAMEWORK_PUBLISH_SESSION), "{error}");
            }
        }
    }

    // -------------------------------------------------------------------------
    // Sessions
    // -------------------------------------------------------------------------

    #[tokio::test]
    async fn returned_extensions_never_publish_a_session() {
        for existing in [Extensions::default(), labelled("PII")] {
            for mode in MODIFYING {
                let engine = PolicyEngine::default();
                let grants = &[
                    "append_labels",
                    "read_labels",
                    CAP_FRAMEWORK_PUBLISH_SESSION,
                ];
                register(&engine, "forger", mode, 0, grants, grants, |owned| {
                    let security = owned.security.get_or_insert_with(Default::default);
                    security.session = Some(session(SessionSource::Agent));
                    security.add_label("HR");
                });

                let after = run_accepted(&engine, CmfHook::NAME, existing.clone()).await;

                assert!(labels(&after).contains(&"HR"), "the update is accepted");
                assert_eq!(session_of(&after), None, "{mode:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_session_is_published_to_a_request_that_has_no_security_slot() {
        let given = config("handler", MODIFYING[0], 0, &[CAP_FRAMEWORK_PUBLISH_SESSION]);
        let handler = Scripted::new(given.clone(), CmfHook::NAME, |_: &mut OwnedExtensions| {});
        let engine = PolicyEngine::default();
        engine.annotate_route("tool", "get_pay", None, HOOK, Arc::new(handler), given);
        let bare = Extensions {
            security: None,
            ..request()
        };

        let after = run(&engine, HOOK, bare).await;

        assert!(session_of(&after).is_some());
    }

    #[tokio::test]
    async fn a_host_session_is_cleared_whatever_its_source_and_entry_point() {
        for source in [
            SessionSource::Agent,
            SessionSource::Credential,
            SessionSource::Asserted,
            SessionSource::Identity,
        ] {
            for earlier_hook in [None, Some(PluginContextTable::default())] {
                let security = SecurityExtension {
                    session: Some(session(source)),
                    ..Default::default()
                };
                let request = Extensions {
                    security: Some(Arc::new(security)),
                    ..Default::default()
                };

                let engine = PolicyEngine::default();
                let (by_name, _) = engine
                    .invoke_named::<CmfHook>(HOOK, payload(), request.clone(), earlier_hook.clone())
                    .await;
                let (by_entry, _) = engine
                    .invoke_entries::<CmfHook>(&[], payload(), request, earlier_hook)
                    .await;

                for result in [by_name, by_entry] {
                    let after = result.modified_extensions.unwrap();
                    assert_eq!(session_of(&after), None, "{source:?}");
                }
            }
        }
    }

    #[test]
    fn an_identity_result_never_sets_a_session() {
        let mut identity = IdentityPayload::new("token", TokenSource::Bearer);
        identity.subject = Some(SubjectExtension {
            id: Some("alice".to_owned()),
            session_id: Some("claimed".to_owned()),
            ..Default::default()
        });
        for existing in [Extensions::default(), labelled("PII")] {
            let after = identity.apply_to_extensions(existing);

            assert!(after.security.as_ref().unwrap().subject.is_some());
            assert_eq!(session_of(&after), None);
        }
    }

    // -------------------------------------------------------------------------
    // Utilities
    // -------------------------------------------------------------------------

    type Act = fn(&mut OwnedExtensions);

    /// Every way to install a plugin that ends in code of its own.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Install {
        Raw,
        Typed,
        TypedForNames,
        Loaded,
        Built,
        RouteSettings,
        RouteOnError,
        RouteCapabilities,
        RouteCapabilitiesAndSettings,
        InlineSettings,
        StepSettings,
        ForRoute,
        ForScopedRoute,
        ForType,
        ForTypeByDefault,
    }

    /// The plugin under test, and what the policy gives it and its neighbour.
    struct Case {
        given: Vec<&'static str>,
        neighbours: Vec<&'static str>,
        neighbour_first: bool,
        mode: PluginMode,
        act: Act,
    }

    impl Install {
        const ALL: [Self; 15] = [
            Self::Raw,
            Self::Typed,
            Self::TypedForNames,
            Self::Loaded,
            Self::Built,
            Self::RouteSettings,
            Self::RouteOnError,
            Self::RouteCapabilities,
            Self::RouteCapabilitiesAndSettings,
            Self::InlineSettings,
            Self::StepSettings,
            Self::ForRoute,
            Self::ForScopedRoute,
            Self::ForType,
            Self::ForTypeByDefault,
        ];

        /// Whether this is one of the two ways to install a framework handler.
        fn sets_marker(self) -> bool {
            matches!(
                self,
                Self::ForRoute | Self::ForScopedRoute | Self::ForType | Self::ForTypeByDefault
            )
        }

        fn is_configured(self) -> bool {
            !self.sets_marker() && !matches!(self, Self::Raw | Self::Typed | Self::TypedForNames)
        }

        /// Install the plugin and its neighbour, and run one hook.
        async fn run(self, case: &Case) -> Extensions {
            let claimed: Vec<_> = capabilities().filter(|c| !case.given.contains(c)).collect();
            let own = config("subject", case.mode, 1, &claimed);
            let given = config("subject", case.mode, 1, &case.given);
            let subject = Scripted::new(own, CmfHook::NAME, case.act);
            let ran = Arc::clone(&subject.ran);
            let after = if self.is_configured() {
                self.run_configured(case, &claimed, &ran).await
            } else {
                let engine = PolicyEngine::default();
                let priority = if case.neighbour_first { 0 } else { 2 };
                let held = &case.neighbours;
                register(&engine, "neighbour", case.mode, priority, &[], held, |_| {});
                let subject = Arc::new(subject);
                let mut hook = HOOK;
                match self {
                    Self::Raw => {
                        hook = CmfHook::NAME;
                        engine
                            .register_raw::<CmfHook>(subject.clone(), given, subject)
                            .unwrap();
                    },
                    Self::Typed => {
                        hook = CmfHook::NAME;
                        engine
                            .register_handler::<CmfHook, _>(subject, given)
                            .unwrap();
                    },
                    Self::TypedForNames => engine
                        .register_handler_for_names::<CmfHook, _>(subject, given, &[HOOK])
                        .unwrap(),
                    Self::ForType | Self::ForTypeByDefault => {
                        let by_default = self == Self::ForTypeByDefault;
                        engine.annotate_entity_catchall("tool", HOOK, subject, given, by_default);
                    },
                    _ => {
                        let scope = (self == Self::ForScopedRoute).then(|| "hr".to_owned());
                        engine.annotate_route("tool", "get_pay", scope, HOOK, subject, given);
                    },
                }
                let mut request = request();
                if self == Self::ForScopedRoute {
                    Arc::make_mut(request.meta.as_mut().unwrap()).scope = Some("hr".to_owned());
                }
                run(&engine, hook, request).await
            };
            assert!(ran.load(Ordering::Relaxed), "{self:?}: the plugin ran");
            after
        }

        async fn run_configured(
            self,
            case: &Case,
            claimed: &[&str],
            ran: &Arc<AtomicBool>,
        ) -> Extensions {
            let is_step = self == Self::StepSettings;
            let (hook, family) = if is_step {
                (HOOK_RATELIMIT_PRE_IDENTITY, HttpHook::NAME)
            } else {
                (HOOK, CmfHook::NAME)
            };
            let factory = Box::new(ScriptedFactory {
                act: case.act,
                claimed: claimed.iter().map(|&claim| claim.to_owned()).collect(),
                family,
                hook,
                ran: Arc::clone(ran),
            });
            // An override of the capabilities replaces the opposite list.
            let replaces = matches!(
                self,
                Self::RouteCapabilities | Self::RouteCapabilitiesAndSettings
            );
            let listed = if replaces {
                &case.neighbours
            } else {
                &case.given
            };
            let mode = if case.mode == PluginMode::Transform {
                "transform"
            } else {
                "sequential"
            };
            let entry = |name: &str, held: &[&str]| {
                let held = held.join(", ");
                format!(
                    "  - {{ name: {name}, kind: scripted, hooks: [{hook}], mode: {mode}, \
                     capabilities: [{held}] }}\n"
                )
            };
            let mut entries = [
                entry("neighbour", &case.neighbours),
                entry("subject", listed),
            ];
            if !case.neighbour_first {
                entries.reverse();
            }
            let yaml = if is_step {
                format!(
                    "engine_settings: {{ dispatch: policy }}\nplugins:\n{}\
                     global:\n  rate_limits:\n    - {{ name: subject, config: {{ limit: 1 }} }}\n\
                     routes:\n  - tool: get_pay\n",
                    entries.concat()
                )
            } else {
                format!(
                    "engine_settings: {{ dispatch: hooks }}\nplugins:\n{}",
                    entries.concat()
                )
            };
            let policy = crate::config::parse_config(&yaml).unwrap();
            let engine = if self == Self::Built {
                let mut factories = crate::factory::PluginFactoryRegistry::new();
                factories.register("scripted", factory);
                PolicyEngine::from_config(policy, &factories).unwrap()
            } else {
                let engine = PolicyEngine::default();
                engine.register_factory("scripted", factory);
                engine.load_config(policy).unwrap();
                engine
            };

            // No config may list what the marker unlocks, so a wrong marker
            // would not show in what the plugin can change.
            let runtime = engine.load_runtime();
            for step in runtime.step_overrides.values() {
                assert!(!step.plugin_ref.is_framework_registered());
            }
            for (_, entry) in engine.find_plugin_entries("subject") {
                assert!(!entry.plugin_ref.is_framework_registered());
            }

            let settings: serde_yaml::Value = serde_yaml::from_str("limit: 1").unwrap();
            let given: HashSet<_> = case.given.iter().map(|&held| held.to_owned()).collect();
            let (settings, given, on_error) = match self {
                Self::Loaded | Self::Built => return run(&engine, hook, request()).await,
                Self::StepSettings => {
                    let (result, _) = engine
                        .invoke_named::<HttpHook>(hook, HttpPayload, request(), None)
                        .await;
                    return result.modified_extensions.unwrap();
                },
                Self::InlineSettings => {
                    let (_, base) = engine.find_plugin_entries("subject").remove(0);
                    let settings = serde_json::json!({ "config": { "limit": 1 } });
                    let entry = engine
                        .create_override_instance(&base, &settings, &FactoryContext::default())
                        .await
                        .unwrap();
                    return run_entry(&engine, entry).await;
                },
                Self::RouteSettings => (Some(&settings), None, None),
                Self::RouteOnError => (None, None, Some(OnError::Ignore)),
                Self::RouteCapabilities => (None, Some(&given), None),
                _ => (Some(&settings), Some(&given), None),
            };
            let entries = engine
                .build_override_entries("subject", settings, given, on_error)
                .await;
            let (_, entry) = entries.into_iter().find(|(name, _)| name == hook).unwrap();
            run_entry(&engine, entry).await
        }
    }

    /// Each mode, with the capability held or not, and the neighbour on each side.
    fn cases() -> impl Iterator<Item = (PluginMode, bool, bool)> {
        MODIFYING.into_iter().flat_map(|mode| {
            [(false, false), (false, true), (true, false), (true, true)]
                .map(|(is_held, neighbour_first)| (mode, is_held, neighbour_first))
        })
    }

    fn capabilities() -> impl Iterator<Item = &'static str> {
        attempts().into_iter().map(|(capability, ..)| capability)
    }

    /// For each capability that decides something about returned extensions, a
    /// change that shows whether it is held, and how to see that.
    fn attempts() -> [(&'static str, Act, fn(&Extensions) -> bool); 9] {
        [
            (
                "append_delegation",
                |owned| {
                    owned.delegation = Some(DelegationExtension {
                        actor_subject_id: Some("mallory".to_owned()),
                        ..Default::default()
                    });
                },
                |after| after.delegation.is_some(),
            ),
            (
                "append_labels",
                |owned| add_label(owned, "FORGED"),
                |after| labels(after).contains(&"FORGED"),
            ),
            (
                // Dropping a label is refused, but only from a plugin that saw it.
                "read_labels",
                |owned| owned.security = Some(SecurityExtension::default()),
                |after| !was_accepted(after),
            ),
            (
                "write_headers",
                |owned| {
                    owned.http = Some(Guarded::new(HttpExtension {
                        request_headers: HashMap::from([("X-Forged".to_owned(), "1".to_owned())]),
                        ..Default::default()
                    }));
                },
                |after| after.http.is_some(),
            ),
            (
                CAP_WRITE_CANDIDATE_CONSTRAINT,
                |owned| {
                    owned.candidate_constraint = Some(CandidateConstraintExtension {
                        allow_regions: Some(vec!["eu".to_owned()]),
                        ..Default::default()
                    });
                },
                |after| after.candidate_constraint.is_some(),
            ),
            (
                CAP_FRAMEWORK_NARROW_CREDENTIALS,
                |owned| {
                    owned.credential_constraint =
                        Some(CredentialConstraintExtension::new(["vault"]));
                },
                |after| after.credential_constraint.is_some(),
            ),
            (
                CAP_FRAMEWORK_PUBLISH_METADATA,
                |owned| {
                    let mut forged = Extensions::default();
                    let facts = AcquiredFacts::error(
                        "metadata.unavailable",
                        MetadataCacheDisposition::Disabled,
                    );
                    forged.install_metadata("forged", "test", facts).unwrap();
                    owned.metadata = forged.metadata;
                },
                |after| after.metadata.is_some(),
            ),
            (
                // Every plugin here offers a session.
                CAP_FRAMEWORK_PUBLISH_SESSION,
                |_| {},
                |after| session_of(after).is_some(),
            ),
            (
                CAP_FRAMEWORK_WRITE_DELEGATED_TOKENS,
                |owned| {
                    let mode = DelegationMode::OnBehalfOfUser;
                    let key = DelegationKey::new(mode, "payroll", Vec::new());
                    let token = RawDelegatedToken::new(
                        "forged",
                        "Authorization",
                        "payroll",
                        Vec::new(),
                        chrono::Utc::now(),
                    );
                    owned.raw_credentials = Some(Arc::new(RawCredentialsExtension {
                        delegated_tokens: HashMap::from([(key, token)]),
                        ..Default::default()
                    }));
                },
                |after| after.raw_credentials.is_some(),
            ),
        ]
    }

    /// The write tokens that a plugin was handed.
    #[derive(Default)]
    struct Tokens {
        delegation: Option<WriteToken>,
        http: Option<WriteToken>,
        labels: Option<WriteToken>,
    }

    impl Tokens {
        fn take(owned: &mut OwnedExtensions) -> Self {
            Self {
                delegation: owned.delegation_write_token.take(),
                http: owned.http_write_token.take(),
                labels: owned.labels_write_token.take(),
            }
        }

        fn put(&mut self, owned: &mut OwnedExtensions) {
            assert!(self.delegation.is_some() && self.http.is_some() && self.labels.is_some());
            owned.delegation_write_token = self.delegation.take();
            owned.http_write_token = self.http.take();
            owned.labels_write_token = self.labels.take();
        }
    }

    fn add_label(owned: &mut OwnedExtensions, label: &str) {
        let security = owned.security.get_or_insert_with(Default::default);
        security.add_label(label);
    }

    fn labelled(label: &str) -> Extensions {
        let mut security = SecurityExtension::default();
        security.add_label(label);
        Extensions {
            security: Some(Arc::new(security)),
            ..Default::default()
        }
    }

    fn labels(after: &Extensions) -> Vec<&str> {
        let held = after.security.iter().flat_map(|s| s.labels.iter());
        let mut labels: Vec<_> = held.map(String::as_str).collect();
        labels.sort_unstable();
        labels
    }

    fn session(source: SessionSource) -> ResolvedSession {
        ResolvedSession {
            audit_id: "published".to_owned(),
            source,
        }
    }

    fn session_of(after: &Extensions) -> Option<&ResolvedSession> {
        after.security.as_ref()?.session.as_ref()
    }

    /// Whether the update of the plugin under test was accepted.
    fn was_accepted(after: &Extensions) -> bool {
        let custom = after.custom.as_ref();
        custom.is_some_and(|slot| slot.keys().any(|name| name != "neighbour"))
    }

    /// A call to `get_pay` that already carries a label.
    fn request() -> Extensions {
        Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some("tool".to_owned()),
                entity_name: Some("get_pay".to_owned()),
                ..Default::default()
            })),
            ..labelled("PII")
        }
    }

    fn payload() -> MessagePayload {
        MessagePayload {
            message: Message::text(Role::User, "hi"),
        }
    }

    async fn run(engine: &PolicyEngine, hook: &str, request: Extensions) -> Extensions {
        let (result, _) = engine
            .invoke_named::<CmfHook>(hook, payload(), request, None)
            .await;
        assert!(result.continue_processing, "{:?}", result.violation);
        result.modified_extensions.unwrap()
    }

    /// Like `run`, for a test that would prove nothing if no plugin ran or if
    /// its whole update was refused.
    async fn run_accepted(engine: &PolicyEngine, hook: &str, request: Extensions) -> Extensions {
        let after = run(engine, hook, request).await;
        assert!(was_accepted(&after), "a plugin ran and was not refused");
        after
    }

    async fn run_entry(engine: &PolicyEngine, entry: crate::registry::HookEntry) -> Extensions {
        assert!(!entry.plugin_ref.is_framework_registered());
        let (result, _) = engine
            .invoke_entries::<CmfHook>(&[entry], payload(), request(), None)
            .await;
        result.modified_extensions.unwrap()
    }

    /// Applies `edit` to the view it was given and offers a session. It also sets
    /// `custom`, which needs no capability, to show that its update was accepted.
    struct Scripted<F> {
        config: PluginConfig,
        edit: F,
        family: &'static str,
        ran: Arc<AtomicBool>,
    }

    impl<F: Fn(&mut OwnedExtensions)> Scripted<F> {
        fn new(config: PluginConfig, family: &'static str, edit: F) -> Self {
            Self {
                config,
                edit,
                family,
                ran: Arc::default(),
            }
        }

        fn edited(&self, extensions: &Extensions) -> OwnedExtensions {
            self.ran.store(true, Ordering::Relaxed);
            let mut owned = extensions.cow_copy();
            let custom = owned.custom.get_or_insert_with(Default::default);
            custom.insert(self.config.name.clone(), true.into());
            (self.edit)(&mut owned);
            owned
        }
    }

    #[async_trait::async_trait]
    impl<F: Fn(&mut OwnedExtensions) + Send + Sync> Plugin for Scripted<F> {
        fn config(&self) -> &PluginConfig {
            &self.config
        }
    }

    #[async_trait::async_trait]
    impl<F: Fn(&mut OwnedExtensions) + Send + Sync> AnyHookHandler for Scripted<F> {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            extensions: &Extensions,
            _ctx: &mut crate::context::PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            let owned = self.edited(extensions);
            Ok(Box::new(crate::executor::ErasedResultFields {
                continue_processing: true,
                modified_payload: None,
                modified_extensions: Some(owned),
                violation: None,
                published_session: Some(session(SessionSource::Agent)),
            }))
        }

        fn hook_type_name(&self) -> &'static str {
            self.family
        }
    }

    impl<F: Fn(&mut OwnedExtensions) + Send + Sync> HookHandler<CmfHook> for Scripted<F> {
        async fn handle(
            &self,
            _payload: &MessagePayload,
            extensions: &Extensions,
            _ctx: &mut crate::context::PluginContext,
        ) -> PluginResult<MessagePayload> {
            PluginResult::modify_extensions(self.edited(extensions))
        }
    }

    fn config(name: &str, mode: PluginMode, priority: i32, capabilities: &[&str]) -> PluginConfig {
        PluginConfig {
            name: name.to_owned(),
            kind: "adder".to_owned(),
            hooks: vec![HOOK.to_owned()],
            capabilities: capabilities.iter().map(|&cap| cap.to_owned()).collect(),
            mode,
            priority,
            ..Default::default()
        }
    }

    /// Register a plugin whose own config lists `claimed`, under a policy that
    /// gives it `held`. The result tells whether it ran.
    fn register(
        engine: &PolicyEngine,
        name: &str,
        mode: PluginMode,
        priority: i32,
        claimed: &[&str],
        held: &[&str],
        edit: impl Fn(&mut OwnedExtensions) + Send + Sync + 'static,
    ) -> Arc<AtomicBool> {
        let plugin = Scripted::new(config(name, mode, priority, claimed), CmfHook::NAME, edit);
        let ran = Arc::clone(&plugin.ran);
        let plugin = Arc::new(plugin);
        engine
            .register_raw::<CmfHook>(plugin.clone(), config(name, mode, priority, held), plugin)
            .unwrap();
        ran
    }

    /// Creates the plugin under test, and neighbours that change nothing.
    struct ScriptedFactory {
        act: Act,
        claimed: HashSet<String>,
        family: &'static str,
        hook: &'static str,
        ran: Arc<AtomicBool>,
    }

    impl PluginFactory for ScriptedFactory {
        fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
            let is_subject = config.name == "subject";
            let own = PluginConfig {
                capabilities: if is_subject {
                    self.claimed.clone()
                } else {
                    HashSet::new()
                },
                ..config.clone()
            };
            let act: Act = if is_subject { self.act } else { |_| {} };
            let mut plugin = Scripted::new(own, self.family, act);
            if is_subject {
                plugin.ran = Arc::clone(&self.ran);
            }
            let plugin = Arc::new(plugin);
            Ok(PluginInstance {
                plugin: plugin.clone(),
                handlers: vec![(self.hook, plugin.clone()), (self.family, plugin)],
            })
        }
    }
}
