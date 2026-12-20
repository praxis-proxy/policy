// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Host-provided services, and the two carriers that hand them to a plugin.
//
// Some things a plugin needs cannot be compiled into PPE, because the
// embedding host already owns them: an HTTP stack with its pool and
// egress policy, and later a durable effect log. PPE defines the shape,
// the host installs an implementation, and a plugin borrows it.
//
// These are operations, not accessors: nothing hands the underlying
// service back, so a plugin has no handle to keep. Two reasons, and the
// first is the load-bearing one:
//
//   * The capability gate is recomputed per invocation. A plugin that
//     stashed a handle at startup would keep the authority after an
//     operator removed the capability and reloaded config, turning
//     "is allowed now" into "was allowed once".
//   * The carrier can attach per-request context a stored handle could
//     never know: the request's trace span, its remaining deadline, its
//     subrequest depth.
//
// The corollary is that background work cannot retain a reusable service
// handle: a `'static` task outlives the carrier by construction, so it has
// no later invocation whose gate can be checked. A carrier may authorize one
// fully-built request while it is borrowed and return that request-specific
// future; this is reserved for cancellation cleanup such as revoking a
// temporary credential. It conveys no handle with which to issue another
// request.
//
// Two carriers, because a plugin needs services at two points in its
// life and only one of them has a request:
//
//   * [`InitExtensions`] — during `Plugin::initialize_with`. No request
//     exists, so it carries services and nothing else. A JWKS fetch at
//     startup runs through this.
//   * `Extensions` — during hook dispatch. Already flows to every
//     plugin, already filtered by capability. A token exchange or an
//     on-demand JWKS refresh runs through this.
//
// Both implement [`HostServices`], so a plugin writes the work once
// against `&dyn HostServices` and the carrier becomes incidental:
//
// ```ignore
// async fn fetch_jwks(&self, svc: &dyn HostServices) -> Result<KeyStore, String> {
//     let http = svc.http_transport()?;
//     ...
// }
// ```
//
// Secrets are the one exception to "operations, not accessors". A plugin
// exchanges a name its entry grants (`read_secret:<name>`) for a `SecretRef`
// during `initialize_with` and keeps it, because the handle is what a refresh
// reaches; asking again per request would buy nothing. The grant is decided
// per plugin entry at that point, and withdrawing it takes a new engine.
//
// `InitExtensions` is a distinct type rather than an `Extensions` with
// every slot empty. Handing a plugin a request context when there is no
// request invites reading `ext.security` at startup and getting a
// confusing `None`; here there is nothing to reach for.

use std::collections::HashMap;
use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::extensions::RequestExtension;
use crate::http::{HttpRequest, HttpResponse, HttpTransport, HttpTransportError};
use crate::http_retry::RetryPolicy;
use crate::metadata_callout::CalloutObserver;
use crate::secrets::SecretRef;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Service name used in [`ServiceError`] messages.
pub const HTTP_SERVICE: &str = "http";

/// Capability that gates the HTTP service, matching
/// `Capability::PerformHttp`'s serialized form.
pub const HTTP_CAPABILITY: &str = "perform_http";

/// Grant required to check persistent counters in the rate-limit plugin.
pub const PERSISTENT_RATELIMIT_CAPABILITY: &str = "check_persistent_ratelimit";

/// The prefix of a per-secret read grant, written `read_secret:<name>`.
///
/// One grant per declared value rather than one capability for all of them,
/// so a plugin reaches exactly the secrets its own entry names. See
/// [`secret_capability`].
pub const SECRET_CAPABILITY_PREFIX: &str = "read_secret:";

// -----------------------------------------------------------------------------
// Public types and functions
// -----------------------------------------------------------------------------

/// One HTTP operation authorized while a host-service carrier was borrowed.
///
/// The future owns exactly one request and its already-gated transport. It
/// cannot be reused to issue another request, which makes it suitable for a
/// cleanup operation that must survive cancellation of its parent handler.
pub type HttpRequestFuture =
    Pin<Box<dyn Future<Output = Result<HttpResponse, HttpRequestError>> + Send + 'static>>;

/// Absolute deadline shared by nested request-time host-service carriers.
///
/// Hosts may seed a request with
/// [`Extensions::with_invocation_deadline`]. Nested dispatch preserves the
/// absolute instant, so it cannot reset the outer invocation's budget.
/// Initialization carriers deliberately have no deadline because no request
/// exists yet.
///
/// [`Extensions::with_invocation_deadline`]: crate::extensions::Extensions::with_invocation_deadline
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct InvocationDeadline(Option<praxis_policy_orchestration::Instant>);

impl InvocationDeadline {
    /// Narrow the deadline to `remaining` from now without extending it.
    fn cap(&mut self, remaining: Duration) {
        let now = praxis_policy_orchestration::Instant::now();
        let candidate = now.checked_add(remaining).unwrap_or(now);
        self.0 = Some(self.0.map_or(candidate, |current| current.min(candidate)));
    }

    /// Time left before the invocation expires.
    #[must_use]
    fn remaining(self) -> Option<Duration> {
        self.0.map(|deadline| {
            deadline.saturating_duration_since(praxis_policy_orchestration::Instant::now())
        })
    }

    /// Absolute instant used by the retry executor.
    pub(crate) const fn instant(self) -> Option<praxis_policy_orchestration::Instant> {
        self.0
    }
}

/// Why a host service was not available to a plugin.
///
/// The two variants have different fixes and different owners, so they
/// are reported separately. Collapsing them would send an operator
/// looking at their config when the host forgot to wire something, or
/// the reverse.
///
/// Neither names the plugin. Both places these surface already tag the
/// plugin: the engine logs `Failed to initialize plugin '{name}'`, and
/// the executor wraps a request-time failure in `PluginError` carrying
/// the name. Repeating it here would render as "plugin 'x': plugin 'x'
/// needs...".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    /// The host never installed this service.
    ///
    /// A wiring problem in the embedding program, not in policy config.
    /// Nothing an operator can fix from YAML.
    NotInstalled {
        /// Service name, e.g. `"http"`.
        service: &'static str,
    },

    /// The service exists but this plugin does not hold the capability
    /// that gates it.
    ///
    /// A config problem, and the message names the capability to add.
    NotPermitted {
        /// Service name, e.g. `"http"`.
        service: &'static str,
        /// The capability that would grant it, e.g. `"perform_http"`.
        capability: &'static str,
    },
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInstalled { service } => write!(
                f,
                "needs the '{service}' host service, but none is installed; the embedding \
                 host must install one before initializing the engine"
            ),
            Self::NotPermitted {
                service,
                capability,
            } => write!(
                f,
                "needs the '{service}' host service but does not declare '{capability}'; \
                 add it to the plugin's `capabilities` in config"
            ),
        }
    }
}

impl std::error::Error for ServiceError {}

/// One host service as seen by a plugin: present, absent, or withheld.
///
/// Keeping "withheld" distinct from "absent" is what lets
/// [`ServiceError`] name the right fix. An `Option` would collapse them.
#[derive(Debug, Clone, Default)]
pub enum ServiceSlot<T> {
    /// Installed and permitted.
    Available(T),
    /// The host installed nothing.
    #[default]
    NotInstalled,
    /// Installed, but the plugin lacks the gating capability.
    NotPermitted,
}

impl<T> ServiceSlot<T> {
    /// Resolve to the service, or to the error that says why not.
    pub(crate) fn get(
        &self,
        service: &'static str,
        capability: &'static str,
    ) -> Result<&T, ServiceError> {
        match self {
            Self::Available(v) => Ok(v),
            Self::NotInstalled => Err(ServiceError::NotInstalled { service }),
            Self::NotPermitted => Err(ServiceError::NotPermitted {
                service,
                capability,
            }),
        }
    }

    /// Whether the service is available.
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available(_))
    }
}

/// The host services a plugin may use.
///
/// Implemented by the carriers ([`InitExtensions`] and `Extensions`),
/// never by a host. A host implements the individual service traits —
/// [`HttpTransport`] and, in time, the effect log — and installs them on
/// the engine.
///
/// These are *operations*, not accessors. Nothing hands back the
/// underlying service, so there is no handle for a plugin to keep and
/// the capability check cannot be performed once and then skipped: the
/// call is the check. It also leaves the carrier free to enrich a
/// request with context only it has — a trace span, a remaining
/// deadline, a subrequest depth — which a plugin driving the transport
/// itself would bypass.
///
/// Every operation returns a `Result` so a plugin that needs a service it
/// cannot have fails with a message naming the fix, instead of silently
/// taking a degraded path.
#[async_trait]
pub trait HostServices: Send + Sync {
    /// Time left in the current policy invocation, when request-scoped.
    ///
    /// Initialization returns `None`. Request-time carriers return a value
    /// that shrinks monotonically across nested dispatches.
    #[must_use]
    fn remaining_invocation_time(&self) -> Option<Duration> {
        None
    }

    /// Perform one outbound HTTP request through the host's transport.
    ///
    /// `retry` is required rather than defaulted because whether a
    /// repeat is safe depends on what the request *does*, and only the
    /// caller knows that. A JWKS `GET` takes
    /// [`RetryPolicy::idempotent`]; a token mint or an approval prompt
    /// takes [`RetryPolicy::undelivered_only`], where repeating a
    /// timed-out call could issue a second credential or ask a human
    /// twice. Making it an argument means the question gets answered at
    /// every call site.
    ///
    /// # Errors
    ///
    /// [`HttpRequestError::Unavailable`] when no transport is installed
    /// or the plugin lacks `perform_http`, and
    /// [`HttpRequestError::Transport`] when the call itself failed.
    async fn http_request(
        &self,
        req: HttpRequest,
        retry: RetryPolicy,
    ) -> Result<HttpResponse, HttpRequestError>;
}

/// Why an outbound request did not produce a response.
///
/// Two distinct failures with different owners: the service was not
/// available to this plugin at all, or it was and the call failed. An
/// operator fixes the first in config or host wiring and the second at
/// the peer, so collapsing them would send them to the wrong place.
///
/// `#[non_exhaustive]`: match `Transport { error, .. }` and keep a fallback
/// arm, so a new failure class cannot silently land in the wrong one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpRequestError {
    /// No transport is installed, or this plugin may not use it.
    Unavailable(ServiceError),
    /// The transport refused or failed the call.
    Transport {
        /// The final transport failure.
        error: HttpTransportError,
        /// Attempts dispatched before the final failure. Zero when the
        /// request was refused before dispatch.
        attempts: u32,
    },
}

impl HttpRequestError {
    /// The transport failure, when the transport refused or failed the call.
    #[must_use]
    pub const fn transport_error(&self) -> Option<&HttpTransportError> {
        match self {
            Self::Transport { error, .. } => Some(error),
            Self::Unavailable(_) => None,
        }
    }

    /// Attempts dispatched before the failure; zero when none was.
    #[must_use]
    pub const fn attempts(&self) -> u32 {
        match self {
            Self::Transport { attempts, .. } => *attempts,
            Self::Unavailable(_) => 0,
        }
    }
}

impl fmt::Display for HttpRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(e) => write!(f, "{e}"),
            Self::Transport { error, .. } => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for HttpRequestError {}

impl From<ServiceError> for HttpRequestError {
    fn from(e: ServiceError) -> Self {
        Self::Unavailable(e)
    }
}

/// A failure before dispatch, so with no attempts.
impl From<HttpTransportError> for HttpRequestError {
    fn from(error: HttpTransportError) -> Self {
        Self::Transport { error, attempts: 0 }
    }
}

/// Shared body for both carriers: resolve the gated transport, then run
/// the request through the retry policy.
pub(crate) async fn run_request(
    slot: &HttpTransportSlot,
    req: HttpRequest,
    retry: RetryPolicy,
    parent: Option<&RequestExtension>,
) -> Result<HttpResponse, HttpRequestError> {
    start_request(slot, req, retry, parent)?.await
}

/// Resolve the capability-gated transport now and bind it to one request.
/// The resulting future owns no reusable transport accessor.
pub(crate) fn start_request(
    slot: &HttpTransportSlot,
    mut req: HttpRequest,
    retry: RetryPolicy,
    parent: Option<&RequestExtension>,
) -> Result<HttpRequestFuture, HttpRequestError> {
    let transport = Arc::clone(slot.slot().get(HTTP_SERVICE, HTTP_CAPABILITY)?);
    transport.validate_request(&req)?;
    let span = transport
        .propagates_trace_context()
        .then(|| outbound_span(parent));
    req.apply_trace_context(
        span.as_ref()
            .map(|(span, sampled)| (span.trace_id.as_str(), span.span_id.as_str(), *sampled)),
    );
    let deadline = slot.deadline;
    if deadline
        .remaining()
        .is_some_and(|remaining| remaining.is_zero())
    {
        return Err(HttpTransportError::Timeout.into());
    }
    Ok(Box::pin(async move {
        crate::http_retry::execute_with_retry_until_counted(
            transport.as_ref(),
            req,
            retry,
            deadline.instant(),
        )
        .await
        .map_err(|(error, attempts)| HttpRequestError::Transport { error, attempts })
    }))
}

/// Derive and record the client span for one outbound call.
///
/// The span is a child of a valid inbound context and inherits its sampled
/// bit; otherwise it roots a new, unsampled trace. It is logged so the
/// `traceparent` a peer receives names a span that exists in this process's
/// telemetry.
fn outbound_span(parent: Option<&RequestExtension>) -> (crate::decision::Span, bool) {
    let span = crate::decision::Span::for_outbound_request(
        parent.and_then(|request| request.trace_id.as_deref()),
        parent.and_then(|request| request.span_id.as_deref()),
    );
    let sampled = span.parent_span_id.is_some()
        && parent
            .and_then(|request| request.trace_flags.as_deref())
            .filter(|flags| crate::decision::valid_w3c_flags(flags))
            .and_then(|flags| u8::from_str_radix(flags, 16).ok())
            .is_some_and(|flags| flags & 0x01 == 0x01);
    tracing::debug!(
        target: "praxis_policy::outbound_trace",
        trace_id = %span.trace_id,
        span_id = %span.span_id,
        parent_span_id = span.parent_span_id.as_deref(),
        sampled,
        "outbound callout span"
    );
    (span, sampled)
}

/// The host's HTTP transport as one carrier sees it.
///
/// An opaque carrier rather than the service slot itself, so the `Arc`
/// inside cannot be taken out. The field on `Extensions` has to stay
/// public — Rust forbids `..Default::default()` when any field is
/// invisible, and nearly four hundred construction sites rely on it —
/// but a public *field* need not imply a public *payload*.
///
/// Without this, a plugin could `match ext.http_transport { Available(t)
/// => Arc::clone(t) }` and keep the transport for the life of the
/// process, which is exactly what the operation-shaped API exists to
/// prevent: the grant is re-evaluated per request, so a retained handle
/// outlives a capability an operator has since revoked.
///
/// Deliberately not `Clone`. Hiding the `Arc` behind the newtype is not enough
/// on its own: with the field public, a cloneable slot could be copied out of
/// the `&Extensions` a plugin is lent, stashed, and later used on a
/// hand-built `Extensions`. The capability check would then read the verdict
/// frozen into that copy rather than the plugin's current grant, so a
/// retained slot would keep egress an operator had since revoked. The crate
/// rebuilds the slot where it legitimately needs to, through a crate-internal
/// helper that is not reachable from a plugin.
///
/// ```compile_fail
/// use praxis_policy_core::host::HttpTransportSlot;
/// use praxis_policy_core::hooks::payload::Extensions;
/// let ext = Extensions::default();
/// let _stashed: HttpTransportSlot = ext.http_transport.clone();
/// ```
#[derive(Debug, Default)]
pub struct HttpTransportSlot {
    deadline: InvocationDeadline,
    slot: ServiceSlot<Arc<dyn HttpTransport>>,
}

impl HttpTransportSlot {
    /// A slot holding `transport`, for a host or test wiring one in.
    #[must_use]
    pub fn installed(transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            deadline: InvocationDeadline::default(),
            slot: ServiceSlot::Available(transport),
        }
    }

    /// A slot recording that a transport exists but this plugin may not
    /// use it, so the error names the capability rather than blaming the
    /// host for installing nothing.
    #[must_use]
    pub fn withheld() -> Self {
        Self {
            deadline: InvocationDeadline::default(),
            slot: ServiceSlot::NotPermitted,
        }
    }

    /// Whether a transport is present and permitted.
    #[must_use]
    pub fn is_available(&self) -> bool {
        self.slot.is_available()
    }

    pub(crate) fn slot(&self) -> &ServiceSlot<Arc<dyn HttpTransport>> {
        &self.slot
    }

    /// Preserve the deadline while attaching the host's current transport.
    pub(crate) fn install(&mut self, transport: Arc<dyn HttpTransport>) {
        self.slot = ServiceSlot::Available(transport);
    }

    /// Deadline-only copy used when `Extensions::clone` drops host authority.
    pub(crate) fn detached(&self) -> Self {
        Self {
            deadline: self.deadline,
            slot: ServiceSlot::NotInstalled,
        }
    }

    /// Remaining invocation time carried independently of service authority.
    pub(crate) fn remaining(&self) -> Option<Duration> {
        self.deadline.remaining()
    }

    /// Replace the host-seeded invocation deadline.
    pub(crate) fn set_deadline(&mut self, remaining: Duration) {
        self.deadline.cap(remaining);
    }

    /// A second slot carrying the same verdict, for building the per-plugin
    /// filtered view.
    ///
    /// This is what `Clone` would be, minus the public impl a plugin could
    /// reach. The one caller is `filter_extensions`, which has just decided
    /// this plugin's grant and is recording it. `Extensions::clone` does not
    /// use it: a copy carries no transport, so a stashed copy cannot outlive
    /// the grant it was built under.
    pub(crate) fn rebuilt(&self) -> Self {
        Self {
            deadline: self.deadline,
            slot: self.slot.clone(),
        }
    }

    /// Preserve the deadline while recording a withheld capability.
    pub(crate) fn withheld_rebuilt(&self) -> Self {
        Self {
            deadline: self.deadline,
            slot: ServiceSlot::NotPermitted,
        }
    }
}

/// Host services during `Plugin::initialize_with`, before any request.
///
/// The engine builds one per plugin, applying that plugin's capability
/// grants, and drops it when initialization returns. A plugin must not
/// retain anything from it; see the module note on borrowing per call.
///
/// Not `Clone`, for the same reason [`HttpTransportSlot`] is not: a plugin
/// handed `&InitExtensions` could otherwise copy it, keep it past
/// initialization, and call host services against grants decided at startup.
/// Nothing needs to clone it; every caller takes it by reference.
#[derive(Debug, Default)]
pub struct InitExtensions {
    http: HttpTransportSlot,
    callout_observer: Option<CalloutObserverSlot>,

    /// The secrets this plugin's entry grants, by name.
    ///
    /// `None` for a grant naming a value nothing declares, so the plugin's
    /// error says to declare it rather than to grant it.
    secrets: HashMap<String, Option<SecretRef>>,
}

#[derive(Clone)]
struct CalloutObserverSlot(Arc<dyn CalloutObserver>);

impl fmt::Debug for CalloutObserverSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CalloutObserverSlot")
    }
}

impl InitExtensions {
    /// An empty set of services, as a host that installed nothing would
    /// produce. Also the shape a test wants when the plugin under test
    /// needs none.
    pub fn new() -> Self {
        Self::default()
    }

    /// The optional host-owned consumer for metadata callout observations.
    #[must_use]
    pub fn callout_observer(&self) -> Option<&Arc<dyn CalloutObserver>> {
        self.callout_observer.as_ref().map(|slot| &slot.0)
    }

    /// Attach the host's observer for metadata callout observations.
    #[must_use]
    pub fn with_callout_observer(mut self, observer: Arc<dyn CalloutObserver>) -> Self {
        self.callout_observer = Some(CalloutObserverSlot(observer));
        self
    }

    /// Ask the host transport whether it would accept `req`, without sending it.
    ///
    /// Lets a plugin refuse at load a request the host will refuse at run
    /// time, such as a TLS profile the host has not bound to the destination.
    /// The same capability gate applies as for sending.
    ///
    /// ```
    /// use praxis_policy_core::host::{HttpRequestError, InitExtensions};
    /// use praxis_policy_core::http::HttpRequest;
    ///
    /// let ext = InitExtensions::new();
    /// let probe = HttpRequest::get("https://billing.internal/").tls_profile("billing");
    /// assert!(matches!(
    ///     ext.validate_http_request(&probe),
    ///     Err(HttpRequestError::Unavailable(_))
    /// ));
    /// ```
    ///
    /// # Errors
    ///
    /// [`HttpRequestError::Unavailable`] when no transport is installed or the
    /// plugin lacks `perform_http`, and [`HttpRequestError::Transport`] when
    /// the transport refuses the request.
    pub fn validate_http_request(&self, req: &HttpRequest) -> Result<(), HttpRequestError> {
        let transport = self.http.slot().get(HTTP_SERVICE, HTTP_CAPABILITY)?;
        transport.validate_request(req)?;
        Ok(())
    }

    /// Exchange the name of a declared secret for a handle to its value.
    ///
    /// The plugin's entry must hold `read_secret:<name>`, and `secrets.values`
    /// must declare `name`. Every declared value is resolved before any plugin
    /// initializes, so a granted handle always has a value behind it.
    ///
    /// Keep the [`SecretRef`], not what [`SecretRef::get`] returns: the handle
    /// reads through, so a host's `refresh_secrets()` reaches it. Unlike the
    /// HTTP operation, this is offered here only and not at request time. The
    /// grant is fixed for the life of the plugin instance.
    ///
    /// ```
    /// use praxis_policy_core::host::{InitExtensions, SecretAccessError};
    ///
    /// let ext = InitExtensions::new();
    /// assert_eq!(
    ///     ext.resolve_secret("verifier_token").unwrap_err(),
    ///     SecretAccessError::NotPermitted { name: "verifier_token".to_owned() },
    /// );
    /// ```
    ///
    /// # Errors
    ///
    /// [`SecretAccessError::NotPermitted`] when the entry does not grant
    /// `name`, and [`SecretAccessError::Undeclared`] when it does and nothing
    /// declares it.
    pub fn resolve_secret(&self, name: &str) -> Result<SecretRef, SecretAccessError> {
        match self.secrets.get(name) {
            Some(Some(secret)) => Ok(secret.clone()),
            Some(None) => Err(SecretAccessError::Undeclared {
                name: name.to_owned(),
            }),
            None => Err(SecretAccessError::NotPermitted {
                name: name.to_owned(),
            }),
        }
    }

    /// Attach the HTTP transport, having already decided the plugin may
    /// have it.
    ///
    /// The capability check belongs to the caller (the engine) because
    /// only it holds the plugin's authoritative grants; this type just
    /// carries the verdict.
    #[must_use]
    pub fn with_http(mut self, http: Arc<dyn HttpTransport>) -> Self {
        self.http = HttpTransportSlot::installed(http);
        self
    }

    /// Record that a transport exists but this plugin may not use it.
    #[must_use]
    pub fn with_http_withheld(mut self) -> Self {
        self.http = HttpTransportSlot::withheld();
        self
    }

    /// Grant the declared secret `name`, having already decided the plugin
    /// holds its [`secret_capability`].
    #[must_use]
    pub fn with_secret(mut self, name: impl Into<String>, secret: SecretRef) -> Self {
        self.secrets.insert(name.into(), Some(secret));
        self
    }

    /// Record a grant for `name` that no declared value backs.
    #[must_use]
    pub fn with_undeclared_secret(mut self, name: impl Into<String>) -> Self {
        self.secrets.insert(name.into(), None);
        self
    }
}

#[async_trait]
impl HostServices for InitExtensions {
    async fn http_request(
        &self,
        req: HttpRequest,
        retry: RetryPolicy,
    ) -> Result<HttpResponse, HttpRequestError> {
        run_request(&self.http, req, retry, None).await
    }
}

/// The capability that grants a plugin the declared secret `name`.
///
/// ```
/// use praxis_policy_core::host::secret_capability;
///
/// assert_eq!(secret_capability("verifier_token"), "read_secret:verifier_token");
/// ```
#[must_use]
pub fn secret_capability(name: &str) -> String {
    format!("{SECRET_CAPABILITY_PREFIX}{name}")
}

/// Why a plugin could not have a declared secret.
///
/// Both variants are config problems with different fixes, so each message
/// names its own. Neither carries the value, and neither names the plugin:
/// the engine already tags an initialization failure with it.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum SecretAccessError {
    /// The plugin's entry does not grant this secret.
    #[error(
        "reads the secret '{name}' but does not declare '{capability}'; add it to the \
         plugin's `capabilities` in config",
        capability = secret_capability(.name)
    )]
    NotPermitted {
        /// The secret the plugin asked for.
        name: String,
    },

    /// The entry grants the secret, and `secrets.values` declares nothing by
    /// that name.
    #[error(
        "is granted the secret '{name}', but `secrets.values` declares no value by that \
         name; declare it there"
    )]
    Undeclared {
        /// The secret the plugin asked for.
        name: String,
    },
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use bytes::Bytes;

    /// Ask for the service the only way a plugin can: by using it.
    async fn probe(ext: &InitExtensions) -> Result<HttpResponse, HttpRequestError> {
        ext.http_request(
            HttpRequest::get("https://example.test/probe"),
            RetryPolicy::none(),
        )
        .await
    }

    #[derive(Debug)]
    struct StubTransport;

    #[async_trait]
    impl HttpTransport for StubTransport {
        async fn execute(&self, _req: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
            Ok(HttpResponse::new(200, Bytes::from_static(b"{}")))
        }
    }

    #[tokio::test]
    async fn an_uninstalled_service_names_the_host_not_the_operator() {
        // The distinction matters operationally: nothing in policy YAML
        // fixes a host that forgot to wire a transport, so the message
        // must not send an operator looking there.
        let ext = InitExtensions::new();
        let err = probe(&ext).await.expect_err("nothing was installed");
        assert!(matches!(
            err,
            HttpRequestError::Unavailable(ServiceError::NotInstalled { .. })
        ));
        let msg = err.to_string();
        assert!(msg.contains("embedding host"), "{msg}");
    }

    #[tokio::test]
    async fn a_withheld_service_names_the_capability_to_add() {
        // The opposite case: the host did its part, and the fix is one
        // line of config. The message has to say which line.
        let ext = InitExtensions::new().with_http_withheld();
        let err = probe(&ext)
            .await
            .expect_err("the capability was not granted");
        assert!(matches!(
            err,
            HttpRequestError::Unavailable(ServiceError::NotPermitted { .. })
        ));
        let msg = err.to_string();
        assert!(msg.contains("perform_http"), "{msg}");
        assert!(msg.contains("capabilities"), "{msg}");
    }

    #[tokio::test]
    async fn an_available_service_is_usable_through_the_trait() {
        let ext = InitExtensions::new().with_http(Arc::new(StubTransport));
        let svc: &dyn HostServices = &ext;
        let resp = svc
            .http_request(
                HttpRequest::get("https://example.com/jwks"),
                RetryPolicy::none(),
            )
            .await
            .expect("the stub answers");
        assert_eq!(resp.status, 200);
    }

    #[tokio::test]
    async fn withheld_and_uninstalled_are_distinguishable() {
        // The whole reason ServiceSlot is not an Option.
        let uninstalled = InitExtensions::new();
        let withheld = InitExtensions::new().with_http_withheld();
        assert_ne!(
            probe(&uninstalled).await.unwrap_err(),
            probe(&withheld).await.unwrap_err()
        );
        assert!(!uninstalled.http.is_available());
        assert!(!withheld.http.is_available());
    }

    #[tokio::test]
    async fn transport_failures_report_attempts_and_refusals_report_none() {
        let refused = HttpRequestError::from(HttpTransportError::Rejected("egress".to_owned()));
        assert_eq!(refused.attempts(), 0, "a refusal dispatched nothing");
        assert!(matches!(
            refused.transport_error(),
            Some(HttpTransportError::Rejected(_))
        ));

        let unavailable = HttpRequestError::from(ServiceError::NotInstalled { service: "http" });
        assert_eq!(unavailable.attempts(), 0);
        assert!(unavailable.transport_error().is_none());

        let slot = HttpTransportSlot::installed(Arc::new(
            crate::http_testing::FakeTransport::new()
                .fail("/x", HttpTransportError::Connect("refused".to_owned())),
        ));
        let failed = run_request(
            &slot,
            HttpRequest::get("https://idp.test/x"),
            RetryPolicy::idempotent(),
            None,
        )
        .await
        .expect_err("connect failure");
        assert!(
            matches!(
                failed,
                HttpRequestError::Transport {
                    error: HttpTransportError::Connect(_),
                    ..
                }
            ),
            "execution failures stay in the one transport variant: {failed:?}"
        );
        assert!(failed.attempts() > 1, "retries are counted: {failed:?}");
    }

    #[test]
    fn a_granted_secret_resolves_to_its_value() {
        let ext = InitExtensions::new().with_secret("token", SecretRef::fixed("hunter2"));
        let secret = ext.resolve_secret("token").expect("the secret is granted");
        assert_eq!(
            secret.get().as_str(),
            "hunter2",
            "a granted handle reads the declared value"
        );
    }

    #[test]
    fn an_ungranted_secret_names_the_capability_to_add() {
        let ext = InitExtensions::new().with_secret("token", SecretRef::fixed("hunter2"));
        let err = ext
            .resolve_secret("other")
            .expect_err("a grant for one name reaches no other");
        assert_eq!(
            err,
            SecretAccessError::NotPermitted {
                name: "other".to_owned()
            }
        );
        let msg = err.to_string();
        assert!(
            msg.contains("read_secret:other") && msg.contains("capabilities"),
            "the message names the grant to add, got: {msg}"
        );
    }

    #[test]
    fn a_grant_without_a_declaration_says_to_declare_it() {
        let ext = InitExtensions::new().with_undeclared_secret("token");
        let err = ext
            .resolve_secret("token")
            .expect_err("nothing declares the value");
        assert_eq!(
            err,
            SecretAccessError::Undeclared {
                name: "token".to_owned()
            }
        );
        assert!(
            err.to_string().contains("secrets.values"),
            "the message names the block to fix, got: {err}"
        );
    }

    #[test]
    fn a_debug_formatted_carrier_does_not_print_a_granted_value() {
        let ext = InitExtensions::new().with_secret("token", SecretRef::fixed("hunter2"));
        let printed = format!("{ext:?}");
        assert!(
            !printed.contains("hunter2"),
            "the carrier's Debug must not print secret bytes, got: {printed}"
        );
        assert!(
            printed.contains("token"),
            "the granted name stays visible for diagnostics, got: {printed}"
        );
    }
}
