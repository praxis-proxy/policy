// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// A default `HttpTransport` on hyper, for hosts that inject none.
//
// PPE performs no HTTP itself: a host installs a transport and plugins
// borrow it, so the process has one connection pool, one TLS trust
// store, and one egress path. A proxy embedding PPE injects its own. But
// a CLI, a test harness, or anyone using PPE standalone has no client to
// lend, and "PPE cannot fetch a JWKS unless you write a transport first"
// is a bad first experience. This is the batteries.
//
// hyper rather than a client library, because reqwest *is* hyper plus a
// convenience layer and that layer is what we are removing. The stack
// below was already in the tree underneath reqwest, so taking it
// directly adds nothing and drops the ~28 crates reachable only through
// reqwest — most of them the ICU block that `url` pulls for IDNA-correct
// parsing, which `http::Uri` does not need and JWKS endpoints do not use.
//
// What we give up with the convenience layer, and why each is fine or
// better here:
//
//   * Redirect following — a JWKS URL that redirects is a URL that can
//     be redirected to an attacker's host. Not following is the safer
//     default and reqwest had to be told to stop.
//   * Automatic decompression — the documents are small.
//   * A JSON helper — callers parse with serde anyway.
//   * Cookie handling — irrelevant to a token endpoint.
//
// Not auto-wired. `install_default_http_transport` is an explicit call,
// so a stray feature unification cannot silently give a host a second
// HTTP stack it did not ask for.

use std::collections::HashMap;
use std::error::Error;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::{GaiResolver, Name};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use praxis_policy_core::http::{HttpRequest, HttpResponse, HttpTransport, HttpTransportError};
use praxis_policy_core::http_destination::PrivateDestinations;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tower_service::Service;

/// Marker in resolver errors so [`classify`] can turn a filtered DNS
/// result into [`HttpTransportError::Rejected`] rather than `Connect`.
const EGRESS_DENIED_PREFIX: &str = "ppe-egress-denied:";

/// The pooling client, shared by every request this transport serves.
type HyperClient = Client<HttpsConnector<HttpConnector<EgressResolver>>, Full<Bytes>>;

/// Host-owned TLS material for one named outbound profile.
///
/// Policy configuration carries only the profile name. Certificate and key
/// bytes are supplied by the host and never enter policy YAML, requests, or
/// audit records. Client keys must be PKCS#8 DER.
///
/// A profile is bound to the HTTPS destinations the host names for it. A
/// request selecting the profile for any other destination is rejected
/// before dispatch, so registering an mTLS identity does not let policy
/// present it to an arbitrary server.
///
/// ```
/// use praxis_policy::TlsProfile;
///
/// let profile = TlsProfile::for_destinations(["billing.internal", "idp.internal:8443"])
///     .expect("valid destinations");
/// assert!(format!("{profile:?}").contains("destination_count: 2"));
/// ```
#[derive(Clone)]
pub struct TlsProfile {
    /// HTTPS destinations this profile may be used for, as lowercase host and port.
    destinations: Vec<(String, u16)>,
    /// Additional trust anchors, encoded as DER certificates.
    root_certificates: Vec<Vec<u8>>,
    /// A validated client certificate chain and matching private key.
    client_identity: Option<ClientIdentity>,
}

#[derive(Clone)]
struct ClientIdentity {
    certificates: Vec<Vec<u8>>,
    private_key: Vec<u8>,
}

impl std::fmt::Debug for TlsProfile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TlsProfile")
            .field("destination_count", &self.destinations.len())
            .field("root_certificate_count", &self.root_certificates.len())
            .field(
                "client_certificate_count",
                &self
                    .client_identity
                    .as_ref()
                    .map_or(0, |identity| identity.certificates.len()),
            )
            .field("has_client_identity", &self.client_identity.is_some())
            .finish()
    }
}

impl TlsProfile {
    /// A profile usable only for the given HTTPS destinations.
    ///
    /// Each destination is `host` or `host:port`; the port defaults to 443.
    /// Hosts compare case-insensitively and the port must match exactly.
    ///
    /// # Errors
    ///
    /// Returns [`HttpTransportError::InvalidRequest`] when the list is empty
    /// or an entry is not a bare authority.
    pub fn for_destinations<I, S>(destinations: I) -> Result<Self, HttpTransportError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let destinations = destinations
            .into_iter()
            .map(|destination| parse_destination(destination.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        if destinations.is_empty() {
            return Err(HttpTransportError::InvalidRequest(
                "TLS profile must name at least one destination".to_owned(),
            ));
        }
        Ok(Self {
            destinations,
            root_certificates: Vec::new(),
            client_identity: None,
        })
    }

    /// Add trust anchors, encoded as DER certificates, to the Web-PKI roots.
    ///
    /// # Errors
    ///
    /// Returns [`HttpTransportError::InvalidRequest`] when a certificate does
    /// not parse as a trust anchor, so bad material fails at registration
    /// rather than as a connect error on the first request.
    pub fn with_roots(
        mut self,
        root_certificates: Vec<Vec<u8>>,
    ) -> Result<Self, HttpTransportError> {
        let mut store = rustls::RootCertStore::empty();
        for (index, root) in root_certificates.iter().enumerate() {
            store
                .add(CertificateDer::from(root.as_slice()))
                .map_err(|error| {
                    HttpTransportError::InvalidRequest(format!(
                        "TLS root certificate {index}: {error}"
                    ))
                })?;
        }
        self.root_certificates = root_certificates;
        Ok(self)
    }

    /// Add a client identity after validating its nonempty chain and matching
    /// PKCS#8 private key. Client pools remain lazy; this validates material
    /// without opening a connection.
    ///
    /// # Errors
    ///
    /// Returns [`HttpTransportError::InvalidRequest`] when the chain is empty,
    /// the key is malformed, or the key does not match the leaf certificate.
    pub fn with_client_identity(
        mut self,
        certificates: Vec<Vec<u8>>,
        private_key: Vec<u8>,
    ) -> Result<Self, HttpTransportError> {
        self.client_identity = Some(ClientIdentity::new(certificates, private_key)?);
        Ok(self)
    }

    fn permits(&self, host: &str, port: u16) -> bool {
        self.destinations.iter().any(|(allowed, allowed_port)| {
            *allowed_port == port && allowed.eq_ignore_ascii_case(host)
        })
    }
}

impl ClientIdentity {
    fn new(certificates: Vec<Vec<u8>>, private_key: Vec<u8>) -> Result<Self, HttpTransportError> {
        if certificates.is_empty() {
            return Err(HttpTransportError::InvalidRequest(
                "TLS client identity requires a certificate chain".to_owned(),
            ));
        }
        let certificate_chain = certificates
            .iter()
            .cloned()
            .map(CertificateDer::from)
            .collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key.clone()));
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(ring_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|error| {
                HttpTransportError::InvalidRequest(format!("TLS client identity: {error}"))
            })?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_client_auth_cert(certificate_chain, key)
            .map_err(|error| {
                HttpTransportError::InvalidRequest(format!("TLS client identity: {error}"))
            })?;
        Ok(Self {
            certificates,
            private_key,
        })
    }
}

/// A `HttpTransport` backed by hyper with rustls.
///
/// One instance serves the whole process. The pool, the TLS
/// configuration, and every keepalive connection live inside it, which
/// is the point: a second instance would be a second pool against the
/// same `IdP`.
///
/// # Lazy by construction
///
/// The client is built on first use, not in the constructor. A host may
/// build this during `PolicyEngine::initialize()`, and some hosts drive
/// that on a short-lived runtime that is dropped before the first
/// request arrives — Praxis does exactly this, because its filter
/// factory signature is sync. Connections created eagerly would be bound
/// to that dead reactor. Building on first use means the pool lands on
/// whichever runtime actually serves traffic.
#[derive(Debug)]
pub struct HyperTransport {
    clients: Arc<Mutex<HashMap<Option<String>, HyperClient>>>,
    tls_profiles: Arc<Mutex<HashMap<String, TlsProfile>>>,
    connect_timeout: Duration,
    pool_idle_timeout: Option<Duration>,
    pool_max_idle_per_host: usize,
    tcp_keepalive: Option<Duration>,
    http2: bool,
    /// When true, skip [`http_addr`](praxis_policy_core::http_addr). For a
    /// local `IdP` or a test harness on loopback. Default is false.
    allow_private_destinations: bool,
    /// The private destinations permitted while the rest stay refused.
    private_destinations: Arc<PrivateDestinations>,
    /// Whether PPE adds a `traceparent` to requests. Default is false.
    propagate_trace_context: bool,
}

impl Default for HyperTransport {
    fn default() -> Self {
        Self {
            clients: Arc::new(Mutex::new(HashMap::new())),
            tls_profiles: Arc::new(Mutex::new(HashMap::new())),
            // A fixed default rather than "whatever the first request
            // asked for": the connector is built once and shared, so
            // deferring to a request would make the pool-wide bound
            // depend on which call happened to arrive first.
            connect_timeout: praxis_policy_core::http::DEFAULT_CONNECT_TIMEOUT,
            // hyper-util's own default, but only if a timer is wired —
            // see `client()`.
            pool_idle_timeout: Some(Duration::from_secs(90)),
            // Matches what reqwest resolved to. Idle eviction is what
            // actually bounds the pool; this is the second line.
            pool_max_idle_per_host: usize::MAX,
            // Off in both reqwest and hyper-util by default. On here,
            // deliberately — see the field docs on `with_tcp_keepalive`.
            tcp_keepalive: Some(Duration::from_secs(60)),
            // ALPN offers h2 and falls back to http/1.1, so this costs
            // nothing against a peer that does not speak it.
            http2: true,
            allow_private_destinations: false,
            private_destinations: Arc::default(),
            propagate_trace_context: false,
        }
    }
}

impl HyperTransport {
    /// A transport that builds its pool on first use.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or replace a host-owned named TLS profile.
    ///
    /// Every existing pool is dropped, so new requests cannot reuse
    /// connections authenticated with old material.
    #[must_use]
    pub fn with_tls_profile(mut self, name: impl Into<String>, profile: TlsProfile) -> Self {
        self.tls_profiles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(name.into(), profile);
        self.clients = Arc::new(Mutex::new(HashMap::new()));
        self
    }

    /// Replace host-owned profiles during configuration rotation.
    ///
    /// Every pool, including the default one, is dropped; in-flight
    /// requests finish on their existing connections.
    ///
    /// # Errors
    ///
    /// Returns a transport error if a synchronization primitive is poisoned.
    pub fn replace_tls_profiles(
        &self,
        profiles: HashMap<String, TlsProfile>,
    ) -> Result<(), HttpTransportError> {
        let mut installed_profiles = self.tls_profiles.lock().map_err(|_error| {
            HttpTransportError::Connect("TLS profile lock poisoned".to_owned())
        })?;
        let mut clients = self.clients.lock().map_err(|_error| {
            HttpTransportError::Connect("HTTP client lock poisoned".to_owned())
        })?;
        *installed_profiles = profiles;
        clients.clear();
        Ok(())
    }

    /// How long an idle pooled connection is kept before eviction.
    ///
    /// `None` keeps idle connections indefinitely, which is rarely what
    /// anyone wants against an `IdP` behind a load balancer.
    #[must_use]
    pub fn with_pool_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.pool_idle_timeout = timeout;
        self
    }

    /// Cap idle connections retained per host.
    ///
    /// Defaults to unlimited, matching reqwest, because idle eviction is
    /// the primary bound. Set this when an embedder needs a hard ceiling
    /// on sockets rather than a time-based one.
    #[must_use]
    pub fn with_pool_max_idle_per_host(mut self, max: usize) -> Self {
        self.pool_max_idle_per_host = max;
        self
    }

    /// TCP keepalive probe interval on pooled connections.
    ///
    /// On by default at 60s, which differs from both reqwest and
    /// hyper-util. The reason is the retry contract rather than
    /// throughput: a NAT or load balancer that silently drops an idle
    /// connection leaves the pool holding a socket it believes is good.
    /// The next request writes into it and gets a reset, which surfaces
    /// as [`HttpTransportError::Io`] — and `Io` reads as *may have
    /// reached the peer*, so a token mint will refuse to retry a request
    /// that in truth never left the process. Keepalive shrinks that
    /// window by detecting the dead peer before a request is handed the
    /// socket.
    ///
    /// `None` disables it.
    #[must_use]
    pub fn with_tcp_keepalive(mut self, interval: Option<Duration>) -> Self {
        self.tcp_keepalive = interval;
        self
    }

    /// The connect bound applied to every request.
    ///
    /// Defaults to [`DEFAULT_CONNECT_TIMEOUT`]. It is fixed at
    /// construction because the connector is built once and shared; a
    /// per-request connect bound would mean a per-request connector, and
    /// therefore a per-request pool, which is the whole thing this
    /// transport exists to avoid.
    ///
    /// So this transport does not honor [`HttpRequest::connect_timeout`],
    /// which is documented as a hint for that reason. A request asking
    /// for a tighter bound is still bounded by its overall `timeout`.
    ///
    /// [`DEFAULT_CONNECT_TIMEOUT`]: praxis_policy_core::http::DEFAULT_CONNECT_TIMEOUT
    /// [`HttpRequest::connect_timeout`]: praxis_policy_core::http::HttpRequest::connect_timeout
    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Offer HTTP/2 during TLS negotiation.
    ///
    /// On by default. ALPN advertises `h2` and `http/1.1`, so a peer that
    /// does not speak HTTP/2 simply negotiates HTTP/1.1 and nothing
    /// changes. Plaintext connections stay HTTP/1.1 regardless, since
    /// there is no ALPN to negotiate over.
    ///
    /// It is worth having: a delegating deployment mints a token per
    /// request, and HTTP/2 carries those concurrently over one connection
    /// instead of one connection each. That removes both the per-request
    /// connection churn and the head-of-line blocking an HTTP/1.1 pool
    /// has, where a slow response holds its connection against every
    /// other request waiting for one.
    ///
    /// Set `false` to force HTTP/1.1. The reason to reach for it is an
    /// `IdP` whose HTTP/2 implementation misbehaves — rare, but the
    /// failure would otherwise be a puzzling one to diagnose, so the
    /// escape hatch is worth its two lines.
    #[must_use]
    pub fn with_http2(mut self, enabled: bool) -> Self {
        self.http2 = enabled;
        self
    }

    /// Permit destinations [`http_addr`](praxis_policy_core::http_addr)
    /// would refuse: loopback, RFC 1918, link-local (including cloud
    /// metadata), CGNAT.
    ///
    /// Default is to refuse them. It opens all of them to every caller of
    /// this transport; [`Self::with_private_destinations`] opens named ones.
    /// Reach for this in tests that bind a mock on `127.0.0.1`.
    /// A host that injects its own transport never sees this knob —
    /// that transport's egress policy is the one that counts.
    #[must_use]
    pub fn with_allow_private_destinations(mut self) -> Self {
        self.allow_private_destinations = true;
        self.clients = Arc::new(Mutex::new(HashMap::new()));
        self
    }

    /// Send a W3C `traceparent` on every request, so peers can correlate
    /// their spans with the policy invocation.
    ///
    /// Off by default, because the identifiers then reach every destination
    /// this transport serves, including third-party identity providers. The
    /// outbound span is a child of the inbound context and inherits its
    /// sampled flag; `tracestate` is never sent.
    #[must_use]
    pub const fn with_trace_context_propagation(mut self) -> Self {
        self.propagate_trace_context = true;
        self
    }

    /// Permit named private destinations and keep refusing the rest.
    ///
    /// For an `IdP`, Vault or metadata source on a private address. The check
    /// is on the address dialled, so a listed name that resolves outside its
    /// networks is refused. Replaces an earlier list, and undoes
    /// [`Self::with_allow_private_destinations`]: the later of the two applies.
    ///
    /// ```
    /// use praxis_policy::HyperTransport;
    /// use praxis_policy_core::http_destination::{PrivateDestination, PrivateDestinations};
    ///
    /// let vault = PrivateDestination::new("vault.svc", &[8200], &["10.0.0.0/8"])?;
    /// let transport =
    ///     HyperTransport::new().with_private_destinations(PrivateDestinations::new([vault])?);
    /// # Ok::<(), praxis_policy_core::http_destination::PrivateDestinationError>(())
    /// ```
    #[must_use]
    pub fn with_private_destinations(mut self, destinations: PrivateDestinations) -> Self {
        self.private_destinations = Arc::new(destinations);
        self.allow_private_destinations = false;
        // A pool built earlier resolves and connects under the old list.
        self.clients = Arc::new(Mutex::new(HashMap::new()));
        self
    }

    /// Return the shared client, building it on first use.
    fn client(
        &self,
        profile: Option<&str>,
        uri: &http::Uri,
    ) -> Result<HyperClient, HttpTransportError> {
        let key = profile.map(str::to_owned);
        // Keep this guard while acquiring the client lock. Rotation acquires
        // the same locks in this order, so the profile authorized here for
        // this destination is the one whose pool is returned or built.
        let profiles = self.tls_profiles.lock().map_err(|_error| {
            HttpTransportError::Connect("TLS profile lock poisoned".to_owned())
        })?;
        let tls_profile = profile
            .map(|name| authorized_profile(&profiles, name, uri))
            .transpose()?;
        let mut clients = self.clients.lock().map_err(|_error| {
            HttpTransportError::Connect("HTTP client lock poisoned".to_owned())
        })?;
        if let Some(client) = clients.get(&key) {
            return Ok(client.clone());
        }
        let built = Self::build_client(self, tls_profile)?;
        clients.insert(key, built.clone());
        Ok(built)
    }

    /// Build a pooling client.
    fn build_client(
        &self,
        profile: Option<&TlsProfile>,
    ) -> Result<HyperClient, HttpTransportError> {
        let mut http = HttpConnector::new_with_resolver(EgressResolver {
            allow_private: self.allow_private_destinations,
            destinations: Arc::clone(&self.private_destinations),
        });
        // The HTTPS connector wraps this one, so it must accept the
        // `https` scheme rather than rejecting it as non-HTTP.
        http.enforce_http(false);
        http.set_connect_timeout(Some(self.connect_timeout));
        // hyper-util defaults this to false; reqwest sets it true.
        // Leaving Nagle on would let a small request body — a token
        // exchange form is a couple of hundred bytes — sit waiting to
        // coalesce with data that never comes, adding tens of
        // milliseconds to a call on the request path.
        http.set_nodelay(true);
        http.set_keepalive(self.tcp_keepalive);

        // Select `ring` locally: a host may load both supported providers,
        // leaving rustls without a process default. Do not install one here.
        // Keep the webpki roots used by the previous connector configuration.
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(profile) = profile {
            for root in &profile.root_certificates {
                roots.add(CertificateDer::from(root.clone())).map_err(|e| {
                    HttpTransportError::Connect(format!("TLS root certificate: {e}"))
                })?;
            }
        }
        let tls_builder =
            rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(ring_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| {
                    HttpTransportError::Connect(format!("rustls client configuration: {e}"))
                })?
                .with_root_certificates(roots);
        let tls_config = if let Some(identity) =
            profile.and_then(|profile| profile.client_identity.as_ref())
        {
            tls_builder
                .with_client_auth_cert(
                    identity
                        .certificates
                        .iter()
                        .cloned()
                        .map(CertificateDer::from)
                        .collect(),
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.private_key.clone())),
                )
                .map_err(|error| {
                    HttpTransportError::Connect(format!("TLS client identity: {error}"))
                })?
        } else {
            tls_builder.with_no_client_auth()
        };

        let tls = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls_config)
            // `https_or_http`, not `https_only`: `identity-jwt`
            // supports an explicit `insecure_http: true` for local
            // development, and it already refuses plaintext by
            // default one layer up. Enforcing here as well would
            // make that setting silently ineffective.
            .https_or_http();

        // `enable_all_versions` advertises ALPN `h2, http/1.1`;
        // `enable_http1` advertises none. Either way a peer that
        // cannot do HTTP/2 gets HTTP/1.1, and plaintext gets it
        // regardless since there is no ALPN without TLS.
        let https = if self.http2 {
            tls.enable_all_versions().wrap_connector(http)
        } else {
            tls.enable_http1().wrap_connector(http)
        };

        let client = Client::builder(TokioExecutor::new())
            // Without a timer, `pool_idle_timeout` silently does
            // nothing and idle connections are never evicted. With
            // `pool_max_idle_per_host` defaulting to unlimited, that
            // is unbounded socket growth against a busy `IdP`, which
            // is a slow leak rather than an error anyone would see.
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(self.pool_idle_timeout)
            .pool_max_idle_per_host(self.pool_max_idle_per_host)
            .build(https);

        Ok(client)
    }
}

/// Map a hyper client error onto the transport vocabulary.
///
/// The distinction that matters is whether the peer could have acted on
/// the request: a caller uses it to decide between retrying and
/// recording an indeterminate outcome. `is_connect()` is the only signal
/// hyper gives us that nothing was sent, so anything else is `Io`, which
/// reads as "may have reached the peer" and the safe direction to err
/// in. Guessing `Connect` for an ambiguous failure would license a retry
/// that mints a second token.
///
/// hyper-util's Display is `client error ({kind})` and does not include
/// the source chain, so matching that string never sees
/// [`EGRESS_DENIED_PREFIX`]. Walk [`Error::source`] instead; otherwise a
/// filtered hostname reports `Connect`, maps to `idp_unreachable`, and
/// is retried against a destination that can never be reached.
///
/// The resolver only speaks while connecting. After that, the chain can hold
/// text from the peer, such as the debug data of an HTTP/2 `GOAWAY`, and a
/// marker in it says nothing.
fn classify(err: &hyper_util::client::legacy::Error) -> HttpTransportError {
    let msg = err.to_string();
    if !err.is_connect() {
        return HttpTransportError::Io(msg);
    }
    denied_reason(err).map_or(
        HttpTransportError::Connect(msg),
        HttpTransportError::Rejected,
    )
}

/// The private-address reason [`EgressResolver`] stuffed behind
/// [`EGRESS_DENIED_PREFIX`], if any layer of `err` carries it.
fn denied_reason(err: &(dyn Error + 'static)) -> Option<String> {
    let mut cur = Some(err);
    while let Some(e) = cur {
        if let Some((_, reason)) = e.to_string().split_once(EGRESS_DENIED_PREFIX) {
            return Some(reason.trim().to_owned());
        }
        cur = e.source();
    }
    None
}

/// DNS resolver that drops addresses the egress policy would refuse. IP
/// literals never hit DNS, so [`HyperTransport::execute`]
/// checks those separately; this is the connect-time check the table's
/// docs require, so a name that rebinds from public to metadata is
/// refused on the lookup that actually dials.
///
/// The connector dials the `SocketAddr`s this resolver returns. A later
/// DNS update does not change the peer: we never resolve a second time
/// between the filter and `connect`. The residual is that an address we
/// accepted is still a public host, and this transport cannot see whether
/// that host forwards to a private one.
#[derive(Clone, Debug)]
struct EgressResolver {
    allow_private: bool,
    destinations: Arc<PrivateDestinations>,
}

impl Service<Name> for EgressResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let allow_private = self.allow_private;
        let destinations = Arc::clone(&self.destinations);
        let host = name.as_str().to_owned();
        let fut = GaiResolver::new().call(name);
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = fut.await?.collect();
            if allow_private {
                return Ok(addrs.into_iter());
            }
            let mut kept = Vec::new();
            let mut denied = None;
            for addr in addrs {
                match destinations.denial(&host, &addr.ip()) {
                    Some(reason) => denied = Some(reason),
                    None => kept.push(addr),
                }
            }
            if kept.is_empty() {
                let reason = denied.unwrap_or("no resolvable addresses");
                return Err(format!("{EGRESS_DENIED_PREFIX}{reason}").into());
            }
            Ok(kept.into_iter())
        })
    }
}

#[async_trait]
impl HttpTransport for HyperTransport {
    fn propagates_trace_context(&self) -> bool {
        self.propagate_trace_context
    }

    fn validate_request(&self, req: &HttpRequest) -> Result<(), HttpTransportError> {
        let Some(profile) = req.tls_profile.as_deref() else {
            return Ok(());
        };
        let uri: http::Uri = req
            .url
            .parse()
            .map_err(|e| HttpTransportError::InvalidRequest(format!("url '{}': {e}", req.url)))?;
        let profiles = self.tls_profiles.lock().map_err(|_error| {
            HttpTransportError::Connect("TLS profile lock poisoned".to_owned())
        })?;
        authorized_profile(&profiles, profile, &uri).map(drop)
    }

    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
        let uri: http::Uri = req
            .url
            .parse()
            .map_err(|e| HttpTransportError::InvalidRequest(format!("url '{}': {e}", req.url)))?;

        if uri.host().is_none() {
            return Err(HttpTransportError::InvalidRequest(format!(
                "url '{}' has no host",
                req.url
            )));
        }

        // Build the pool even when the destination is later refused, so
        // a refused first request still lands the client on the runtime
        // that served it.
        let client = self.client(req.tls_profile.as_deref(), &uri)?;

        if !self.allow_private_destinations
            && let Some(host) = uri.host()
        {
            // The resolver sees the host without the port.
            let port = uri.port_u16().unwrap_or_else(|| default_port(&uri));
            let denied = self
                .private_destinations
                .port_denial(host, port)
                .or_else(|| {
                    host_as_ip(host).and_then(|ip| self.private_destinations.denial(host, &ip))
                });
            if let Some(reason) = denied {
                return Err(HttpTransportError::Rejected(reason.to_owned()));
            }
        }

        let mut builder = http::Request::builder().method(req.method.clone()).uri(uri);
        // Safe: `Request::builder()` starts with an empty header map and
        // no error, so the map is present until a fallible step runs.
        if let Some(headers) = builder.headers_mut() {
            headers.clone_from(&req.headers);
        }
        let hyper_req = builder
            .body(Full::new(req.body.clone()))
            .map_err(|e| HttpTransportError::InvalidRequest(e.to_string()))?;

        // `req.connect_timeout` is not consulted: the bound belongs to the
        // shared connector. See `with_connect_timeout`. The overall
        // deadline below still covers the connect phase.
        let limit = req.max_response_bytes;

        // The deadline covers the *whole* exchange, headers and body.
        //
        // Wrapping only `client.request()` would bound nothing useful:
        // that future resolves as soon as the response head arrives, so
        // a peer that answers `200` and then stalls mid-body would hang
        // here forever — the precise failure a deadline exists to stop,
        // and the one that hangs gateway startup when a JWKS endpoint
        // goes bad. Both legs go inside one timeout.
        let exchange = async {
            let resp = client.request(hyper_req).await.map_err(|e| classify(&e))?;
            let (parts, body) = resp.into_parts();

            // Bound the body *during* collection, not after. Reading it
            // all and then checking the length is what the ceiling
            // exists to prevent: a hostile endpoint would already have
            // been buffered by the time we looked.
            //
            // `Limited` fails for two unrelated reasons — the ceiling was
            // exceeded, or the underlying body errored mid-stream — and
            // they must not collapse. Reporting a truncated connection as
            // `ResponseTooLarge` would send an operator to raise a limit
            // that was never the problem, and it lies about delivery:
            // an oversized response was answered in full, a broken one
            // was not.
            let body = match Limited::new(body, limit).collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(e) if e.downcast_ref::<LengthLimitError>().is_some() => {
                    let actual = limit.saturating_add(1);
                    return Err(if parts.status == http::StatusCode::UNAUTHORIZED {
                        HttpTransportError::UnauthorizedResponseTooLarge { actual, limit }
                    } else {
                        HttpTransportError::ResponseTooLarge { actual, limit }
                    });
                },
                Err(e) => {
                    return Err(if parts.status == http::StatusCode::UNAUTHORIZED {
                        HttpTransportError::UnauthorizedIo(e.to_string())
                    } else {
                        HttpTransportError::Io(e.to_string())
                    });
                },
            };

            Ok::<_, HttpTransportError>(
                HttpResponse::new(parts.status.as_u16(), body).with_headers(parts.headers),
            )
        };

        tokio::time::timeout(req.timeout, exchange)
            .await
            // `Elapsed` carries no detail worth keeping; the deadline is
            // already on the request the caller built.
            .map_err(|_elapsed| HttpTransportError::Timeout)?
    }
}

/// Resolve profile `name` from the locked map and check that it is bound to
/// the HTTPS destination of `uri`.
fn authorized_profile<'a>(
    profiles: &'a HashMap<String, TlsProfile>,
    name: &str,
    uri: &http::Uri,
) -> Result<&'a TlsProfile, HttpTransportError> {
    let (Some("https"), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
        return Err(HttpTransportError::Rejected(format!(
            "TLS profile `{name}` requires an HTTPS URL with a host"
        )));
    };
    let (host, port) = parse_destination(authority.as_str()).map_err(|_error| {
        HttpTransportError::Rejected(format!(
            "TLS profile `{name}` requires a plain host and valid port"
        ))
    })?;
    match profiles.get(name) {
        None => Err(HttpTransportError::Rejected(format!(
            "unknown TLS profile `{name}`"
        ))),
        Some(profile) if !profile.permits(&host, port) => Err(HttpTransportError::Rejected(
            format!("TLS profile `{name}` is not authorized for {host}:{port}"),
        )),
        Some(profile) => Ok(profile),
    }
}

/// Parse a profile destination, `host` or `host:port`, into a lowercase host
/// and port. Only a bare authority is accepted: no scheme, path, or userinfo.
fn parse_destination(destination: &str) -> Result<(String, u16), HttpTransportError> {
    let invalid = || {
        HttpTransportError::InvalidRequest(format!(
            "TLS profile destination `{destination}` must be `host` or `host:port`"
        ))
    };
    let authority: http::uri::Authority = destination.parse().map_err(|_error| invalid())?;
    if authority.as_str().contains('@') || authority.host().is_empty() {
        return Err(invalid());
    }
    // `port()` is `None` both when absent and when out of range or not
    // numeric, so look for the separator to tell them apart.
    let explicit = authority
        .as_str()
        .strip_prefix(authority.host())
        .is_some_and(|rest| !rest.is_empty());
    let port = match (explicit, authority.port_u16()) {
        (false, _) => 443,
        (true, Some(port)) => port,
        (true, None) => return Err(invalid()),
    };
    Ok((authority.host().to_ascii_lowercase(), port))
}

#[expect(
    deprecated,
    reason = "the bundled transport uses ring and does not require post-quantum TLS"
)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn default_port(uri: &http::Uri) -> u16 {
    if uri.scheme() == Some(&http::uri::Scheme::HTTP) {
        80
    } else {
        443
    }
}

/// Parse a URI host as an IP address.
///
/// `http::Uri::host()` keeps the brackets on an IPv6 literal
/// (`[::ffff:169.254.169.254]`), and that string does not parse as
/// [`IpAddr`]. Stripping them is what makes the pre-connect check see
/// the same address hyper would dial. A hostname is `None` and goes
/// through [`EgressResolver`] instead.
fn host_as_ip(host: &str) -> Option<IpAddr> {
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    host.parse().ok()
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use praxis_policy_core::http_addr::private_address_reason;

    use super::*;

    #[test]
    fn tls_profile_debug_redacts_certificate_and_key_bytes() {
        let marker = b"private-material-marker".to_vec();
        let profile = TlsProfile::for_destinations(["example.test"]).expect("destination");
        let debug = format!("{profile:?}");
        assert!(debug.contains("has_client_identity: false"));
        let error = profile
            .with_roots(vec![marker])
            .expect_err("not a certificate");
        assert!(
            matches!(error, HttpTransportError::InvalidRequest(_)),
            "bad roots are a configuration error, not a connect failure: {error:?}"
        );
        assert!(!error.to_string().contains("private-material-marker"));
    }

    #[tokio::test]
    async fn an_unparseable_url_is_a_request_error_not_a_connect_error() {
        // The distinction is load-bearing: `Connect` reads as "nothing
        // was sent, safe to retry", and retrying a malformed URL is a
        // busy loop against a bug.
        let t = HyperTransport::new();
        let err = t
            .execute(HttpRequest::get("not a url at all"))
            .await
            .expect_err("that is not a URL");
        assert!(
            matches!(err, HttpTransportError::InvalidRequest(_)),
            "got {err:?}"
        );
        assert!(!err.may_have_reached_peer());
    }

    #[tokio::test]
    async fn a_link_local_literal_is_rejected_without_dialling() {
        // 169.254.169.254 is cloud metadata. The table exists so this
        // transport refuses it at the address it would connect to, not
        // after the bytes have left.
        let t = HyperTransport::new();
        let err = t
            .execute(HttpRequest::get("http://169.254.169.254/latest/meta-data/"))
            .await
            .expect_err("metadata is not a public destination");
        assert!(!err.may_have_reached_peer());
        match err {
            HttpTransportError::Rejected(reason) => {
                assert!(
                    reason.contains("link-local") || reason.contains("metadata"),
                    "the refusal must name the rule: {reason}"
                );
            },
            other => panic!("expected Rejected, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_private_literal_is_rejected_without_dialling() {
        let t = HyperTransport::new();
        let err = t
            .execute(HttpRequest::get("http://10.0.0.1/jwks"))
            .await
            .expect_err("RFC 1918 is not a public destination");
        assert!(!err.may_have_reached_peer());
        match err {
            HttpTransportError::Rejected(reason) => {
                assert!(
                    reason.contains("private"),
                    "the refusal must name the rule: {reason}"
                );
            },
            other => panic!("expected Rejected, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn loopback_is_rejected_unless_the_hatch_is_set() {
        let err = HyperTransport::new()
            .execute(HttpRequest::get("http://127.0.0.1:1/jwks"))
            .await
            .expect_err("loopback is in the egress table");
        assert!(
            matches!(err, HttpTransportError::Rejected(_)),
            "expected Rejected, got {err:?}"
        );
        assert!(!err.may_have_reached_peer());
    }

    #[tokio::test]
    async fn a_mapped_ipv6_metadata_literal_is_rejected_without_dialling() {
        // `Uri::host()` keeps the brackets on an IPv6 literal. Parsing
        // that string as `IpAddr` fails, which used to skip the table
        // and dial. The same address in dotted v4 is already refused.
        let t = HyperTransport::new();
        let err = t
            .execute(HttpRequest::get(
                "http://[::ffff:169.254.169.254]/latest/meta-data/",
            ))
            .await
            .expect_err("mapped metadata is the same host");
        assert!(!err.may_have_reached_peer());
        assert!(
            matches!(err, HttpTransportError::Rejected(_)),
            "expected Rejected, got {err:?}"
        );
    }

    #[tokio::test]
    async fn an_ipv6_loopback_literal_is_rejected_without_dialling() {
        let err = HyperTransport::new()
            .execute(HttpRequest::get("http://[::1]:1/jwks"))
            .await
            .expect_err("IPv6 loopback is in the egress table");
        assert!(
            matches!(err, HttpTransportError::Rejected(_)),
            "expected Rejected, got {err:?}"
        );
        assert!(!err.may_have_reached_peer());
    }

    #[tokio::test]
    async fn a_hostname_resolving_to_loopback_is_rejected_not_connect() {
        // IP literals take the pre-connect check and never enter
        // `EgressResolver`. A name has to, and hyper's Display is
        // `client error (Connect)` — matching that string used to
        // report Connect, which retried and mapped to idp_unreachable.
        let err = HyperTransport::new()
            .execute(HttpRequest::get("http://localhost:1/jwks"))
            .await
            .expect_err("localhost resolves to loopback");
        assert!(
            matches!(err, HttpTransportError::Rejected(_)),
            "expected Rejected, got {err:?}"
        );
        assert!(!err.may_have_reached_peer());
    }

    #[test]
    fn classify_walks_the_source_chain_for_the_egress_marker() {
        // hyper-util formats as `client error (Connect)` and keeps the
        // resolver error on `source()`, the way the live client does.
        #[derive(Debug)]
        struct Marker(&'static str);
        impl std::fmt::Display for Marker {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.0)
            }
        }
        impl Error for Marker {}

        #[derive(Debug)]
        struct Wrap(Marker);
        impl std::fmt::Display for Wrap {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("client error (Connect)")
            }
        }
        impl Error for Wrap {
            fn source(&self) -> Option<&(dyn Error + 'static)> {
                Some(&self.0)
            }
        }

        let err = Wrap(Marker("ppe-egress-denied:loopback"));
        assert_eq!(denied_reason(&err).as_deref(), Some("loopback"));
        assert!(denied_reason(&Marker("client error (Connect)")).is_none());
    }

    #[tokio::test]
    async fn a_url_with_no_host_is_rejected_before_dialling() {
        let t = HyperTransport::new();
        let err = t
            .execute(HttpRequest::get("file:///etc/passwd"))
            .await
            .expect_err("no host to dial");
        assert!(matches!(err, HttpTransportError::InvalidRequest(_)));
    }

    #[tokio::test]
    async fn a_connection_refused_reports_connect_and_is_retryable() {
        // Port 1 on loopback: nothing listens, and the refusal arrives
        // without anything being sent — so a caller may safely retry
        // even a token mint. Loopback is in the egress table, so this
        // path uses the local-IdP hatch; the table itself is tested
        // separately.
        let t = HyperTransport::new().with_allow_private_destinations();
        let err = t
            .execute(HttpRequest::get("http://127.0.0.1:1/jwks"))
            .await
            .expect_err("nothing listens there");
        assert!(
            matches!(err, HttpTransportError::Connect(_)),
            "expected Connect, got {err:?}"
        );
        assert!(
            !err.may_have_reached_peer(),
            "a refused connection sent nothing, so a retry cannot duplicate anything"
        );
    }

    #[tokio::test]
    async fn the_pool_is_not_built_until_the_first_request() {
        // The runtime-binding guard. A host may construct this during
        // `initialize()` on a runtime that is dropped before any request
        // arrives; connections created eagerly would be bound to a dead
        // reactor. Constructing must therefore touch no reactor at all.
        let t = HyperTransport::new();
        assert!(t.clients.lock().expect("client lock").is_empty());
        let _ = t.execute(HttpRequest::get("http://127.0.0.1:1/x")).await;
        assert_eq!(t.clients.lock().expect("client lock").len(), 1);
    }

    #[tokio::test]
    async fn the_pool_builds_with_no_process_default_crypto_provider() {
        // Building against the named provider must neither require nor install a default.
        assert!(
            rustls::crypto::CryptoProvider::get_default().is_none(),
            "the guard only means something while nothing has installed a default"
        );
        let t = HyperTransport::new();
        // A closed loopback port builds the client, then fails to connect.
        let _ = t.execute(HttpRequest::get("https://127.0.0.1:1/x")).await;
        assert_eq!(t.clients.lock().expect("client lock").len(), 1);
        assert!(
            rustls::crypto::CryptoProvider::get_default().is_none(),
            "naming a provider must not install one process-wide, which would \
             race a host installing its own"
        );
    }

    #[test]
    fn the_defaults_bound_the_pool_and_disable_nagle() {
        // These three are the difference between "works in a demo" and
        // "survives a week against a busy IdP", and each defaults the
        // wrong way somewhere in the stack:
        //
        //   * hyper-util defaults nodelay off; reqwest turned it on.
        //   * `pool_idle_timeout` does nothing without `pool_timer`, so
        //     idle sockets are never evicted.
        //   * `pool_max_idle_per_host` is unlimited, so eviction is the
        //     only thing bounding the pool.
        let t = HyperTransport::new();
        assert_eq!(
            t.pool_idle_timeout,
            Some(Duration::from_secs(90)),
            "idle connections must be evicted, or the pool grows without bound"
        );
        assert!(
            t.tcp_keepalive.is_some(),
            "keepalive is what stops a silently-dropped connection being handed to a request"
        );
    }

    #[test]
    fn http2_is_offered_by_default_and_can_be_forced_off() {
        // ALPN advertises h2 alongside http/1.1, so this is free against
        // a peer that cannot do it. The escape hatch exists for an IdP
        // whose HTTP/2 misbehaves, which would otherwise be a puzzling
        // failure to track down.
        assert!(HyperTransport::new().http2);
        assert!(!HyperTransport::new().with_http2(false).http2);
    }

    #[test]
    fn pool_bounds_are_tunable_by_the_embedder() {
        // A host embedding PPE standalone needs to bound sockets to its
        // own deployment, not to ours.
        let t = HyperTransport::new()
            .with_pool_idle_timeout(Some(Duration::from_secs(5)))
            .with_pool_max_idle_per_host(4)
            .with_tcp_keepalive(None);
        assert_eq!(t.pool_idle_timeout, Some(Duration::from_secs(5)));
        assert_eq!(t.pool_max_idle_per_host, 4);
        assert!(t.tcp_keepalive.is_none());
    }

    #[test]
    fn the_connect_bound_comes_from_the_transport_not_from_a_request() {
        // The connector is built once and shared, so this has to be
        // decided before any request arrives. Taking it from a request
        // instead would mean whichever plugin called first — JWKS at 2s,
        // a token exchange at its own value — silently set the bound for
        // every other plugin, and which one that is depends on ordering.
        assert_eq!(
            HyperTransport::new().connect_timeout,
            praxis_policy_core::http::DEFAULT_CONNECT_TIMEOUT,
        );
        assert_eq!(
            HyperTransport::new()
                .with_connect_timeout(Duration::from_millis(250))
                .connect_timeout,
            Duration::from_millis(250),
        );
    }

    #[test]
    fn ipv6_uri_hosts_are_parsed_despite_brackets() {
        // `http::Uri::host()` keeps brackets on IPv6. The pre-connect
        // check has to strip them or every v6 literal skips the table.
        let mapped: IpAddr = host_as_ip("[::ffff:169.254.169.254]").expect("mapped v6");
        assert!(private_address_reason(&mapped).is_some());
        assert!(host_as_ip("[::1]").is_some());
        assert!(host_as_ip("127.0.0.1").is_some());
        assert!(
            host_as_ip("idp.example").is_none(),
            "a hostname must go through DNS, not the literal table"
        );
    }

    #[test]
    fn constructing_outside_a_runtime_does_not_panic() {
        // Deliberately not a `#[tokio::test]`: there is no reactor here
        // at all. If construction ever starts needing one, this fails
        // rather than surfacing as dead connections in production.
        let t = HyperTransport::new().with_connect_timeout(Duration::from_secs(1));
        assert!(t.clients.lock().expect("client lock").is_empty());
    }

    #[test]
    fn a_profile_is_authorized_only_for_its_bound_destinations() {
        let t = HyperTransport::new().with_tls_profile(
            "private-ca",
            TlsProfile::for_destinations(["Billing.Internal", "idp.internal:8443"])
                .expect("destinations"),
        );
        for url in [
            "https://billing.internal/v1",
            "https://BILLING.internal:443/v1",
            "https://idp.internal:8443/token",
        ] {
            t.validate_request(&HttpRequest::get(url).tls_profile("private-ca"))
                .unwrap_or_else(|error| panic!("{url} is bound: {error}"));
        }
        for url in [
            "https://other.internal/v1",
            "https://billing.internal:8443/v1",
            "https://idp.internal/token",
            "http://billing.internal/v1",
        ] {
            assert!(
                matches!(
                    t.validate_request(&HttpRequest::get(url).tls_profile("private-ca")),
                    Err(HttpTransportError::Rejected(_))
                ),
                "{url} must be refused for an unbound destination or scheme"
            );
        }
        assert!(
            matches!(
                t.validate_request(
                    &HttpRequest::get("https://billing.internal").tls_profile("missing")
                ),
                Err(HttpTransportError::Rejected(_))
            ),
            "an unknown profile must be refused"
        );
        t.validate_request(&HttpRequest::get("https://anywhere.test"))
            .expect("no profile means default Web-PKI");
    }

    #[tokio::test]
    async fn execute_refuses_a_profile_for_an_unbound_destination_before_connecting() {
        let t = HyperTransport::new().with_tls_profile(
            "private-ca",
            TlsProfile::for_destinations(["billing.internal"]).expect("destination"),
        );
        let error = t
            .execute(HttpRequest::get("https://127.0.0.1:1/x").tls_profile("private-ca"))
            .await
            .expect_err("unbound destination");
        assert!(
            matches!(error, HttpTransportError::Rejected(_)),
            "execute must enforce the binding itself: {error:?}"
        );
        assert!(
            t.clients.lock().expect("client lock").is_empty(),
            "no pool is built for a refused profile"
        );
    }

    #[tokio::test]
    async fn execute_rechecks_the_binding_when_the_profile_changes_after_validation() {
        let t = HyperTransport::new().with_tls_profile(
            "rotating",
            TlsProfile::for_destinations(["127.0.0.1:1"]).expect("destination"),
        );
        let request = HttpRequest::get("https://127.0.0.1:1/x").tls_profile("rotating");
        t.validate_request(&request).expect("bound before rotation");
        t.replace_tls_profiles(HashMap::from([(
            "rotating".to_owned(),
            TlsProfile::for_destinations(["billing.internal"]).expect("destination"),
        )]))
        .expect("rotation");
        let error = t.execute(request).await.expect_err("rebound elsewhere");
        assert!(
            matches!(error, HttpTransportError::Rejected(_)),
            "the pool lookup must check the binding of the profile it resolves: {error:?}"
        );
        assert!(
            t.clients.lock().expect("client lock").is_empty(),
            "no pool is built for the rebound profile"
        );
    }

    #[test]
    fn trace_context_propagation_is_opt_in() {
        assert!(!HyperTransport::new().propagates_trace_context());
        assert!(
            HyperTransport::new()
                .with_trace_context_propagation()
                .propagates_trace_context()
        );
    }

    #[test]
    fn profile_destinations_must_be_bare_authorities() {
        for destination in [
            "",
            "https://billing.internal",
            "user@billing.internal",
            "a/b",
            "billing.internal:65536",
            "billing.internal:abc",
        ] {
            assert!(
                matches!(
                    TlsProfile::for_destinations([destination]),
                    Err(HttpTransportError::InvalidRequest(_))
                ),
                "{destination:?} must be refused"
            );
        }
        assert!(
            matches!(
                TlsProfile::for_destinations(Vec::<String>::new()),
                Err(HttpTransportError::InvalidRequest(_))
            ),
            "a profile bound to nothing must be refused"
        );
        let t = HyperTransport::new().with_tls_profile(
            "explicit",
            TlsProfile::for_destinations(["billing.internal:8443"]).expect("valid port"),
        );
        t.validate_request(
            &HttpRequest::get("https://billing.internal:8443/").tls_profile("explicit"),
        )
        .expect("the explicit port is bound");
        assert!(
            matches!(
                t.validate_request(
                    &HttpRequest::get("https://billing.internal/").tls_profile("explicit")
                ),
                Err(HttpTransportError::Rejected(_))
            ),
            "an explicit port does not also bind 443"
        );
    }
}
