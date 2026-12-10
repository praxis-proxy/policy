// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The bundled hyper transport against a real socket.
//
// The unit tests in `http_hyper` cover the paths that never reach the
// network — a malformed URL, a refused connection. These cover the ones
// that do, because the bounds this transport is responsible for
// (deadline, body ceiling, header round-trip) only mean anything against
// a server that actually answers.

//! End-to-end coverage for the bundled hyper transport.
#![cfg(feature = "http-hyper")]
#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use praxis_policy::{HyperTransport, TlsProfile};
use praxis_policy_core::http::{HttpRequest, HttpTransport as _, HttpTransportError};
use praxis_policy_core::http_destination::{PrivateDestination, PrivateDestinations};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Mockito binds loopback, which the default egress table refuses.
fn local_transport() -> HyperTransport {
    HyperTransport::new().with_allow_private_destinations()
}

struct TestIdentity {
    certificate: Vec<u8>,
    key: Vec<u8>,
}

struct TlsFixture {
    ca: Vec<u8>,
    client: TestIdentity,
    server_config: rustls::ServerConfig,
}

fn tls_fixture(require_client: bool) -> TlsFixture {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ca_key = KeyPair::generate().expect("CA key");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).expect("CA certificate");
    let ca = ca_cert.der().to_vec();

    let issue = |client: bool| {
        let key = KeyPair::generate().expect("leaf key");
        let mut params = if client {
            CertificateParams::default()
        } else {
            CertificateParams::new(vec!["localhost".to_owned()]).expect("server names")
        };
        params.extended_key_usages = vec![if client {
            ExtendedKeyUsagePurpose::ClientAuth
        } else {
            ExtendedKeyUsagePurpose::ServerAuth
        }];
        let cert = params
            .signed_by(&key, &ca_cert, &ca_key)
            .expect("leaf certificate");
        TestIdentity {
            certificate: cert.der().to_vec(),
            key: key.serialize_der(),
        }
    };
    let server = issue(false);
    let client = issue(true);
    let server_chain = vec![CertificateDer::from(server.certificate.clone())];
    let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server.key.clone()));
    let builder = rustls::ServerConfig::builder();
    let server_config = if require_client {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.clone()))
            .expect("CA root");
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .expect("client verifier");
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(server_chain, server_key)
            .expect("mTLS server config")
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(server_chain, server_key)
            .expect("TLS server config")
    };
    TlsFixture {
        ca,
        client,
        server_config,
    }
}

async fn spawn_tls_server(
    config: rustls::ServerConfig,
) -> (String, tokio::task::JoinHandle<Result<(), String>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("TLS listener");
    let port = listener.local_addr().expect("TLS address").port();
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let mut stream = acceptor
            .accept(socket)
            .await
            .map_err(|error| error.to_string())?;
        let mut request = [0_u8; 4096];
        let _ = stream
            .read(&mut request)
            .await
            .map_err(|error| error.to_string())?;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .map_err(|error| error.to_string())?;
        Ok(())
    });
    (format!("https://localhost:{port}"), task)
}

fn ca_profile(fixture: &TlsFixture) -> TlsProfile {
    TlsProfile::with_roots(vec![fixture.ca.clone()])
}

fn mtls_profile(fixture: &TlsFixture) -> TlsProfile {
    TlsProfile {
        root_certificates: vec![fixture.ca.clone()],
        client_certificates: vec![fixture.client.certificate.clone()],
        client_key: Some(fixture.client.key.clone()),
    }
}

#[tokio::test]
async fn a_named_profile_is_required_for_a_private_ca() {
    let fixture = tls_fixture(false);
    let profile = ca_profile(&fixture);
    let (url, server_task) = spawn_tls_server(fixture.server_config).await;
    let transport = local_transport().with_tls_profile("private-ca", profile);
    let response = transport
        .execute(HttpRequest::get(format!("{url}/health")).tls_profile("private-ca"))
        .await
        .expect("the selected CA profile must authenticate the server");
    assert_eq!(response.status, 200);
    server_task
        .await
        .expect("server task")
        .expect("successful TLS server");

    let fixture = tls_fixture(false);
    let (url, server_task) = spawn_tls_server(fixture.server_config).await;
    let error = local_transport()
        .execute(HttpRequest::get(format!("{url}/health")))
        .await
        .expect_err("web-PKI without the named CA must fail");
    assert!(matches!(
        error,
        HttpTransportError::Io(_) | HttpTransportError::Connect(_)
    ));
    assert!(server_task.await.expect("server task").is_err());
}

#[tokio::test]
async fn m_tls_requires_the_selected_client_identity() {
    let fixture = tls_fixture(true);
    let profile = mtls_profile(&fixture);
    let (url, server_task) = spawn_tls_server(fixture.server_config).await;
    let response = local_transport()
        .with_tls_profile("mtls", profile)
        .execute(HttpRequest::get(format!("{url}/health")).tls_profile("mtls"))
        .await
        .expect("the selected client identity must authenticate");
    assert_eq!(response.status, 200);
    server_task
        .await
        .expect("server task")
        .expect("successful mTLS server");

    let fixture = tls_fixture(true);
    let profile = ca_profile(&fixture);
    let (url, server_task) = spawn_tls_server(fixture.server_config).await;
    let error = local_transport()
        .with_tls_profile("ca-only", profile)
        .execute(HttpRequest::get(format!("{url}/health")).tls_profile("ca-only"))
        .await
        .expect_err("mTLS without a client identity must fail");
    assert!(matches!(
        error,
        HttpTransportError::Io(_) | HttpTransportError::Connect(_)
    ));
    assert!(server_task.await.expect("server task").is_err());
}

#[tokio::test]
async fn profile_rotation_drops_old_pools_and_uses_new_trust_material() {
    let first = tls_fixture(false);
    let first_profile = ca_profile(&first);
    let (first_url, first_task) = spawn_tls_server(first.server_config).await;
    let second = tls_fixture(false);
    let second_profile = ca_profile(&second);
    let (second_url, second_task) = spawn_tls_server(second.server_config).await;
    let transport = local_transport().with_tls_profile("rotating", first_profile);
    transport
        .execute(HttpRequest::get(format!("{first_url}/health")).tls_profile("rotating"))
        .await
        .expect("initial profile must work");
    transport
        .replace_tls_profiles(
            [(String::from("rotating"), second_profile)]
                .into_iter()
                .collect(),
        )
        .expect("profile rotation");
    transport
        .execute(HttpRequest::get(format!("{second_url}/health")).tls_profile("rotating"))
        .await
        .expect("rotated profile must use the new CA");
    first_task
        .await
        .expect("first server task")
        .expect("successful first TLS server");
    second_task
        .await
        .expect("second server task")
        .expect("successful second TLS server");
}

#[tokio::test]
async fn different_profiles_use_different_tls_pools() {
    let first = tls_fixture(false);
    let first_profile = ca_profile(&first);
    let (first_url, first_task) = spawn_tls_server(first.server_config).await;
    let second = tls_fixture(false);
    let second_profile = ca_profile(&second);
    let (second_url, second_task) = spawn_tls_server(second.server_config).await;
    let transport = local_transport()
        .with_tls_profile("first", first_profile)
        .with_tls_profile("second", second_profile);

    let first_response = transport
        .execute(HttpRequest::get(format!("{first_url}/health")).tls_profile("first"))
        .await
        .expect("first profile must authenticate its authority");
    let second_response = transport
        .execute(HttpRequest::get(format!("{second_url}/health")).tls_profile("second"))
        .await
        .expect("second profile must authenticate its authority");
    assert_eq!(first_response.status, 200);
    assert_eq!(second_response.status, 200);
    first_task
        .await
        .expect("first server task")
        .expect("successful first TLS server");
    second_task
        .await
        .expect("second server task")
        .expect("successful second TLS server");
}

#[tokio::test]
async fn a_plain_http_get_round_trips() {
    // `https_or_http`, not `https_only`: identity-jwt exposes an explicit
    // `insecure_http: true` for local development. If this transport
    // enforced TLS, that setting would silently stop working.
    let mut server = mockito::Server::new_async().await;
    let m = server
        .mock("GET", "/jwks")
        .with_status(200)
        .with_header("etag", "\"v1\"")
        .with_header("cache-control", "max-age=300")
        .with_body(r#"{"keys":[]}"#)
        .create_async()
        .await;

    let t = local_transport();
    let resp = t
        .execute(HttpRequest::get(format!("{}/jwks", server.url())))
        .await
        .expect("the mock answers");

    m.assert_async().await;
    assert_eq!(resp.status, 200);
    assert!(resp.is_success());
    assert_eq!(&*resp.body, br#"{"keys":[]}"#);
    assert_eq!(resp.etag(), Some("\"v1\""));
    assert_eq!(resp.cache_max_age(), Some(Duration::from_secs(300)));
}

#[tokio::test]
async fn request_headers_and_a_post_body_reach_the_server() {
    // The token-exchange shape. If either half were dropped the IdP would
    // reject the exchange, and the failure would look like an IdP problem
    // rather than a transport one.
    let mut server = mockito::Server::new_async().await;
    let m = server
        .mock("POST", "/token")
        .match_header("content-type", "application/x-www-form-urlencoded")
        .match_header("authorization", "Basic abc")
        .match_body("grant_type=client_credentials")
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;

    let req = HttpRequest::post(
        format!("{}/token", server.url()),
        Bytes::from_static(b"grant_type=client_credentials"),
    )
    .header("content-type", "application/x-www-form-urlencoded")
    .expect("legal header")
    .header("authorization", "Basic abc")
    .expect("legal header");

    let resp = local_transport().execute(req).await.expect("mock answers");
    m.assert_async().await;
    assert_eq!(resp.status, 200);
}

#[tokio::test]
async fn a_non_2xx_status_is_a_response_not_an_error() {
    // The caller interprets status: a 404 from a JWKS endpoint is a
    // config problem, a 400 from a token endpoint is a definitive
    // rejection. Collapsing either into a transport error loses that.
    let mut server = mockito::Server::new_async().await;
    let _m = server
        .mock("GET", "/missing")
        .with_status(404)
        .with_body("nope")
        .create_async()
        .await;

    let resp = local_transport()
        .execute(HttpRequest::get(format!("{}/missing", server.url())))
        .await
        .expect("a 404 is still a response");
    assert_eq!(resp.status, 404);
    assert!(!resp.is_success());
}

#[tokio::test]
async fn a_304_is_not_a_success_but_is_not_a_failure_either() {
    // The conditional-request happy path. `is_success()` is false for
    // 304, so a caller reaching for the reflexive `if !is_success()
    // { Err }` would turn every successful revalidation into a
    // fail-closed denial.
    let mut server = mockito::Server::new_async().await;
    let _m = server
        .mock("GET", "/jwks")
        .match_header("if-none-match", "\"v1\"")
        .with_status(304)
        .create_async()
        .await;

    let req = HttpRequest::get(format!("{}/jwks", server.url()))
        .header("if-none-match", "\"v1\"")
        .expect("legal header");
    let resp = local_transport().execute(req).await.expect("mock answers");

    assert!(resp.is_not_modified());
    assert!(!resp.is_success());
}

#[tokio::test]
async fn an_oversized_body_is_refused_rather_than_truncated() {
    // A truncated JWKS document is indistinguishable from a malformed
    // one, so the ceiling has to fail loudly. This is also the bound
    // reqwest never gave us: without it a hostile endpoint streams until
    // the process dies.
    let mut server = mockito::Server::new_async().await;
    let _m = server
        .mock("GET", "/big")
        .with_status(200)
        .with_body("x".repeat(4096))
        .create_async()
        .await;

    let req = HttpRequest::get(format!("{}/big", server.url())).max_response_bytes(128);
    let err = local_transport()
        .execute(req)
        .await
        .expect_err("4096 bytes exceeds a 128-byte ceiling");

    match err {
        HttpTransportError::ResponseTooLarge { limit, .. } => assert_eq!(limit, 128),
        other => panic!("expected ResponseTooLarge, got {other:?}"),
    }
}

#[tokio::test]
async fn an_oversized_401_keeps_its_refusal() {
    let mut server = mockito::Server::new_async().await;
    let _m = server
        .mock("GET", "/refused")
        .with_status(401)
        .with_body("x".repeat(4096))
        .create_async()
        .await;

    let req = HttpRequest::get(format!("{}/refused", server.url())).max_response_bytes(128);
    let err = local_transport()
        .execute(req)
        .await
        .expect_err("4096 bytes exceeds a 128-byte ceiling");

    assert!(
        matches!(
            err,
            HttpTransportError::UnauthorizedResponseTooLarge { limit: 128, .. }
        ),
        "an oversized 401 must still read as a refusal, got {err:?}"
    );
}

/// Answers with a complete response head promising a body, then never
/// sends one and holds the connection open.
///
/// This is the shape a connect timeout does not cover and the head-only
/// deadline did not either: an earlier version of the transport wrapped
/// only `client.request()`, which resolves as soon as the head arrives,
/// leaving body collection unbounded. Against this server that hung
/// forever. `mockito` cannot express it, because its response is written
/// as a unit.
async fn spawn_stalling_server() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a loopback port");
    let addr = listener.local_addr().expect("local addr");

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt as _;
                // Consume whatever the client sends; we never parse it.
                let mut buf = [0_u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                // A head promising 100 bytes, followed by silence.
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
                    .await;
                let _ = sock.flush().await;
                // Hold the connection open without ever sending the body.
                std::future::pending::<()>().await;
            });
        }
    });

    format!("http://{addr}")
}

#[tokio::test]
async fn a_server_that_stalls_mid_body_trips_the_deadline() {
    // Regression guard. The deadline must cover the whole exchange, not
    // just the response head — otherwise a peer that answers `200` and
    // then stops hangs the call forever, which is precisely what hangs
    // gateway startup when a JWKS endpoint goes bad.
    let base = spawn_stalling_server().await;

    let req = HttpRequest::get(format!("{base}/jwks")).timeout(Duration::from_millis(200));
    let started = std::time::Instant::now();
    let err = local_transport()
        .execute(req)
        .await
        .expect_err("the server never finishes the body");

    assert_eq!(err, HttpTransportError::Timeout);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the deadline must fire promptly, not wait on a body that never arrives"
    );
    assert!(
        err.may_have_reached_peer(),
        "a timeout cannot prove the request never landed, so it must not license a retry \
         of a non-idempotent call"
    );
}

#[tokio::test]
async fn one_transport_serves_many_requests_from_one_pool() {
    // Centralization, end to end: the same instance handles repeated
    // calls, reusing its pool rather than standing up a client per
    // request.
    let mut server = mockito::Server::new_async().await;
    let m = server
        .mock("GET", "/jwks")
        .with_status(200)
        .with_body("{}")
        .expect(3)
        .create_async()
        .await;

    let t = local_transport();
    for _ in 0..3 {
        let resp = t
            .execute(HttpRequest::get(format!("{}/jwks", server.url())))
            .await
            .expect("mock answers");
        assert_eq!(resp.status, 200);
    }
    m.assert_async().await;
}

/// The transport survives the runtime it was constructed on being
/// dropped.
///
/// This is the host shape that motivates the lazy pool. A sync filter
/// factory cannot await, so it drives async initialization on a
/// throwaway current-thread runtime and drops it as soon as
/// initialization returns. A transport built there that eagerly opened
/// connections would bind them to a reactor that no longer exists, and
/// the first real request would fail for reasons pointing nowhere near
/// the cause.
///
/// Constructing must therefore touch no reactor at all, and the pool
/// must be built on whichever runtime first serves traffic.
#[tokio::test]
async fn a_transport_built_on_a_dropped_runtime_still_works() {
    let mut server = mockito::Server::new_async().await;
    let _m = server
        .mock("GET", "/jwks")
        .with_status(200)
        .with_body(r#"{"keys":[]}"#)
        .expect(1)
        .create_async()
        .await;
    let url = format!("{}/jwks", server.url());

    // Build it on a runtime that is then dropped, exactly as a sync
    // filter factory would.
    let transport = std::thread::spawn(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("init runtime");
        rt.block_on(async { local_transport() })
        // `rt` drops here.
    })
    .join()
    .expect("init thread");

    // First use is on this runtime, which is a different one entirely.
    let resp = transport
        .execute(HttpRequest::get(url))
        .await
        .expect("the pool must be built on the runtime that serves the request");
    assert_eq!(resp.status, 200);
}

#[tokio::test]
async fn a_permitted_private_destination_is_reached_and_nothing_else_is() {
    let mut server = mockito::Server::new_async().await;
    let jwks = server
        .mock("GET", "/jwks")
        .with_body(r#"{"keys":[]}"#)
        .expect(1)
        .create_async()
        .await;
    let port = server.socket_address().port();
    let transport = permitting("localhost", port, &["127.0.0.0/8", "::1"]);

    let response = transport
        .execute(HttpRequest::get(format!("http://localhost:{port}/jwks")))
        .await
        .expect("the listed host answers");
    assert_eq!(response.status, 200);

    for url in [
        format!("http://127.0.0.1:{port}/jwks"),
        format!("http://[::ffff:127.0.0.1]:{port}/jwks"),
        format!("http://localhost:{}/jwks", port.wrapping_add(1)),
        "http://localhost/jwks".to_owned(),
        "http://169.254.169.254/latest/meta-data/".to_owned(),
        "http://10.0.0.1/jwks".to_owned(),
    ] {
        assert_rejected(&transport, &url).await;
    }
    jwks.assert_async().await;
}

#[tokio::test]
async fn a_listed_name_resolving_outside_its_networks_is_refused() {
    let server = mockito::Server::new_async().await;
    let port = server.socket_address().port();
    let transport = permitting("localhost", port, &["10.0.0.0/8"]);

    assert_rejected(&transport, &format!("http://localhost:{port}/jwks")).await;
}

#[tokio::test]
async fn the_later_private_destination_setting_applies() {
    let mut server = mockito::Server::new_async().await;
    server.mock("GET", "/").expect(2).create_async().await;
    let port = server.socket_address().port();
    let url = format!("http://localhost:{port}/");
    let list = |networks| {
        let entry = PrivateDestination::new("localhost", &[port], networks).expect("entry");
        PrivateDestinations::new([entry]).expect("list")
    };

    let narrowed = local_transport().with_private_destinations(list(&["10.0.0.0/8"]));
    assert_rejected(&narrowed, &url).await;
    let reopened = narrowed.with_allow_private_destinations();
    reopened
        .execute(HttpRequest::get(&url))
        .await
        .expect("the global opt-out is the later setting");
    let replaced = reopened.with_private_destinations(list(&["127.0.0.0/8", "::1"]));
    replaced
        .execute(HttpRequest::get(&url))
        .await
        .expect("a new list applies after the pool was built");
    let emptied = replaced.with_private_destinations(PrivateDestinations::default());
    assert_rejected(&emptied, &url).await;
}

#[tokio::test]
async fn a_redirect_from_a_permitted_destination_is_not_followed() {
    let mut other = mockito::Server::new_async().await;
    let target = other.mock("GET", "/").expect(0).create_async().await;
    let mut server = mockito::Server::new_async().await;
    server
        .mock("GET", "/jwks")
        .with_status(302)
        .with_header("location", &other.url())
        .create_async()
        .await;
    let port = server.socket_address().port();
    let transport = permitting("localhost", port, &["127.0.0.0/8", "::1"]);

    let response = transport
        .execute(HttpRequest::get(format!("http://localhost:{port}/jwks")))
        .await
        .expect("a redirect is an answer");
    assert_eq!(response.status, 302);
    target.assert_async().await;
}

#[cfg(feature = "secrets-vault")]
#[tokio::test]
async fn vault_is_reached_only_when_its_destination_is_permitted() {
    use std::sync::Arc;

    use praxis_policy::{SecretProviderFactory as _, VaultSecretProviderFactory};
    use praxis_policy_core::secrets::SecretProviderConfig;

    let mut server = mockito::Server::new_async().await;
    server
        .mock("POST", "/v1/auth/approle/login")
        .with_body(r#"{"auth":{"client_token":"t","lease_duration":3600,"renewable":false}}"#)
        .create_async()
        .await;
    server
        .mock("GET", "/v1/secret/data/app")
        .with_body(r#"{"data":{"data":{"key":"value"}}}"#)
        .create_async()
        .await;
    let port = server.socket_address().port();
    let settings: serde_yaml::Value = serde_yaml::from_str(&format!(
        "address: http://localhost:{port}\ninsecure_http: true\nauth:\n  method: approle\n  \
         role_id: r\n  secret_id:\n    literal: s\nallow_insecure_literal: true\n"
    ))
    .expect("settings");
    let provider = |transport: HyperTransport| {
        VaultSecretProviderFactory::new(Arc::new(transport))
            .build(&SecretProviderConfig {
                kind: "vault".to_owned(),
                settings: settings.clone(),
            })
            .expect("provider")
    };

    let permitted = provider(permitting("localhost", port, &["127.0.0.0/8", "::1"]));
    assert_eq!(
        permitted
            .get_secret("secret/app#key")
            .await
            .expect("the listed Vault answers")
            .as_str(),
        "value"
    );
    for refused in [
        HyperTransport::new(),
        permitting("vault.internal", port, &["127.0.0.0/8", "::1"]),
    ] {
        provider(refused)
            .get_secret("secret/app#key")
            .await
            .expect_err("an unlisted private Vault stays refused");
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

fn permitting(host: &str, port: u16, networks: &[&str]) -> HyperTransport {
    let entry = PrivateDestination::new(host, &[port], networks).expect("entry");
    HyperTransport::new()
        .with_private_destinations(PrivateDestinations::new([entry]).expect("list"))
}

async fn assert_rejected(transport: &HyperTransport, url: &str) {
    let error = transport
        .execute(HttpRequest::get(url))
        .await
        .expect_err("the destination is not permitted");
    assert!(
        matches!(error, HttpTransportError::Rejected(_)),
        "{url}: {error:?}"
    );
    assert!(!error.may_have_reached_peer(), "{url}");
}
