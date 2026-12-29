// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "integration test fixtures"
)]

use std::sync::Arc;

use praxis_policy::{HyperTransport, PolicyEngine, TlsProfile};
use praxis_policy_core::extensions::Extensions;
use praxis_policy_core::http::{HttpRequest, HttpTransport as _, HttpTransportError};
use praxis_policy_core::metadata::{MetadataFetchHook, MetadataFetchRequest};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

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
    #[expect(
        deprecated,
        reason = "TLS fixtures use ring to match the bundled transport"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let ca_key = KeyPair::generate().expect("CA key");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).expect("CA certificate");
    let ca = ca_cert.der().to_vec();
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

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
            .signed_by(&key, &ca_issuer)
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
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions");
    let server_config = if require_client {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.clone()))
            .expect("CA root");
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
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
        let acceptor = TlsAcceptor::from(Arc::new(config));
        serve_one(&listener, &acceptor).await
    });
    (format!("https://localhost:{port}"), task)
}

async fn spawn_json_server(
    config: rustls::ServerConfig,
) -> (String, tokio::task::JoinHandle<Result<(), String>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("TLS listener");
    let port = listener.local_addr().expect("TLS address").port();
    let task = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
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
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                  Content-Length: 15\r\n\r\n{\"active\":true}",
            )
            .await
            .map_err(|error| error.to_string())
    });
    (format!("https://localhost:{port}"), task)
}

async fn metadata_engine(
    url: &str,
    profile: Option<&str>,
    transport: HyperTransport,
) -> Arc<PolicyEngine> {
    let tls_profile = profile.map_or_else(String::new, |name| format!(", tls_profile: {name}"));
    let policy = format!(
        r#"
engine_settings: {{ dispatch: hooks }}
plugins:
  - name: account_status
    kind: metadata/http
    hooks: [metadata.fetch]
    capabilities: [perform_http]
    config:
      require_authenticated: false
      request: {{ method: GET, url: "{url}/resource"{tls_profile} }}
"#
    );
    let engine = Arc::new(PolicyEngine::default());
    praxis_policy::install_builtins(&engine);
    assert!(
        engine.set_http_transport(Arc::new(transport)),
        "no transport is installed yet"
    );
    engine.load_config_yaml(&policy).expect("policy loads");
    engine.initialize().await.expect("source initializes");
    engine
}

async fn fetch_error_code(engine: &PolicyEngine) -> Option<String> {
    let (result, _background) = engine
        .invoke_named::<MetadataFetchHook>(
            "metadata.fetch",
            MetadataFetchRequest::new(),
            Extensions::default(),
            None,
        )
        .await;
    MetadataFetchRequest::from_pipeline_result(&result)
        .and_then(MetadataFetchRequest::facts)
        .expect("metadata facts")
        .error_code()
        .map(str::to_owned)
}

async fn serve_one(listener: &TcpListener, acceptor: &TlsAcceptor) -> Result<(), String> {
    let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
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
        .map_err(|error| error.to_string())
}

fn local_transport() -> HyperTransport {
    HyperTransport::new().with_allow_private_destinations()
}

fn authority(url: &str) -> &str {
    url.trim_start_matches("https://")
        .split('/')
        .next()
        .expect("authority")
}

fn ca_profile(ca: &[u8], url: &str) -> TlsProfile {
    TlsProfile::for_destinations([authority(url)])
        .expect("destination")
        .with_roots(vec![ca.to_vec()])
        .expect("valid CA")
}

fn mtls_profile(ca: &[u8], client: &TestIdentity, url: &str) -> TlsProfile {
    ca_profile(ca, url)
        .with_client_identity(vec![client.certificate.clone()], client.key.clone())
        .expect("matching client identity")
}

#[tokio::test]
async fn a_named_profile_is_required_for_a_private_ca() {
    let fixture = tls_fixture(false);
    let ca = fixture.ca.clone();
    let (url, server_task) = spawn_tls_server(fixture.server_config).await;
    let response = local_transport()
        .with_tls_profile("private-ca", ca_profile(&ca, &url))
        .execute(HttpRequest::get(format!("{url}/health")).tls_profile("private-ca"))
        .await
        .expect("the selected CA profile must authenticate the server");
    assert_eq!(response.status, 200);
    server_task.await.expect("server task").expect("TLS server");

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
    let (ca, client) = (fixture.ca.clone(), fixture.client);
    let (url, server_task) = spawn_tls_server(fixture.server_config).await;
    let response = local_transport()
        .with_tls_profile("mtls", mtls_profile(&ca, &client, &url))
        .execute(HttpRequest::get(format!("{url}/health")).tls_profile("mtls"))
        .await
        .expect("the selected client identity must authenticate");
    assert_eq!(response.status, 200);
    server_task
        .await
        .expect("server task")
        .expect("mTLS server");

    let fixture = tls_fixture(true);
    let ca = fixture.ca.clone();
    let (url, server_task) = spawn_tls_server(fixture.server_config).await;
    let error = local_transport()
        .with_tls_profile("ca-only", ca_profile(&ca, &url))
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
async fn a_profile_is_refused_for_a_destination_it_is_not_bound_to() {
    let fixture = tls_fixture(true);
    let (ca, client) = (fixture.ca.clone(), fixture.client);
    let (url, server_task) = spawn_tls_server(fixture.server_config).await;
    let bound_elsewhere = mtls_profile(&ca, &client, "https://billing.internal");
    let error = local_transport()
        .with_tls_profile("billing-mtls", bound_elsewhere)
        .execute(HttpRequest::get(format!("{url}/health")).tls_profile("billing-mtls"))
        .await
        .expect_err("the identity must not be presented to an unbound destination");
    assert!(
        matches!(error, HttpTransportError::Rejected(_)),
        "refused before connecting: {error:?}"
    );
    server_task.abort();
    assert!(
        server_task.await.is_err_and(|join| join.is_cancelled()),
        "the server must never have completed a handshake"
    );
}

#[tokio::test]
async fn a_profile_ca_certificate_for_another_name_is_refused() {
    let fixture = tls_fixture(false);
    let ca = fixture.ca.clone();
    let (url, server_task) = spawn_tls_server(fixture.server_config).await;
    let by_address = url.replace("localhost", "127.0.0.1");
    let error = local_transport()
        .with_tls_profile("private-ca", ca_profile(&ca, &by_address))
        .execute(HttpRequest::get(format!("{by_address}/health")).tls_profile("private-ca"))
        .await
        .expect_err("the certificate names localhost, not 127.0.0.1");
    assert!(
        matches!(
            error,
            HttpTransportError::Io(_) | HttpTransportError::Connect(_)
        ),
        "{error:?}"
    );
    assert!(server_task.await.expect("server task").is_err());
}

#[tokio::test]
async fn engine_metadata_source_uses_the_profile_through_the_hyper_transport() {
    let fixture = tls_fixture(true);
    let (ca, client) = (fixture.ca.clone(), fixture.client);
    let (url, server_task) = spawn_json_server(fixture.server_config.clone()).await;
    let transport = local_transport().with_tls_profile("mtls", mtls_profile(&ca, &client, &url));
    let engine = metadata_engine(&url, Some("mtls"), transport).await;
    assert_eq!(
        fetch_error_code(&engine).await,
        None,
        "the mTLS callout succeeds"
    );
    server_task
        .await
        .expect("server task")
        .expect("mTLS server");

    let (url, server_task) = spawn_json_server(fixture.server_config).await;
    let engine = metadata_engine(&url, None, local_transport()).await;
    assert_eq!(
        fetch_error_code(&engine).await.as_deref(),
        Some("metadata.upstream_error"),
        "without the profile the private CA is untrusted"
    );
    assert!(server_task.await.expect("server task").is_err());
}

#[tokio::test]
async fn profile_rotation_drops_old_pools_and_uses_new_trust_material() {
    let first = tls_fixture(false);
    let first_ca = first.ca.clone();
    let (stale_url, stale_task) = spawn_tls_server(first.server_config.clone()).await;
    let (first_url, first_task) = spawn_tls_server(first.server_config).await;
    let first_profile = ca_profile(&first_ca, &first_url);
    let second = tls_fixture(false);
    let second_ca = second.ca.clone();
    let (second_url, second_task) = spawn_tls_server(second.server_config).await;
    let second_profile =
        TlsProfile::for_destinations([authority(&second_url), authority(&stale_url)])
            .expect("destinations")
            .with_roots(vec![second_ca])
            .expect("valid CA");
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
    let error = transport
        .execute(HttpRequest::get(format!("{stale_url}/health")).tls_profile("rotating"))
        .await
        .expect_err("the replaced CA must no longer be trusted");
    assert!(
        matches!(
            error,
            HttpTransportError::Io(_) | HttpTransportError::Connect(_)
        ),
        "{error:?}"
    );
    assert!(stale_task.await.expect("stale server task").is_err());
    first_task
        .await
        .expect("first server task")
        .expect("first TLS server");
    second_task
        .await
        .expect("second server task")
        .expect("second TLS server");
}

#[tokio::test]
async fn profile_pools_are_isolated_for_the_same_authority() {
    let fixture = tls_fixture(true);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("TLS listener");
    let port = listener.local_addr().expect("TLS address").port();
    let url = format!("https://localhost:{port}/health");
    let mtls = mtls_profile(&fixture.ca, &fixture.client, &url);
    let ca_only = ca_profile(&fixture.ca, &url);
    let acceptor = TlsAcceptor::from(Arc::new(fixture.server_config));
    let server_task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
        let mut first = acceptor
            .accept(socket)
            .await
            .map_err(|error| error.to_string())?;
        let mut first_request = [0_u8; 4096];
        first
            .read(&mut first_request)
            .await
            .map_err(|error| error.to_string())?;
        first
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .map_err(|error| error.to_string())?;

        let mut reused_request = [0_u8; 4096];
        tokio::select! {
            reused = first.read(&mut reused_request) => {
                let bytes = reused.map_err(|error| error.to_string())?;
                if bytes == 0 {
                    return Err("the first pooled connection closed unexpectedly".to_owned());
                }
                first
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .map_err(|error| error.to_string())?;
                Ok(())
            }
            accepted = listener.accept() => {
                let (socket, _) = accepted.map_err(|error| error.to_string())?;
                acceptor
                    .accept(socket)
                    .await
                    .map(|_stream| ())
                    .map_err(|error| error.to_string())
            }
        }
    });
    let transport = local_transport()
        .with_tls_profile("mtls", mtls)
        .with_tls_profile("ca-only", ca_only);

    let response = transport
        .execute(HttpRequest::get(&url).tls_profile("mtls"))
        .await
        .expect("mTLS profile authenticates");
    assert_eq!(response.status, 200);
    let error = transport
        .execute(HttpRequest::get(&url).tls_profile("ca-only"))
        .await
        .expect_err("the CA-only profile must use its own unauthenticated pool");
    assert!(matches!(
        error,
        HttpTransportError::Io(_) | HttpTransportError::Connect(_)
    ));
    assert!(server_task.await.expect("server task").is_err());
}

#[test]
fn client_identity_material_is_validated_before_profile_installation() {
    let empty = TlsProfile::for_destinations(["localhost"])
        .expect("destination")
        .with_client_identity(Vec::new(), vec![1]);
    assert!(matches!(empty, Err(HttpTransportError::InvalidRequest(_))));

    let first = tls_fixture(false);
    let second = tls_fixture(false);
    let mismatched = ca_profile(&first.ca, "https://localhost").with_client_identity(
        vec![first.client.certificate.clone()],
        second.client.key.clone(),
    );
    assert!(matches!(
        mismatched,
        Err(HttpTransportError::InvalidRequest(_))
    ));

    let profile = mtls_profile(&first.ca, &first.client, "https://localhost");
    let debug = format!("{profile:?}");
    assert!(debug.contains("has_client_identity: true"));
    assert!(!debug.contains("private key"));
}

const HTTP2_PREFACE_LEN: usize = 24;
const HTTP2_FRAME_HEADER_LEN: usize = 9;
const HTTP2_DATA: u8 = 0;
const HTTP2_HEADERS: u8 = 1;
const HTTP2_SETTINGS: u8 = 4;
const HTTP2_GOAWAY: u8 = 7;
const HTTP2_END_STREAM: u8 = 1;

fn http2_frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).expect("a short frame");
    let mut frame = length.to_be_bytes()[1..].to_vec();
    // No flags, and the stream of the whole connection.
    frame.extend([kind, 0, 0, 0, 0, 0]);
    frame.extend(payload);
    frame
}

/// Read one whole HTTP/2 request, then close with `message` as the debug data.
async fn spawn_closing_http2_server(
    mut config: rustls::ServerConfig,
    message: &'static str,
) -> (String, tokio::task::JoinHandle<()>) {
    config.alpn_protocols = vec![b"h2".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("TLS listener");
    let port = listener.local_addr().expect("TLS address").port();
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("a connection");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let mut stream = acceptor.accept(socket).await.expect("TLS handshake");
        let mut preface = [0_u8; HTTP2_PREFACE_LEN];
        stream.read_exact(&mut preface).await.expect("a preface");
        stream
            .write_all(&http2_frame(HTTP2_SETTINGS, &[]))
            .await
            .expect("settings are sent");
        loop {
            let mut header = [0_u8; HTTP2_FRAME_HEADER_LEN];
            stream.read_exact(&mut header).await.expect("a frame");
            let [a, b, c, kind, flags, ..] = header;
            let length = u32::from_be_bytes([0, a, b, c]) as usize;
            let mut payload = vec![0; length];
            stream.read_exact(&mut payload).await.expect("its payload");
            if matches!(kind, HTTP2_DATA | HTTP2_HEADERS) && flags & HTTP2_END_STREAM != 0 {
                break;
            }
        }
        // The last stream that was handled, and an internal error.
        let mut goaway = [0, 0, 0, 0, 0, 0, 0, 2].to_vec();
        goaway.extend(message.as_bytes());
        stream
            .write_all(&http2_frame(HTTP2_GOAWAY, &goaway))
            .await
            .expect("the closing message is sent");
        stream.shutdown().await.expect("the connection is closed");
    });
    (format!("https://localhost:{port}"), task)
}

#[tokio::test]
async fn a_server_cannot_pass_a_delivered_request_off_as_refused_here() {
    for message in ["bye", "ppe-egress-denied: private address"] {
        let fixture = tls_fixture(false);
        let (url, server) = spawn_closing_http2_server(fixture.server_config, message).await;
        let transport = local_transport().with_tls_profile("ca", ca_profile(&fixture.ca, &url));
        let request = HttpRequest::post(format!("{url}/token"), "grant_type=x".into());

        let error = transport
            .execute(request.tls_profile("ca"))
            .await
            .expect_err("the server closes without an answer");

        server.await.expect("the server read the whole request");
        assert!(
            matches!(error, HttpTransportError::Io(_)),
            "{message}: {error:?}"
        );
        assert!(error.may_have_reached_peer(), "{message}");
    }
}
