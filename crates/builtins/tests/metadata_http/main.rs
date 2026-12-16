// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test fixtures"
)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use praxis_policy_apl_runtime::{AplOptions, register_apl};
use praxis_policy_builtins::plugins::metadata_http::{KIND, MetadataHttpFactory};
use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{CmfHook, ContentPart, Message, MessagePayload, ToolCall};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::PluginError;
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::extensions::{
    AcquiredFacts, Extensions, MetaExtension, MetadataCacheDisposition, MetadataOutcome,
    RequestExtension, SecurityExtension, SubjectExtension,
};
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::{HookHandler, PluginResult, TypedHandlerAdapter};
use praxis_policy_core::http::{
    HeaderMap, HttpRequest, HttpResponse, HttpTransport, HttpTransportError,
};
use praxis_policy_core::http_testing::FakeTransport;
use praxis_policy_core::identity::{
    HOOK_IDENTITY_RESOLVE, IdentityHook, IdentityPayload, TokenSource,
};
use praxis_policy_core::metadata::{MetadataFetchHook, MetadataFetchRequest};
use praxis_policy_core::metadata_callout::{CalloutMetrics, CalloutObserver};
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use praxis_policy_core::secrets::{
    SecretError, SecretProvider, SecretProviderConfig, SecretProviderFactory,
    SecretProviderRegistry,
};
use tokio::sync::Notify;
use zeroize::Zeroizing;

const POLICY: &str = include_str!("../../../../docs/content/apl/metadata-http.example.yaml");

const AUTH_POLICY: &str =
    include_str!("../../../../docs/content/apl/metadata-http-auth.example.yaml");

const CACHE_POLICY: &str =
    include_str!("../../../../docs/content/apl/metadata-http-cache.example.yaml");

#[cfg(feature = "valkey")]
const SHARED_CACHE_POLICY: &str =
    include_str!("../../../../docs/content/apl/metadata-http-cache-shared.example.yaml");

const AUTHENTICATED_POLICY: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: resolver
    kind: test/identity
    hooks: [identity.resolve]
  - name: account_status
    kind: metadata/http
    hooks: [metadata.fetch]
    mode: sequential
    on_error: fail
    capabilities: [perform_http, read_subject]
    config:
      request:
        method: GET
        url: https://metadata.example
        path_segments: [v1, accounts, "{subject.id}"]
routes:
  - tool: check_account
    authentication: [resolver]
    authorization:
      pre_invocation:
        - "fetch(account_status)"
        - "require(metadata.account_status.active)"
"#;

#[tokio::test]
async fn documented_source_fetches_and_publishes_before_the_next_predicate() {
    let http = upstream("application/json", r#"{"active":true,"plan":"enterprise"}"#);
    let result = evaluate(&engine(POLICY, &http).await, extensions()).await;

    assert!(
        result.continue_processing,
        "the next APL predicate sees the fetched active fact"
    );
    let facts = result
        .modified_extensions
        .as_ref()
        .and_then(|extensions| extensions.metadata.as_deref())
        .and_then(|metadata| metadata.get("account_status"))
        .expect("framework publishes the source record");
    assert_eq!(facts.outcome(), MetadataOutcome::Success);
    assert_eq!(facts.source().expect("framework-stamped source").kind, KIND);
    assert_eq!(http.call_count(), 1);
    let request = http.last_request().expect("one outbound request");
    assert_eq!(
        request.url,
        "https://metadata.example/v1/accounts/check_account?resource=check_account"
    );
}

#[tokio::test]
async fn engine_callouts_carry_trace_context_only_when_the_transport_opts_in() {
    for propagate in [true, false] {
        for (body, allowed) in [(r#"{"active":true}"#, true), (r#"{"active":false}"#, false)] {
            let transport = if propagate {
                FakeTransport::new().with_trace_context_propagation()
            } else {
                FakeTransport::new()
            };
            let http = Arc::new(transport.respond_with("/v1/accounts/", move |_| {
                let mut headers = HeaderMap::new();
                headers.insert("content-type", "application/json".parse().expect("header"));
                Ok(HttpResponse::new(200, Bytes::from_static(body.as_bytes()))
                    .with_headers(headers))
            }));
            let mut inbound = extensions();
            inbound.request = Some(Arc::new(RequestExtension {
                trace_id: Some("0123456789abcdef0123456789abcdef".into()),
                span_id: Some("fedcba9876543210".into()),
                trace_flags: Some("01".into()),
                ..Default::default()
            }));

            let result = evaluate(&engine(POLICY, &http).await, inbound).await;

            assert_eq!(
                result.continue_processing, allowed,
                "propagate={propagate}: the fetched fact decides the route"
            );
            let request = http.last_request().expect("one outbound request");
            let traceparent = request
                .headers
                .get("traceparent")
                .map(|value| value.to_str().expect("ASCII"));
            if propagate {
                let traceparent = traceparent.expect("opted-in transport gets a traceparent");
                assert!(
                    traceparent.starts_with("00-0123456789abcdef0123456789abcdef-")
                        && traceparent.ends_with("-01")
                        && !traceparent.contains("-fedcba9876543210-"),
                    "a sampled child of the inbound trace: {traceparent}"
                );
            } else {
                assert_eq!(traceparent, None, "no trace context without opt-in");
            }
            assert!(
                !request.headers.contains_key("tracestate"),
                "tracestate is never sent"
            );
        }
    }
}

#[tokio::test]
async fn documented_tls_profile_is_authorized_and_unknown_profiles_fail_closed() {
    #[derive(Debug, Default)]
    struct ProfileTransport {
        calls: AtomicUsize,
        profile_was_used: AtomicBool,
    }

    #[async_trait]
    impl HttpTransport for ProfileTransport {
        fn validate_request(&self, request: &HttpRequest) -> Result<(), HttpTransportError> {
            match request.tls_profile.as_deref() {
                None => Ok(()),
                Some("metadata-ca") if request.url.starts_with("https://metadata.example/") => {
                    Ok(())
                },
                Some(profile) => Err(HttpTransportError::Rejected(format!(
                    "TLS profile `{profile}` is not authorized for {}",
                    request.url
                ))),
            }
        }

        async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.profile_was_used.store(
                request.tls_profile.as_deref() == Some("metadata-ca"),
                Ordering::Relaxed,
            );
            let mut headers = HeaderMap::new();
            headers.insert("content-type", "application/json".parse().expect("header"));
            Ok(
                HttpResponse::new(200, Bytes::from_static(br#"{"active":true}"#))
                    .with_headers(headers),
            )
        }
    }

    let documented_profile =
        POLICY.replace("# tls_profile: metadata-ca", "tls_profile: metadata-ca");
    let authorized_transport = Arc::new(ProfileTransport::default());
    let authorized_engine = engine(&documented_profile, &authorized_transport).await;
    let authorized = evaluate(&authorized_engine, extensions()).await;
    assert!(authorized.continue_processing, "authorized profile is used");
    assert_eq!(authorized_transport.calls.load(Ordering::Relaxed), 1);
    assert!(
        authorized_transport
            .profile_was_used
            .load(Ordering::Relaxed)
    );

    let unknown_profile = documented_profile.replace("metadata-ca", "unknown-profile");
    let denied_transport = Arc::new(ProfileTransport::default());
    let error = try_engine(&unknown_profile, &denied_transport)
        .await
        .err()
        .expect("an unknown profile must be refused at load");
    assert!(error.contains("tls_profile"), "{error}");
    assert_eq!(denied_transport.calls.load(Ordering::Relaxed), 0);

    let unbound_destination =
        documented_profile.replace("https://metadata.example", "https://other.example");
    let error = try_engine(&unbound_destination, &denied_transport)
        .await
        .err()
        .expect("a profile not bound to the destination must be refused at load");
    assert!(error.contains("not authorized"), "{error}");
    assert_eq!(denied_transport.calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn inactive_account_response_is_denied() {
    let http = upstream("application/json", r#"{"active":false}"#);
    let result = evaluate(&engine(POLICY, &http).await, extensions()).await;

    assert!(!result.continue_processing);
    assert_eq!(http.call_count(), 1);
    assert_eq!(
        result.violation.expect("a denial carries a violation").code,
        "routes.tool:check_account.pre_invocation[1]",
        "the predicate denies, not the fetch"
    );
}

#[tokio::test]
async fn oauth_401_refreshes_once_and_coalesces_followers() {
    struct TempSecret(PathBuf);
    impl Drop for TempSecret {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let secret_dir =
        std::env::temp_dir().join(format!("ppe-metadata-oauth-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&secret_dir).expect("secret fixture directory");
    std::fs::write(
        secret_dir.join("client-secret"),
        "never-expose-client-secret",
    )
    .expect("secret fixture");
    let _cleanup = TempSecret(secret_dir.clone());
    let policy = format!(
        r#"
engine_settings:
  dispatch: hooks
secrets:
  providers:
    local: {{ kind: file, base_dir: {} }}
  values:
    oauth-client: {{ provider: local, ref: client-secret }}
plugins:
  - name: oauth_source
    kind: metadata/http
    hooks: [metadata.fetch]
    capabilities: [perform_http, read_subject, "read_secret:oauth-client"]
    config:
      request: {{ method: GET, url: https://metadata.example/resource }}
      auth:
        kind: oauth2_client_credentials
        token_endpoint: https://idp.example/token
        client_id: metadata-client
        client_secret: oauth-client
        scopes: [metadata.read]
      cache:
        key: [subject.id]
        scope:
          principal: subject.id
          tenant: {{ invariant: true, reason: single-tenant source }}
          credential: secret.oauth-client
"#,
        secret_dir.display()
    );
    let mut headers = HeaderMap::new();
    headers.insert("content-type", "application/json".parse().unwrap());
    let http = Arc::new(
        FakeTransport::new()
            .json(
                "/token",
                200,
                r#"{"access_token":"first-token","token_type":"Bearer","expires_in":300}"#,
            )
            .json(
                "/token",
                200,
                r#"{"access_token":"second-token","token_type":"Bearer","expires_in":300}"#,
            )
            .json(
                "/token",
                200,
                r#"{"access_token":"third-token","token_type":"Bearer","expires_in":300}"#,
            )
            .json(
                "/token",
                200,
                r#"{"access_token":"fourth-token","token_type":"Bearer","expires_in":300}"#,
            )
            .respond("/resource", 401, "{}", headers.clone())
            .respond("/resource", 200, r#"{"active":true}"#, headers.clone())
            .respond("/resource", 401, "{}", HeaderMap::new())
            .respond("/resource", 401, "{}", HeaderMap::new())
            .respond("/resource", 200, r#"{"active":true}"#, headers)
            .with_latency(std::time::Duration::from_millis(5)),
    );
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(KIND, Box::new(MetadataHttpFactory));
    assert!(engine.set_secret_providers(SecretProviderRegistry::with_builtin_backends()));
    let metrics = Arc::new(CalloutMetrics::default());
    let observer: Arc<dyn CalloutObserver> = metrics.clone();
    assert!(engine.set_callout_observer(observer));
    let transport: Arc<dyn HttpTransport> = http.clone();
    assert!(engine.set_http_transport(transport));
    engine
        .load_config_yaml(&policy)
        .expect("OAuth policy loads");
    engine.initialize().await.expect("OAuth source initializes");
    let extensions = Extensions {
        security: Some(Arc::new(SecurityExtension {
            subject: Some(SubjectExtension {
                id: Some("alice".to_owned()),
                ..SubjectExtension::default()
            }),
            ..SecurityExtension::default()
        })),
        ..Extensions::default()
    };

    let first = engine.invoke_named::<MetadataFetchHook>(
        "metadata.fetch",
        MetadataFetchRequest::new(),
        extensions.clone(),
        None,
    );
    let second = engine.invoke_named::<MetadataFetchHook>(
        "metadata.fetch",
        MetadataFetchRequest::new(),
        extensions,
        None,
    );
    let ((result, _), (follower, _)) = tokio::join!(first, second);
    for result in [&result, &follower] {
        let facts = MetadataFetchRequest::from_pipeline_result(result)
            .and_then(MetadataFetchRequest::facts)
            .expect("OAuth facts");
        assert_eq!(facts.value(), Some(&serde_json::json!({"active": true})));
    }
    assert_eq!(
        http.call_count(),
        4,
        "token, source 401, one token refresh, and one source retry"
    );
    assert_eq!(
        metrics.snapshot_for("oauth_source").retries,
        1,
        "a shared-flight follower must not count the leader's retry again"
    );
    let requests = http.requests();
    let source_authorization: Vec<_> = requests
        .iter()
        .filter(|request| request.url.ends_with("/resource"))
        .filter_map(|request| request.headers.get("authorization"))
        .collect();
    assert_eq!(source_authorization.len(), 2);
    assert!(
        source_authorization
            .first()
            .is_some_and(|value| *value == "Bearer first-token"),
        "initial token"
    );
    assert!(
        source_authorization
            .get(1)
            .is_some_and(|value| *value == "Bearer second-token"),
        "refreshed token"
    );
    let facts = MetadataFetchRequest::from_pipeline_result(&result)
        .and_then(MetadataFetchRequest::facts)
        .expect("leader facts");
    let recorded = format!("{:?}", http.requests());
    for secret in ["never-expose-client-secret", "first-token", "second-token"] {
        assert!(!format!("{facts:?}").contains(secret));
        assert!(!recorded.contains(secret));
    }

    let (rejected, _) = engine
        .invoke_named::<MetadataFetchHook>(
            "metadata.fetch",
            MetadataFetchRequest::new(),
            subject("bob"),
            None,
        )
        .await;
    let rejected = MetadataFetchRequest::from_pipeline_result(&rejected)
        .and_then(MetadataFetchRequest::facts)
        .expect("second OAuth 401 facts");
    assert_eq!(rejected.error_code(), Some("metadata.auth_failed"));
    assert_eq!(
        rejected.value(),
        None,
        "a configured 401 cannot become facts"
    );
    assert_eq!(http.call_count(), 7, "the second 401 causes no third retry");

    let (recovered, _) = engine
        .invoke_named::<MetadataFetchHook>(
            "metadata.fetch",
            MetadataFetchRequest::new(),
            subject("charlie"),
            None,
        )
        .await;
    let recovered = MetadataFetchRequest::from_pipeline_result(&recovered)
        .and_then(MetadataFetchRequest::facts)
        .expect("recovery facts");
    assert_eq!(
        http.call_count(),
        9,
        "the rejected refreshed token is not reused"
    );
    assert_eq!(
        recovered.value(),
        Some(&serde_json::json!({"active": true})),
        "recovery failed with {:?}",
        recovered.error_code()
    );
}

#[tokio::test]
async fn failed_oauth_callout_metrics_keep_attempts_from_the_initial_401() {
    let secrets = SecretDir::new("token");
    let policy = secrets.oauth_policy("");
    let mut headers = HeaderMap::new();
    headers.insert("content-type", "application/json".parse().expect("header"));
    let http = Arc::new(
        FakeTransport::new()
            .json(
                "/token",
                200,
                r#"{"access_token":"first-token","token_type":"Bearer","expires_in":300}"#,
            )
            .respond("/resource", 401, "{}", headers.clone())
            .json(
                "/token",
                200,
                r#"{"access_token":"second-token","token_type":"Bearer","expires_in":300}"#,
            )
            .fail("/resource", HttpTransportError::Timeout),
    );
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(KIND, Box::new(MetadataHttpFactory));
    assert!(engine.set_secret_providers(SecretProviderRegistry::with_builtin_backends()));
    let metrics = Arc::new(CalloutMetrics::default());
    let observer: Arc<dyn CalloutObserver> = metrics.clone();
    assert!(engine.set_callout_observer(observer));
    let transport: Arc<dyn HttpTransport> = http.clone();
    assert!(engine.set_http_transport(transport));
    engine
        .load_config_yaml(&policy)
        .expect("OAuth policy loads");
    engine.initialize().await.expect("OAuth source initializes");

    let (result, _background) = engine
        .invoke_named::<MetadataFetchHook>(
            "metadata.fetch",
            MetadataFetchRequest::new(),
            subject("alice"),
            None,
        )
        .await;
    let facts = MetadataFetchRequest::from_pipeline_result(&result)
        .and_then(MetadataFetchRequest::facts)
        .expect("failed source facts");
    assert_eq!(facts.error_code(), Some("metadata.timeout"));
    assert_eq!(http.call_count(), 6, "four source and two token attempts");
    assert_eq!(
        metrics.snapshot_for("account_status").retries,
        3,
        "one 401 followed by three connection attempts is four total attempts"
    );
}

#[tokio::test]
async fn oauth_token_request_uses_the_source_tls_profile() {
    #[derive(Debug)]
    struct BoundProfile {
        bound: &'static [&'static str],
        inner: FakeTransport,
    }

    #[async_trait]
    impl HttpTransport for BoundProfile {
        fn validate_request(&self, request: &HttpRequest) -> Result<(), HttpTransportError> {
            match request.tls_profile.as_deref() {
                None => Ok(()),
                Some("internal-ca")
                    if self
                        .bound
                        .iter()
                        .any(|origin| request.url.starts_with(origin)) =>
                {
                    Ok(())
                },
                Some(profile) => Err(HttpTransportError::Rejected(format!(
                    "TLS profile `{profile}` is not authorized for {}",
                    request.url
                ))),
            }
        }

        async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
            self.inner.execute(request).await
        }
    }

    let secrets = SecretDir::new("token");
    let policy = secrets.oauth_policy("").replace(
        "url: https://metadata.example/resource }",
        "url: https://metadata.example/resource, tls_profile: internal-ca }",
    );
    let both = Arc::new(BoundProfile {
        bound: &["https://metadata.example/", "https://idp.example/"],
        inner: FakeTransport::new()
            .json("/token", 200, &oauth_token("token"))
            .respond("/resource", 200, r#"{"active":true}"#, json_headers()),
    });
    let engine = try_engine(&policy, &both)
        .await
        .expect("a profile bound to both endpoints loads");
    let facts = fetch(&engine, subject("alice")).await;
    assert_eq!(facts.error_code(), None, "the source succeeds");
    let requests = both.inner.requests();
    assert_eq!(requests.len(), 2, "one token and one source request");
    assert!(
        requests
            .iter()
            .all(|request| request.tls_profile.as_deref() == Some("internal-ca")),
        "the token request must carry the source profile: {requests:?}"
    );

    let source_only = Arc::new(BoundProfile {
        bound: &["https://metadata.example/"],
        inner: FakeTransport::new(),
    });
    let error = try_engine(&policy, &source_only)
        .await
        .err()
        .expect("a profile not bound to the token endpoint must be refused at load");
    assert!(error.contains("idp.example"), "{error}");
    assert_eq!(source_only.inner.call_count(), 0);
}

#[tokio::test]
async fn etag_revalidation_and_bounded_stale_preserve_last_good_value() {
    let policy = "
engine_settings: { dispatch: hooks }
plugins:
  - name: source
    kind: metadata/http
    hooks: [metadata.fetch]
    capabilities: [perform_http, read_subject]
    config:
      request: { method: GET, url: https://metadata.example/resource }
      cache:
        key: [subject.id]
        scope:
          principal: subject.id
          tenant: { invariant: true, reason: single tenant }
          credential: { invariant: true, reason: unauthenticated source }
        ttl_seconds: 60
        max_stale_seconds: 5
";
    let mut initial_headers = HeaderMap::new();
    initial_headers.insert("content-type", "application/json".parse().unwrap());
    initial_headers.insert("etag", "\"v1\"".parse().unwrap());
    initial_headers.insert("cache-control", "max-age=0".parse().unwrap());
    let mut error_headers = HeaderMap::new();
    error_headers.insert("content-type", "application/json".parse().unwrap());
    let http = Arc::new(
        FakeTransport::new()
            .respond("/resource", 200, r#"{"version":1}"#, initial_headers)
            .respond("/resource", 304, "", HeaderMap::new())
            .respond("/resource", 503, "{}", error_headers),
    );
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(KIND, Box::new(MetadataHttpFactory));
    let transport: Arc<dyn HttpTransport> = http.clone();
    assert!(engine.set_http_transport(transport));
    engine.load_config_yaml(policy).expect("cache policy loads");
    engine.initialize().await.expect("source initializes");
    let extensions = Extensions {
        security: Some(Arc::new(SecurityExtension {
            subject: Some(SubjectExtension {
                id: Some("alice".to_owned()),
                ..SubjectExtension::default()
            }),
            ..SecurityExtension::default()
        })),
        ..Extensions::default()
    };

    let mut dispositions = Vec::new();
    for _ in 0..3 {
        let (result, _) = engine
            .invoke_named::<MetadataFetchHook>(
                "metadata.fetch",
                MetadataFetchRequest::new(),
                extensions.clone(),
                None,
            )
            .await;
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(MetadataFetchRequest::facts)
            .expect("metadata facts");
        assert_eq!(facts.value(), Some(&serde_json::json!({"version": 1})));
        dispositions.push(facts.cache());
    }
    assert_eq!(
        dispositions,
        [
            MetadataCacheDisposition::Miss,
            MetadataCacheDisposition::Revalidated,
            MetadataCacheDisposition::Stale,
        ]
    );
    let requests = http.requests();
    assert_eq!(
        requests
            .get(1)
            .expect("revalidation request")
            .headers
            .get("if-none-match")
            .unwrap(),
        "\"v1\""
    );
}

/// RFC 9110 Section 13.1.2 and Section 15.4.5: a 304 answers a conditional
/// request; it cannot validate a representation when no validator was sent.
#[tokio::test]
async fn an_unsolicited_304_cannot_renew_an_expired_entry_without_an_etag() {
    let policy = "
engine_settings: { dispatch: hooks }
plugins:
  - name: source
    kind: metadata/http
    hooks: [metadata.fetch]
    capabilities: [perform_http]
    config:
      require_authenticated: false
      request: { method: GET, url: https://metadata.example/resource }
      cache:
        key: []
        scope:
          principal: { invariant: true, reason: public source }
          tenant: { invariant: true, reason: single tenant }
          credential: { invariant: true, reason: unauthenticated source }
        ttl_seconds: 60
";
    let mut headers = HeaderMap::new();
    headers.insert("content-type", "application/json".parse().unwrap());
    headers.insert("cache-control", "max-age=0".parse().unwrap());
    let http = Arc::new(
        FakeTransport::new()
            .respond("/resource", 200, r#"{"version":1}"#, headers)
            .respond("/resource", 304, "", HeaderMap::new()),
    );
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(KIND, Box::new(MetadataHttpFactory));
    let transport: Arc<dyn HttpTransport> = http;
    assert!(engine.set_http_transport(transport));
    engine.load_config_yaml(policy).expect("cache policy loads");
    engine.initialize().await.expect("source initializes");

    let mut observed = Vec::new();
    for _ in 0..2 {
        let (result, _) = engine
            .invoke_named::<MetadataFetchHook>(
                "metadata.fetch",
                MetadataFetchRequest::new(),
                Extensions::default(),
                None,
            )
            .await;
        observed.push(
            MetadataFetchRequest::from_pipeline_result(&result)
                .and_then(MetadataFetchRequest::facts)
                .expect("metadata facts")
                .clone(),
        );
    }
    let initial = observed.first().expect("initial facts");
    let unsolicited = observed.get(1).expect("unsolicited 304 facts");
    assert_eq!(initial.value(), Some(&serde_json::json!({"version": 1})));
    assert_eq!(unsolicited.error_code(), Some("metadata.bad_response"));
    assert_eq!(unsolicited.value(), None);
}

#[tokio::test]
async fn a_rejected_destination_is_denied_and_never_retried() {
    let http = Arc::new(FakeTransport::new().fail(
        "/v1/accounts/",
        HttpTransportError::Rejected("egress policy".to_owned()),
    ));
    let result = evaluate(&engine(POLICY, &http).await, extensions()).await;

    assert!(!result.continue_processing);
    assert_eq!(
        result.violation.expect("a denial carries a violation").code,
        "metadata.rejected_destination",
        "a refusal must not read as a network failure"
    );
    assert_eq!(http.call_count(), 1);
}

#[tokio::test]
async fn a_transient_failure_is_retried_before_the_next_predicate() {
    let calls = AtomicUsize::new(0);
    let http = Arc::new(
        FakeTransport::new().respond_with("/v1/accounts/", move |_| {
            if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                return Err(HttpTransportError::Timeout);
            }
            let mut headers = HeaderMap::new();
            headers.insert("content-type", "application/json".parse().unwrap());
            Ok(
                HttpResponse::new(200, Bytes::from_static(br#"{"active":true}"#))
                    .with_headers(headers),
            )
        }),
    );
    let result = evaluate(&engine(POLICY, &http).await, extensions()).await;

    assert!(result.continue_processing, "{:?}", result.violation);
    assert_eq!(http.call_count(), 2);
}

#[tokio::test]
async fn resolved_identity_reaches_the_fetch() {
    let http = upstream("application/json", r#"{"active":true}"#);
    let engine = engine(AUTHENTICATED_POLICY, &http).await;
    let (resolved, _background) = engine
        .invoke_named::<IdentityHook>(
            HOOK_IDENTITY_RESOLVE,
            IdentityPayload::new("token", TokenSource::Bearer),
            extensions(),
            None,
        )
        .await;
    let authenticated = IdentityPayload::from_pipeline_result(&resolved)
        .expect("the resolver returns an identity")
        .apply_to_extensions(extensions());

    let result = evaluate(&engine, authenticated).await;
    assert!(
        result.continue_processing,
        "the authenticated subject may fetch: {:?}",
        result.violation
    );
    assert_eq!(
        http.last_request().expect("one outbound request").url,
        "https://metadata.example/v1/accounts/alice"
    );
}

#[tokio::test]
async fn unauthenticated_request_is_denied_without_an_upstream_call() {
    let http = upstream("application/json", r#"{"active":true}"#);
    let engine = engine(AUTHENTICATED_POLICY, &http).await;

    let result = evaluate(&engine, extensions()).await;
    assert!(!result.continue_processing);
    assert_eq!(
        result.violation.expect("a denial carries a violation").code,
        "metadata.subject_required"
    );
    assert_eq!(http.call_count(), 0, "the gate runs before the callout");
}

#[tokio::test]
async fn content_type_decides_whether_a_response_is_accepted() {
    for (content_type, accepted) in [
        ("application/json; charset=\"utf-8\"", true),
        ("application/json; note=\"a;b\"", true),
        ("application/json;", true),
        ("malformed", false),
        ("text", false),
        ("application/bad subtype+json", false),
        ("application/json; bad name=utf-8", false),
    ] {
        let http = upstream(content_type, r#"{"active":true}"#);
        let result = evaluate(&engine(POLICY, &http).await, extensions()).await;
        assert_eq!(result.continue_processing, accepted, "{content_type}");
    }
}

#[tokio::test]
async fn documented_auth_attaches_the_secret_and_follows_rotation() {
    let secrets = SecretDir::new("first-token");
    let http = upstream("application/json", r#"{"active":true}"#);
    let engine = engine(&secrets.policy(), &http).await;

    for token in ["first-token", "second-token"] {
        secrets.write(token);
        let report = engine.refresh_secrets().await;
        assert!(report.is_ok(), "{report:?}");

        let result = evaluate(&engine, extensions()).await;
        assert!(result.continue_processing, "{:?}", result.violation);
        let request = http.last_request().expect("one outbound request");
        assert_eq!(
            request.headers.get("authorization").expect("attached"),
            &format!("Bearer {token}"),
            "the next callout uses the current secret"
        );
        assert!(
            !format!("{request:?} {:?}", result.modified_extensions).contains(token),
            "diagnostics must not print the secret"
        );
    }
}

#[tokio::test]
async fn header_and_basic_auth_reach_the_source() {
    for (scheme, header, expected) in [
        (
            "header\n        header: x-account-key",
            "x-account-key",
            "token",
        ),
        (
            "basic\n        username: policy",
            "authorization",
            "Basic cG9saWN5OnRva2Vu",
        ),
    ] {
        let secrets = SecretDir::new("token");
        let http = upstream("application/json", r#"{"active":true}"#);
        let policy = secrets
            .policy()
            .replace("scheme: bearer", &format!("scheme: {scheme}"));
        let result = evaluate(&engine(&policy, &http).await, extensions()).await;

        assert!(result.continue_processing, "{:?}", result.violation);
        let request = http.last_request().expect("one outbound request");
        assert_eq!(request.headers.get(header).expect("attached"), expected);
    }
}

#[tokio::test]
async fn an_unusable_rotated_secret_denies_without_an_upstream_call() {
    let secrets = SecretDir::new("token");
    let http = upstream("application/json", r#"{"active":true}"#);
    let engine = engine(&secrets.policy(), &http).await;
    secrets.write("two\nlines");
    let report = engine.refresh_secrets().await;
    assert!(report.is_ok(), "{report:?}");

    let result = evaluate(&engine, extensions()).await;
    assert!(!result.continue_processing);
    let violation = result.violation.expect("a denial carries a violation");
    assert_eq!(violation.code, "metadata.auth_failed");
    assert!(
        !format!("{violation:?}").contains("lines"),
        "the denial must not print the secret"
    );
    assert_eq!(
        http.call_count(),
        0,
        "no request leaves without its credential"
    );
}

#[tokio::test]
async fn an_ungranted_or_undeclared_secret_stops_startup() {
    let secrets = SecretDir::new("hunter2");
    let ungranted = secrets
        .policy()
        .replace(", read_secret:account-api-token", "");
    let error = load_error(&ungranted).await;
    assert!(error.contains("read_secret:account-api-token"), "{error}");
    assert!(!error.contains("hunter2"), "{error}");

    let undeclared = secrets
        .policy()
        .replace("    account-api-token: {", "    other-token: {");
    let error = load_error(&undeclared).await;
    assert!(error.contains("secrets.values"), "{error}");
    assert!(!error.contains("hunter2"), "{error}");
}

#[tokio::test]
async fn a_route_dropping_the_grant_denies_without_an_upstream_call() {
    let secrets = SecretDir::new("token");
    let http = upstream("application/json", r#"{"active":true}"#);
    let policy = secrets.policy().replace(
        "  - tool: check_account\n",
        "  - tool: check_account\n    plugins:\n      account_status:\n        \
         capabilities: [perform_http]\n",
    );
    let result = evaluate(&engine(&policy, &http).await, extensions()).await;

    assert!(!result.continue_processing);
    assert_eq!(
        http.call_count(),
        0,
        "the source must not call unauthenticated"
    );
}

#[tokio::test]
async fn documented_cache_serves_a_repeat_and_reports_how() {
    let secrets = SecretDir::new("token");
    let http = upstream("application/json", r#"{"active":true}"#);
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;

    for (expected, calls) in [
        (MetadataCacheDisposition::Miss, 1),
        (MetadataCacheDisposition::Hit, 1),
    ] {
        let result = evaluate(&engine, subject("alice")).await;
        assert!(result.continue_processing, "{:?}", result.violation);
        assert_eq!(disposition(&result), expected);
        assert_eq!(http.call_count(), calls);
    }
    let result = evaluate(&engine, subject("alice")).await;
    let facts = result
        .modified_extensions
        .as_ref()
        .and_then(|extensions| extensions.metadata.as_deref())
        .and_then(|metadata| metadata.get("account_status"))
        .expect("projected cache result");
    assert_eq!(
        facts.value(),
        Some(&serde_json::json!({"active": true})),
        "the example publishes only its selected response field"
    );
}

#[tokio::test]
async fn a_projection_can_make_an_oversized_response_cacheable() {
    let secrets = SecretDir::new("token");
    let policy = secrets
        .policy_from(CACHE_POLICY)
        .replace(
            "projection: [/active]",
            "projection: [/active]\n        max_string_bytes: 16384",
        )
        .replace(
            "        max_entry_bytes: 1048576",
            "        max_entry_bytes: 2048",
        );
    let padding = "x".repeat(15_000);
    let response = serde_json::json!({
        "active": true,
        "large_a": padding,
        "large_b": "y".repeat(15_000),
        "large_c": "z".repeat(15_000),
    })
    .to_string();
    let http = Arc::new(
        FakeTransport::new().respond_with("/v1/accounts/", move |_| Ok(json_response(&response))),
    );
    let engine = engine(&policy, &http).await;

    for (expected, calls) in [
        (MetadataCacheDisposition::Miss, 1),
        (MetadataCacheDisposition::Hit, 1),
    ] {
        let result = evaluate(&engine, subject("alice")).await;
        assert!(result.continue_processing, "{:?}", result.violation);
        assert_eq!(disposition(&result), expected);
        let facts = result
            .modified_extensions
            .as_ref()
            .and_then(|extensions| extensions.metadata.as_deref())
            .and_then(|metadata| metadata.get("account_status"))
            .expect("source result");
        assert_eq!(facts.value(), Some(&serde_json::json!({"active": true})));
        assert_eq!(http.call_count(), calls);
    }
}

#[tokio::test]
async fn both_oversize_modes_are_visible_and_counted() {
    let secrets = SecretDir::new("token");
    let response = format!(r#"{{"active":true,"padding":"{}"}}"#, "x".repeat(2_000));

    for (behavior, allowed, expected_code) in [
        ("bypass_cache", true, None),
        ("reject", false, Some("metadata.response_too_large")),
    ] {
        let policy = secrets
            .policy_from(CACHE_POLICY)
            .replace("projection: [/active]", "projection: [/active, /padding]")
            .replace(
                "        max_entry_bytes: 1048576",
                "        max_entry_bytes: 1024",
            )
            .replace(
                "on_oversize: bypass_cache",
                &format!("on_oversize: {behavior}"),
            );
        let response = response.clone();
        let http = Arc::new(
            FakeTransport::new()
                .respond_with("/v1/accounts/", move |_| Ok(json_response(&response))),
        );
        let metrics = Arc::new(CalloutMetrics::default());
        let observer: Arc<dyn CalloutObserver> = metrics.clone();
        let result = try_engine_with_observer(&policy, &http, Some(observer))
            .await
            .expect("oversize policy loads");

        for expected_calls in 1..=2 {
            let pipeline = evaluate(&result, subject("alice")).await;
            assert_eq!(pipeline.continue_processing, allowed, "{behavior}");
            if let Some(code) = expected_code {
                assert_eq!(pipeline.violation.expect("reject mode denies").code, code);
            } else {
                assert_eq!(
                    disposition(&pipeline),
                    MetadataCacheDisposition::Oversize,
                    "bypass mode reports an explicit disposition"
                );
                let published = pipeline
                    .modified_extensions
                    .as_ref()
                    .and_then(|extensions| extensions.metadata.as_deref())
                    .and_then(|metadata| metadata.get("account_status"))
                    .and_then(|facts| facts.value())
                    .expect("bypass mode publishes the record");
                assert_eq!(
                    published["padding"].as_str().map(str::len),
                    Some(2_000),
                    "bypass mode publishes the full projected value"
                );
            }
            assert_eq!(
                http.call_count(),
                expected_calls,
                "{behavior} repeats the call"
            );
        }
        assert_eq!(
            metrics.snapshot_for("account_status").cache_oversize,
            2,
            "each oversize result reaches telemetry"
        );
    }
}

#[tokio::test]
async fn load_rejects_a_policy_read_outside_its_projection() {
    let secrets = SecretDir::new("token");
    let policy = secrets.policy_from(CACHE_POLICY).replace(
        "metadata.account_status.active",
        "metadata.account_status.plan",
    );
    let error = load_error(&policy).await;
    assert!(error.contains("projects no value"), "{error}");
    assert!(error.contains("metadata.account_status.plan"), "{error}");
}

#[tokio::test]
async fn load_rejects_a_parent_read_when_only_a_child_is_projected() {
    let secrets = SecretDir::new("token");
    let policy = secrets
        .policy_from(CACHE_POLICY)
        .replace("projection: [/active]", "projection: [/profile/name]")
        .replace(
            "metadata.account_status.active",
            "metadata.account_status.profile",
        );
    let error = load_error(&policy).await;
    assert!(error.contains("projects no value"), "{error}");
    assert!(error.contains("metadata.account_status.profile"), "{error}");
}

#[cfg(feature = "valkey")]
#[tokio::test]
async fn shared_cache_failure_bypasses_without_publishing_partial_data() {
    let secrets = SecretDir::new("token");
    secrets.write_named("metadata-cache.hmac", &"h".repeat(64));
    let policy = shared_store_policy(
        &secrets,
        "redis://127.0.0.1:1",
        &format!("metadata:test:{}", uuid::Uuid::new_v4()),
    )
    .replace("tls: true", "tls: false")
    .replace("connect_timeout_ms: 250", "connect_timeout_ms: 10")
    .replace("command_timeout_ms: 500", "command_timeout_ms: 10");
    let http = upstream("application/json", r#"{"active":true,"hidden":"value"}"#);
    let engine = engine(&policy, &http).await;

    for calls in 1..=2 {
        let result = evaluate(&engine, subject("alice")).await;
        assert!(
            result.continue_processing,
            "backend failure must fetch source data"
        );
        assert_eq!(disposition(&result), MetadataCacheDisposition::Disabled);
        let facts = result
            .modified_extensions
            .as_ref()
            .and_then(|extensions| extensions.metadata.as_deref())
            .and_then(|metadata| metadata.get("account_status"))
            .expect("complete source record");
        assert_eq!(facts.value(), Some(&serde_json::json!({"active": true})));
        assert_eq!(http.call_count(), calls);
    }
}

#[cfg(feature = "valkey")]
#[tokio::test]
async fn documented_shared_cache_example_loads_without_a_backend_connection() {
    let secrets = SecretDir::new("token");
    secrets.write_named("metadata-cache.hmac", &"e".repeat(64));
    let policy = shared_store_policy(
        &secrets,
        "rediss://valkey.example:6379",
        &format!("metadata:example:{}", uuid::Uuid::new_v4()),
    );
    let http = upstream("application/json", r#"{"active":true}"#);
    let _engine = engine(&policy, &http).await;
    assert_eq!(http.call_count(), 0, "the example is only loaded");
}

#[cfg(feature = "valkey")]
#[tokio::test]
async fn shared_cache_backend_failure_keeps_each_oversize_mode() {
    for behavior in ["reject", "bypass_cache"] {
        let secrets = SecretDir::new("token");
        secrets.write_named("metadata-cache.hmac", &"h".repeat(64));
        let policy = shared_store_policy(
            &secrets,
            "redis://127.0.0.1:1",
            &format!("metadata:test:{}", uuid::Uuid::new_v4()),
        )
        .replace("tls: true", "tls: false")
        .replace("connect_timeout_ms: 250", "connect_timeout_ms: 10")
        .replace("command_timeout_ms: 500", "command_timeout_ms: 10")
        .replace("projection: [/active]", "projection: [/active, /padding]")
        .replace("max_entry_bytes: 1048576", "max_entry_bytes: 1024")
        .replace(
            "on_oversize: bypass_cache",
            &format!("on_oversize: {behavior}"),
        );
        let body = serde_json::json!({"active": true, "padding": "x".repeat(2_000)}).to_string();
        let http = Arc::new(
            FakeTransport::new().respond_with("/v1/accounts/", move |_| {
                let mut headers = HeaderMap::new();
                headers.insert("content-type", "application/json".parse().expect("header"));
                Ok(HttpResponse::new(200, Bytes::from(body.clone())).with_headers(headers))
            }),
        );
        let engine = engine(&policy, &http).await;

        let result = evaluate(&engine, subject("alice")).await;

        assert_eq!(http.call_count(), 1);
        if behavior == "reject" {
            assert!(!result.continue_processing);
            assert_eq!(
                result.violation.expect("oversize reject denies").code,
                "metadata.response_too_large",
                "reject still caps the response when the cache is unreachable"
            );
        } else {
            assert!(result.continue_processing);
            assert_eq!(
                disposition(&result),
                MetadataCacheDisposition::Disabled,
                "no cache write was possible, so the result is not labelled oversize"
            );
        }
    }
}

#[cfg(feature = "valkey")]
#[tokio::test]
#[ignore = "requires VALKEY_TEST_URL"]
async fn shared_cache_is_shared_across_engines_and_separates_credentials_and_tenants() {
    let Ok(endpoint) = std::env::var("VALKEY_TEST_URL") else {
        assert_eq!(
            std::env::var("VALKEY_TESTS_OPTIONAL").as_deref(),
            Ok("1"),
            "set VALKEY_TEST_URL or VALKEY_TESTS_OPTIONAL=1"
        );
        return;
    };
    let namespace = format!("metadata:test:{}", uuid::Uuid::new_v4());
    let secrets = SecretDir::new("same-token");
    secrets.write_named("metadata-cache.hmac", &"c".repeat(64));
    let shared = shared_store_policy(&secrets, &endpoint, &namespace)
        .replace(
            "tenant:\n            invariant: true\n            reason: account identifiers are unique across tenants",
            "tenant: meta.scope",
        )
        .replace("connect_timeout_ms: 250", "connect_timeout_ms: 5000")
        .replace("command_timeout_ms: 500", "command_timeout_ms: 5000");
    let first_http = upstream("application/json", r#"{"active":true}"#);
    let second_http = upstream("application/json", r#"{"active":false}"#);
    let first = engine(&shared, &first_http).await;
    let second = engine(&shared, &second_http).await;

    let scope = |principal: &str, tenant: &str| Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("tool".to_owned()),
            entity_name: Some("check_account".to_owned()),
            scope: Some(tenant.to_owned()),
            ..MetaExtension::default()
        })),
        ..subject(principal)
    };
    let miss = evaluate(&first, scope("alice", "acme")).await;
    assert!(miss.continue_processing);
    assert_eq!(disposition(&miss), MetadataCacheDisposition::Miss);
    let cross_engine_hit = evaluate(&second, scope("alice", "acme")).await;
    assert!(
        cross_engine_hit.continue_processing,
        "shared value must match miss"
    );
    assert_eq!(
        disposition(&cross_engine_hit),
        MetadataCacheDisposition::Hit
    );
    let miss_value = miss
        .modified_extensions
        .as_ref()
        .and_then(|extensions| extensions.metadata.as_deref())
        .and_then(|metadata| metadata.get("account_status"))
        .and_then(AcquiredFacts::value);
    let hit_value = cross_engine_hit
        .modified_extensions
        .as_ref()
        .and_then(|extensions| extensions.metadata.as_deref())
        .and_then(|metadata| metadata.get("account_status"))
        .and_then(AcquiredFacts::value);
    assert_eq!(miss_value, hit_value, "shared hit equals miss");
    assert_eq!(first_http.call_count(), 1);
    assert_eq!(second_http.call_count(), 0);

    let principal_miss = evaluate(&second, scope("bob", "acme")).await;
    assert!(!principal_miss.continue_processing);
    assert_eq!(
        second_http.call_count(),
        1,
        "the other principal required a source call"
    );

    let tenant_miss = evaluate(&second, scope("alice", "other-tenant")).await;
    assert!(!tenant_miss.continue_processing);
    assert_eq!(
        second_http.call_count(),
        2,
        "the other tenant required a source call"
    );

    let bounded = shared.replace("max_entries: 10000", "max_entries: 2");
    let bounded_first_http = upstream("application/json", r#"{"active":true}"#);
    let bounded_second_http = upstream("application/json", r#"{"active":false}"#);
    let bounded_first = engine(&bounded, &bounded_first_http).await;
    let bounded_second = engine(&bounded, &bounded_second_http).await;
    for principal in ["alice", "bob"] {
        let result = evaluate(&bounded_first, scope(principal, "acme")).await;
        assert!(result.continue_processing);
        assert_eq!(disposition(&result), MetadataCacheDisposition::Miss);
    }
    assert_eq!(
        disposition(&evaluate(&bounded_second, scope("alice", "acme")).await),
        MetadataCacheDisposition::Hit,
        "a shared lookup refreshes the LRU position"
    );
    assert!(
        evaluate(&bounded_first, scope("charlie", "acme"))
            .await
            .continue_processing
    );
    let evicted = evaluate(&bounded_second, scope("bob", "acme")).await;
    assert!(!evicted.continue_processing);
    assert_eq!(
        bounded_second_http.call_count(),
        1,
        "the least recent entry was evicted"
    );

    let expiring = shared.replace("ttl_seconds: 30", "ttl_seconds: 1");
    let expiring_first_http = upstream("application/json", r#"{"active":true}"#);
    let expiring_second_http = upstream("application/json", r#"{"active":false}"#);
    let expiring_first = engine(&expiring, &expiring_first_http).await;
    let expiring_second = engine(&expiring, &expiring_second_http).await;
    assert!(
        evaluate(&expiring_first, scope("alice", "acme"))
            .await
            .continue_processing
    );
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let expired = evaluate(&expiring_second, scope("alice", "acme")).await;
    assert!(!expired.continue_processing);
    assert_eq!(
        expiring_second_http.call_count(),
        1,
        "expiry refetches source"
    );

    let rotated = SecretDir::new("rotated-token");
    rotated.write_named("metadata-cache.hmac", &"c".repeat(64));
    let rotated_policy = shared_store_policy(&rotated, &endpoint, &namespace)
        .replace(
            "tenant:\n            invariant: true\n            reason: account identifiers are unique across tenants",
            "tenant: meta.scope",
        )
        .replace("connect_timeout_ms: 250", "connect_timeout_ms: 5000")
        .replace("command_timeout_ms: 500", "command_timeout_ms: 5000");
    let rotated_http = upstream("application/json", r#"{"active":false}"#);
    let rotated_engine = engine(&rotated_policy, &rotated_http).await;
    let credential_miss = evaluate(&rotated_engine, scope("alice", "acme")).await;
    assert!(!credential_miss.continue_processing);
    assert_eq!(rotated_http.call_count(), 1);

    let race_namespace = format!("metadata:race:{}", uuid::Uuid::new_v4());
    let race_policy = shared_store_policy(&secrets, &endpoint, &race_namespace)
        .replace("connect_timeout_ms: 250", "connect_timeout_ms: 5000")
        .replace("command_timeout_ms: 500", "command_timeout_ms: 5000");
    let warm_http = upstream("application/json", r#"{"active":true}"#);
    let warm_engine = engine(&race_policy, &warm_http).await;
    let warm = evaluate(&warm_engine, scope("carol", "acme")).await;
    assert!(warm.continue_processing);
    assert_eq!(disposition(&warm), MetadataCacheDisposition::Miss);

    let gated = Arc::new(GatedTransport::new(
        |_| true,
        FakeTransport::new()
            .respond_with("/v1/accounts/", |_| Ok(json_response(r#"{"active":true}"#))),
    ));
    let filling_engine = engine(&race_policy, &gated).await;
    let filling = {
        let filling_engine = Arc::clone(&filling_engine);
        tokio::spawn(async move { evaluate(&filling_engine, subject("alice")).await })
    };
    gated.arrived.notified().await;

    let refusing_http = Arc::new(FakeTransport::new().respond_with("/v1/accounts/", |_| {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse().expect("header"));
        Ok(HttpResponse::new(401, Bytes::from_static(b"{}")).with_headers(headers))
    }));
    let refusing_engine = engine(&race_policy, &refusing_http).await;
    let refusal = evaluate(&refusing_engine, subject("bob")).await;
    assert!(
        !refusal.continue_processing,
        "the source refused the credential"
    );
    assert_eq!(refusing_http.call_count(), 1);

    gated.release.notify_one();
    let completed_fill = filling.await.expect("fill task");
    assert!(completed_fill.continue_processing);
    assert_eq!(gated.inner.call_count(), 1);

    let verify_http = upstream("application/json", r#"{"active":true}"#);
    let verify_engine = engine(&race_policy, &verify_http).await;
    for principal in ["carol", "alice"] {
        let after_refusal = evaluate(&verify_engine, subject(principal)).await;
        assert!(after_refusal.continue_processing);
        assert_eq!(
            disposition(&after_refusal),
            MetadataCacheDisposition::Miss,
            "refusal invalidates old shared hits and blocks pre-refusal fills"
        );
    }
    assert_eq!(
        verify_http.call_count(),
        2,
        "neither the previous entry nor the in-flight result was retained"
    );
}

#[cfg(feature = "valkey")]
#[tokio::test]
#[ignore = "requires VALKEY_TEST_URL"]
async fn shared_oauth_refusal_blocks_a_fill_waiting_for_token_selection() {
    let Ok(endpoint) = std::env::var("VALKEY_TEST_URL") else {
        assert_eq!(
            std::env::var("VALKEY_TESTS_OPTIONAL").as_deref(),
            Ok("1"),
            "set VALKEY_TEST_URL or VALKEY_TESTS_OPTIONAL=1"
        );
        return;
    };
    let namespace = format!("metadata:oauth-race:{}", uuid::Uuid::new_v4());
    let secrets = SecretDir::new("client-secret");
    secrets.write_named("metadata-cache.hmac", &"c".repeat(64));
    let tls = endpoint.starts_with("rediss://");
    let endpoint = serde_yaml::to_string(&endpoint)
        .expect("Valkey endpoint")
        .trim()
        .to_owned();
    let extra = format!(
        "      cache:
        key: [subject.id]
        scope:
          principal: subject.id
          tenant:
            invariant: true
            reason: single tenant
          credential: secret.oauth-client
        ttl_seconds: 30
        max_entries: 1000
        max_bytes: 67108864
        max_entry_bytes: 1048576
        on_oversize: bypass_cache
        store:
          kind: valkey
          endpoint: {endpoint}
          tls: {tls}
          hmac_secret: metadata-cache-hmac
          key_prefix: {namespace}
          connect_timeout_ms: 5000
          command_timeout_ms: 5000
"
    );
    let policy = secrets
        .oauth_policy(&extra)
        .replace(
            "    oauth-client: { provider: local, ref: account-api.token }",
            "    oauth-client: { provider: local, ref: account-api.token }\n    metadata-cache-hmac: { provider: local, ref: metadata-cache.hmac }",
        )
        .replace(
            "capabilities: [perform_http, read_subject, \"read_secret:oauth-client\"]",
            "capabilities: [perform_http, read_subject, \"read_secret:oauth-client\", \"read_secret:metadata-cache-hmac\"]",
        )
        .replace(
            "request: { method: GET, url: https://metadata.example/resource }",
            "request: { method: GET, url: https://metadata.example/resource, query: { subject: \"{subject.id}\" } }",
        );

    let gated_http = Arc::new(GatedTransport::new(
        |request| request.url.ends_with("/token"),
        FakeTransport::new()
            .json("/token", 200, &oauth_token("old-token"))
            .respond_with("/resource", |_| Ok(json_response(r#"{"active":true}"#))),
    ));
    let refusing_http = Arc::new(
        FakeTransport::new()
            .json("/token", 200, &oauth_token("old-token"))
            .json("/token", 200, &oauth_token("new-token"))
            .respond_with("/resource", |request| {
                if request.url.contains("subject=bob") {
                    Ok(HttpResponse::new(401, Bytes::new()))
                } else {
                    Ok(json_response(r#"{"active":true}"#))
                }
            }),
    );
    let filling_engine = engine(&policy, &gated_http).await;
    let refusing_engine = engine(&policy, &refusing_http).await;

    assert_eq!(
        fetch(&refusing_engine, subject("carol")).await.cache(),
        MetadataCacheDisposition::Miss
    );
    let filling = {
        let engine = Arc::clone(&filling_engine);
        tokio::spawn(async move { fetch(&engine, subject("alice")).await })
    };
    gated_http.arrived.notified().await;

    let refusal = fetch(&refusing_engine, subject("bob")).await;
    assert_eq!(refusal.error_code(), Some("metadata.auth_failed"));

    gated_http.release.notify_one();
    let completed_fill = filling.await.expect("fill task");
    assert!(
        completed_fill.value().is_some(),
        "the fill that raced the refusal still answers its own evaluation"
    );

    assert_eq!(
        fetch(&refusing_engine, subject("alice")).await.cache(),
        MetadataCacheDisposition::Miss,
        "a response fetched with a pre-refusal departure was not retained"
    );
    assert_eq!(
        fetch(&refusing_engine, subject("carol")).await.cache(),
        MetadataCacheDisposition::Miss,
        "the refusal invalidated records stored under other request keys"
    );
}

#[tokio::test]
async fn one_principal_never_receives_anothers_answer() {
    let secrets = SecretDir::new("token");
    let http = Arc::new(
        FakeTransport::new().respond_with("/v1/accounts/", |request| {
            let active = request.url.contains("/alice?");
            Ok(json_response(&format!(r#"{{"active":{active}}}"#)))
        }),
    );
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;

    for _ in 0..2 {
        assert!(
            evaluate(&engine, subject("alice"))
                .await
                .continue_processing
        );
        assert!(
            !evaluate(&engine, subject("mallory"))
                .await
                .continue_processing
        );
    }
    assert_eq!(http.call_count(), 2, "one call for each principal");
}

#[tokio::test]
async fn a_scope_is_a_partition_even_when_the_request_omits_it() {
    let secrets = SecretDir::new("token");
    let policy = secrets
        .policy_from(CACHE_POLICY)
        .replace(
            r#"[v1, accounts, "{subject.id}"]"#,
            "[v1, accounts, shared]",
        )
        .replace(
            "key: [subject.id, meta.entity_name]",
            "key: [meta.entity_name]",
        );
    let http = upstream("application/json", r#"{"active":true}"#);
    let engine = engine(&policy, &http).await;

    for (principal, calls) in [("alice", 1), ("bob", 2), ("alice", 2), ("bob", 2)] {
        evaluate(&engine, subject(principal)).await;
        assert_eq!(http.call_count(), calls, "{principal}");
    }
}

#[tokio::test]
async fn an_anonymous_caller_is_denied_before_a_warm_cache() {
    let secrets = SecretDir::new("token");
    let http = upstream("application/json", r#"{"active":true}"#);
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;
    evaluate(&engine, subject("alice")).await;

    let result = evaluate(&engine, extensions()).await;
    assert!(!result.continue_processing);
    assert_eq!(
        result.violation.expect("a denial carries a violation").code,
        "metadata.subject_required"
    );
}

#[tokio::test]
async fn a_warm_cache_grants_nothing_to_a_route_without_the_capability() {
    let secrets = SecretDir::new("token");
    for dropped in ["perform_http, ", "read_subject, "] {
        let capabilities =
            "perform_http, read_subject, read_secret:account-api-token".replace(dropped, "");
        let policy = format!(
            "{}  - tool: narrowed\n    plugins:\n      account_status:\n        capabilities: \
             [{capabilities}]\n    authorization:\n      pre_invocation:\n        - \
             \"fetch(account_status)\"\n",
            secrets
                .policy_from(CACHE_POLICY)
                .replace("[subject.id, meta.entity_name]", "[subject.id]")
                .replace(
                    "        query:\n          tool: \"{meta.entity_name}\"\n",
                    ""
                )
        );
        let http = upstream("application/json", r#"{"active":true}"#);
        let engine = engine(&policy, &http).await;
        let warm = evaluate(&engine, subject("alice")).await;
        assert!(warm.continue_processing, "{:?}", warm.violation);

        let narrowed = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some("tool".to_owned()),
                entity_name: Some("narrowed".to_owned()),
                ..MetaExtension::default()
            })),
            ..subject("alice")
        };
        let result = evaluate(&engine, narrowed).await;
        assert!(
            !result.continue_processing,
            "without {dropped}the route may not receive the answer"
        );
        assert_eq!(http.call_count(), 1);
    }
}

#[tokio::test]
async fn an_expired_invocation_is_not_served_from_the_cache() {
    let secrets = SecretDir::new("token");
    let http = upstream("application/json", r#"{"active":true}"#);
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;
    assert!(
        evaluate(&engine, subject("alice"))
            .await
            .continue_processing
    );

    let expired = subject("alice").with_invocation_deadline(std::time::Duration::ZERO);
    let result = evaluate(&engine, expired).await;
    assert!(!result.continue_processing);
    assert_eq!(http.call_count(), 1);
}

#[tokio::test]
async fn a_refusal_outside_the_cache_drops_what_the_credential_fetched() {
    let secrets = SecretDir::new("token");
    let policy = secrets.policy_from(CACHE_POLICY).replace(
        "tenant:\n            invariant: true\n            reason: account identifiers are unique across tenants",
        "tenant: meta.scope",
    );
    let http = Arc::new(
        FakeTransport::new().respond_with("/v1/accounts/", |request| {
            if request.url.contains("/mallory?") {
                return Ok(HttpResponse::new(401, Bytes::new()));
            }
            Ok(json_response(r#"{"active":true}"#))
        }),
    );
    let engine = engine(&policy, &http).await;
    let scoped = || Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("tool".to_owned()),
            entity_name: Some("check_account".to_owned()),
            scope: Some("acme".to_owned()),
            ..MetaExtension::default()
        })),
        ..subject("alice")
    };
    evaluate(&engine, scoped()).await;
    evaluate(&engine, scoped()).await;
    assert_eq!(http.call_count(), 1);
    evaluate(&engine, subject("mallory")).await;
    evaluate(&engine, scoped()).await;
    assert_eq!(http.call_count(), 3, "the refusal was not cacheable itself");
}

#[tokio::test]
async fn a_request_that_would_not_render_is_not_served_from_the_cache() {
    let secrets = SecretDir::new("token");
    let policy = secrets.policy_from(CACHE_POLICY).replace(
        "key: [subject.id, meta.entity_name]\n",
        "key: [subject.id]\n        key_exempt:\n          meta.scope: the source ignores it\n",
    );
    let policy = policy.replace("{meta.entity_name}", "{meta.scope}");
    let http = upstream("application/json", r#"{"active":true}"#);
    let engine = engine(&policy, &http).await;
    let scoped = |scope: Option<&str>| Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("tool".to_owned()),
            entity_name: Some("check_account".to_owned()),
            scope: scope.map(str::to_owned),
            ..MetaExtension::default()
        })),
        ..subject("alice")
    };
    assert!(
        evaluate(&engine, scoped(Some("a")))
            .await
            .continue_processing
    );
    assert!(
        !evaluate(&engine, scoped(None)).await.continue_processing,
        "an exempt reference must still be present"
    );
}

#[tokio::test]
async fn a_rotated_secret_is_used_at_once_and_its_old_answers_are_not() {
    let secrets = SecretDir::new("first");
    let http = upstream("application/json", r#"{"active":true}"#);
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;
    evaluate(&engine, subject("alice")).await;
    evaluate(&engine, subject("alice")).await;
    assert_eq!(http.call_count(), 1);

    engine.refresh_secrets().await;
    evaluate(&engine, subject("alice")).await;
    assert_eq!(http.call_count(), 1, "an unchanged secret rotates nothing");

    secrets.write("second");
    engine.refresh_secrets().await;
    let result = evaluate(&engine, subject("alice")).await;
    assert_eq!(disposition(&result), MetadataCacheDisposition::Miss);
    assert_eq!(
        http.last_request()
            .expect("a new call")
            .headers
            .get("authorization")
            .expect("attached"),
        "Bearer second"
    );
    assert_eq!(http.call_count(), 2);
}

#[tokio::test]
async fn changing_provider_kind_updates_cache_rotation_guarantees() {
    for active in [true, false] {
        let secrets = SecretDir::new("alias");
        let policy = secrets.policy_from(CACHE_POLICY);
        let body = if active {
            r#"{"active":true}"#
        } else {
            r#"{"active":false}"#
        };
        let http = upstream("application/json", body);
        let engine = engine(&policy, &http).await;
        for _ in 0..2 {
            let result = evaluate(&engine, subject("alice")).await;
            assert_eq!(
                result.continue_processing, active,
                "the upstream result controls authorization"
            );
        }
        assert_eq!(
            http.call_count(),
            1,
            "a tracking provider permits cache reuse"
        );
        let aliased = policy.replace(
            &format!("local: {{ kind: file, base_dir: {} }}", secrets.0.display()),
            "local: { kind: aliased }",
        );
        let changed: praxis_policy_core::config::PolicyConfig =
            serde_yaml::from_str(&aliased).expect("replacement config");
        engine
            .reload_secrets(changed.secrets)
            .await
            .expect("provider downgrade");
        for calls in 2..=3 {
            let result = evaluate(&engine, subject("alice")).await;
            assert_eq!(result.continue_processing, active);
            if active {
                assert_eq!(
                    disposition(&result),
                    MetadataCacheDisposition::Disabled,
                    "an alias cannot identify a credential generation"
                );
            }
            assert_eq!(
                http.call_count(),
                calls,
                "a downgrade bypasses cached answers despite unchanged bytes"
            );
        }
        let restored: praxis_policy_core::config::PolicyConfig =
            serde_yaml::from_str(&policy).expect("restored config");
        engine
            .reload_secrets(restored.secrets)
            .await
            .expect("provider upgrade");
        let result = evaluate(&engine, subject("alice")).await;
        assert_eq!(result.continue_processing, active);
        if active {
            assert_eq!(
                disposition(&result),
                MetadataCacheDisposition::Miss,
                "an upgrade cannot revive the old generation's cache entries"
            );
        }
        let result = evaluate(&engine, subject("alice")).await;
        assert_eq!(result.continue_processing, active);
        if active {
            assert_eq!(disposition(&result), MetadataCacheDisposition::Hit);
        }
        assert_eq!(
            http.call_count(),
            4,
            "the new tracked generation may be cached"
        );
    }
}

#[tokio::test]
async fn a_refused_credential_drops_what_it_fetched() {
    let secrets = SecretDir::new("token");
    let http = Arc::new(
        FakeTransport::new().respond_with("/v1/accounts/", |request| {
            if request.url.contains("/mallory?") {
                return Ok(HttpResponse::new(401, Bytes::new()));
            }
            Ok(json_response(r#"{"active":true}"#))
        }),
    );
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;
    evaluate(&engine, subject("alice")).await;
    evaluate(&engine, subject("mallory")).await;
    evaluate(&engine, subject("alice")).await;
    assert_eq!(http.call_count(), 3, "alice's answer is fetched again");
}

#[tokio::test]
async fn an_oversized_refusal_still_drops_what_the_credential_fetched() {
    let secrets = SecretDir::new("token");
    let policy = secrets.policy_from(CACHE_POLICY).replace(
        "        method: GET",
        "        method: GET\n        max_response_bytes: 64",
    );
    for (status, calls) in [(200, 2), (401, 3)] {
        let http = Arc::new(
            FakeTransport::new().respond_with("/v1/accounts/", move |request| {
                if request.url.contains("/mallory?") {
                    let mut oversized = json_response(&format!("\"{}\"", "x".repeat(100)));
                    oversized.status = status;
                    return Ok(oversized);
                }
                Ok(json_response(r#"{"active":true}"#))
            }),
        );
        let engine = engine(&policy, &http).await;
        evaluate(&engine, subject("alice")).await;
        let refused = evaluate(&engine, subject("mallory")).await;
        assert_eq!(
            refused
                .violation
                .expect("a denial carries a violation")
                .code,
            "metadata.response_too_large"
        );
        evaluate(&engine, subject("alice")).await;
        assert_eq!(http.call_count(), calls, "after an oversized {status}");
    }
}

#[tokio::test]
async fn concurrent_identical_requests_make_one_call() {
    let secrets = SecretDir::new("token");
    let http = Arc::new(
        FakeTransport::new()
            .respond_with("/v1/accounts/", |_| Ok(json_response(r#"{"active":true}"#)))
            .with_latency(std::time::Duration::from_millis(50)),
    );
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;

    let (a, b, c) = tokio::join!(
        evaluate(&engine, subject("alice")),
        evaluate(&engine, subject("alice")),
        evaluate(&engine, subject("bob")),
    );
    for result in [a, b, c] {
        assert!(result.continue_processing, "{:?}", result.violation);
        assert_eq!(disposition(&result), MetadataCacheDisposition::Miss);
    }
    assert_eq!(http.call_count(), 2, "one call for each principal");
}

#[tokio::test]
async fn errors_are_not_cached() {
    let secrets = SecretDir::new("token");
    let calls = AtomicUsize::new(0);
    let http = Arc::new(
        FakeTransport::new().respond_with("/v1/accounts/", move |_| {
            if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                return Ok(HttpResponse::new(503, Bytes::new()));
            }
            Ok(json_response(r#"{"active":true}"#))
        }),
    );
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;
    assert!(
        !evaluate(&engine, subject("alice"))
            .await
            .continue_processing
    );
    assert!(
        evaluate(&engine, subject("alice"))
            .await
            .continue_processing
    );
}

#[tokio::test]
async fn an_unknown_partition_or_an_absent_block_bypasses_the_cache() {
    let secrets = SecretDir::new("token");
    let cached = secrets.policy_from(CACHE_POLICY);
    let unknown_tenant = cached.replace(
        "tenant:\n            invariant: true\n            reason: account identifiers are unique across tenants",
        "tenant: meta.scope",
    );
    let start = cached
        .find("      cache:")
        .expect("the example configures a cache");
    let end = cached.find("routes:").expect("the example has a route");
    let absent = format!(
        "{}\n{}",
        cached.get(..start).expect("prefix"),
        cached.get(end..).expect("suffix")
    );
    for policy in [unknown_tenant, absent] {
        assert_ne!(policy, cached);
        let http = upstream("application/json", r#"{"active":true}"#);
        let engine = engine(&policy, &http).await;
        for calls in 1..=2 {
            let result = evaluate(&engine, subject("alice")).await;
            assert!(result.continue_processing, "{:?}", result.violation);
            assert_eq!(disposition(&result), MetadataCacheDisposition::Disabled);
            assert_eq!(http.call_count(), calls);
        }
    }
}

#[tokio::test]
async fn a_secret_that_does_not_track_rotation_bypasses_the_cache() {
    let policy = CACHE_POLICY.replace(
        "local: { kind: file, base_dir: /etc/ppe/secrets }",
        "local: { kind: aliased }",
    );
    let http = upstream("application/json", r#"{"active":true}"#);
    let engine = engine(&policy, &http).await;
    for calls in 1..=2 {
        let result = evaluate(&engine, subject("alice")).await;
        assert_eq!(disposition(&result), MetadataCacheDisposition::Disabled);
        assert_eq!(http.call_count(), calls);
    }
}

#[tokio::test]
async fn a_key_that_misses_a_template_reference_stops_startup() {
    let secrets = SecretDir::new("hunter2");
    let error = load_error(
        &secrets
            .policy_from(CACHE_POLICY)
            .replace("key: [subject.id, meta.entity_name]", "key: [subject.id]"),
    )
    .await;
    assert!(error.contains("meta.entity_name"), "{error}");
    assert!(!error.contains("hunter2"), "{error}");
}

#[tokio::test]
async fn a_refusal_during_a_call_keeps_its_answer_out_of_the_cache() {
    let secrets = SecretDir::new("token");
    let http = Arc::new(GatedTransport::new(
        |request| request.url.contains("/alice?"),
        FakeTransport::new().respond_with("/v1/accounts/", |request| {
            if request.url.contains("/mallory?") {
                return Ok(HttpResponse::new(401, Bytes::new()));
            }
            Ok(json_response(r#"{"active":true}"#))
        }),
    ));
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;

    let in_flight = evaluate(&engine, subject("alice"));
    let refusal = async {
        http.arrived.notified().await;
        evaluate(&engine, subject("mallory")).await;
        http.release.notify_one();
    };
    let (answered, ()) = tokio::join!(in_flight, refusal);
    assert!(answered.continue_processing, "{:?}", answered.violation);

    let repeat = evaluate(&engine, subject("alice")).await;
    assert_eq!(
        disposition(&repeat),
        MetadataCacheDisposition::Miss,
        "an answer fetched across a refusal must not be kept"
    );
    assert_eq!(
        http.inner.call_count(),
        3,
        "alice's answer is fetched again"
    );
}

#[tokio::test]
async fn a_revalidation_that_loses_a_refusal_race_fetches_again() {
    let secrets = SecretDir::new("token");
    let alice = AtomicUsize::new(0);
    let inner = FakeTransport::new().respond_with("/v1/accounts/", move |request| {
        if request.url.contains("/mallory?") {
            return Ok(HttpResponse::new(401, Bytes::new()));
        }
        let mut response = json_response(r#"{"active":true}"#);
        match alice.fetch_add(1, Ordering::SeqCst) {
            0 => {
                response.headers.insert("etag", "\"v1\"".parse().unwrap());
                response
                    .headers
                    .insert("cache-control", "max-age=0".parse().unwrap());
            },
            1 => return Ok(HttpResponse::new(304, Bytes::new())),
            _ => {},
        }
        Ok(response)
    });
    let http = Arc::new(GatedTransport::new(
        |request| request.headers.contains_key("if-none-match"),
        inner,
    ));
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;
    evaluate(&engine, subject("alice")).await;

    let revalidation = evaluate(&engine, subject("alice"));
    let refusal = async {
        http.arrived.notified().await;
        evaluate(&engine, subject("mallory")).await;
        http.release.notify_one();
    };
    let (result, ()) = tokio::join!(revalidation, refusal);
    assert!(
        result.continue_processing,
        "a lost race fetches the answer again: {:?}",
        result.violation
    );
    assert_ne!(disposition(&result), MetadataCacheDisposition::Revalidated);
    assert_eq!(
        http.inner.call_count(),
        4,
        "alice, her 304, mallory, alice again"
    );
    let refetch = http.inner.last_request().expect("the refetch");
    assert!(
        !refetch.headers.contains_key("if-none-match"),
        "the refetch carries no validator"
    );
}

#[tokio::test]
async fn an_expired_token_keeps_what_its_credential_cached() {
    let secrets = SecretDir::new("client-secret");
    let policy = secrets.oauth_policy(
        "      cache:
        key: [subject.id]
        scope:
          principal: subject.id
          tenant: { invariant: true, reason: single tenant }
          credential: secret.oauth-client
",
    );
    let short_lived = r#"{"access_token":"t","token_type":"Bearer","expires_in":6}"#;
    let http = Arc::new(
        FakeTransport::new()
            .json("/token", 200, short_lived)
            .respond("/resource", 200, r#"{"active":true}"#, json_headers()),
    );
    let engine = engine(&policy, &http).await;
    fetch(&engine, subject("alice")).await;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    fetch(&engine, subject("bob")).await;
    fetch(&engine, subject("bob")).await;
    fetch(&engine, subject("alice")).await;

    let calls = |path: &str| {
        http.requests()
            .iter()
            .filter(|request| request.url.ends_with(path))
            .count()
    };
    assert_eq!(calls("/token"), 2, "the expired token was replaced");
    assert_eq!(
        calls("/resource"),
        2,
        "the refresh neither discards its own answer nor clears alice's"
    );
}

#[tokio::test]
async fn a_lost_revalidation_refetches_with_the_current_token() {
    let secrets = SecretDir::new("client-secret");
    let policy = secrets.oauth_policy(
        "      cache:
        key: [subject.id]
        scope:
          principal: subject.id
          tenant: { invariant: true, reason: single tenant }
          credential: secret.oauth-client
",
    );
    let first_served = AtomicBool::new(false);
    let inner = FakeTransport::new()
        .json("/token", 200, &oauth_token("first-token"))
        .json("/token", 200, &oauth_token("second-token"))
        .respond_with("/resource", move |request| {
            if request.headers.contains_key("if-none-match") {
                return Ok(HttpResponse::new(304, Bytes::new()));
            }
            let first = request
                .headers
                .get("authorization")
                .is_some_and(|value| value == "Bearer first-token");
            if first && first_served.swap(true, Ordering::SeqCst) {
                return Ok(HttpResponse::new(401, Bytes::new()));
            }
            let mut response = json_response(r#"{"active":true}"#);
            if first {
                response.headers.insert("etag", "\"v1\"".parse().unwrap());
                response
                    .headers
                    .insert("cache-control", "max-age=0".parse().unwrap());
            }
            Ok(response)
        });
    let http = Arc::new(GatedTransport::new(
        |request| request.headers.contains_key("if-none-match"),
        inner,
    ));
    let engine = engine(&policy, &http).await;
    fetch(&engine, subject("alice")).await;

    let revalidation = fetch(&engine, subject("alice"));
    let refusal = async {
        http.arrived.notified().await;
        fetch(&engine, subject("bob")).await;
        http.release.notify_one();
    };
    let (facts, ()) = tokio::join!(revalidation, refusal);
    assert_eq!(facts.value(), Some(&serde_json::json!({"active": true})));
    let refused_token_calls = http
        .inner
        .requests()
        .iter()
        .filter(|request| request.url.ends_with("/resource"))
        .filter(|request| !request.headers.contains_key("if-none-match"))
        .filter(|request| {
            request
                .headers
                .get("authorization")
                .is_some_and(|value| value == "Bearer first-token")
        })
        .count();
    assert_eq!(
        refused_token_calls, 2,
        "only alice's first fetch and bob's refused call carry the first token"
    );
}

/// A source that answered and refused has withdrawn the cached answer, so a
/// later 5xx cannot serve it stale.
#[tokio::test]
async fn a_definitive_refusal_drops_the_answer_a_later_outage_would_serve() {
    let policy = "
engine_settings: { dispatch: hooks }
plugins:
  - name: source
    kind: metadata/http
    hooks: [metadata.fetch]
    capabilities: [perform_http, read_subject]
    config:
      request: { method: GET, url: https://metadata.example/resource }
      cache:
        key: [subject.id]
        scope:
          principal: subject.id
          tenant: { invariant: true, reason: single tenant }
          credential: { invariant: true, reason: unauthenticated source }
        ttl_seconds: 60
        max_stale_seconds: 60
";
    let mut expiring = HeaderMap::new();
    expiring.insert("content-type", "application/json".parse().unwrap());
    expiring.insert("cache-control", "max-age=0".parse().unwrap());
    let http = Arc::new(
        FakeTransport::new()
            .respond("/resource", 200, r#"{"active":true}"#, expiring)
            .respond("/resource", 403, "{}", json_headers())
            .respond("/resource", 503, "{}", json_headers()),
    );
    let engine = engine(policy, &http).await;

    let cached = fetch(&engine, subject("alice")).await;
    assert_eq!(cached.value(), Some(&serde_json::json!({"active": true})));
    let refused = fetch(&engine, subject("alice")).await;
    assert_eq!(refused.value(), None, "a 403 is not served stale");
    let outage = fetch(&engine, subject("alice")).await;
    assert_eq!(
        outage.value(),
        None,
        "the answer the 403 withdrew is not served stale after it"
    );
    assert_eq!(http.call_count_for("/resource"), 3);
}

/// A 5xx whose body exceeds `max_response_bytes` is still an outage, so the
/// last good answer is served stale rather than withdrawn.
#[tokio::test]
async fn an_oversized_outage_still_serves_the_last_good_answer() {
    let policy = "
engine_settings: { dispatch: hooks }
plugins:
  - name: source
    kind: metadata/http
    hooks: [metadata.fetch]
    capabilities: [perform_http, read_subject]
    config:
      request: { method: GET, url: https://metadata.example/resource, max_response_bytes: 64 }
      cache:
        key: [subject.id]
        scope:
          principal: subject.id
          tenant: { invariant: true, reason: single tenant }
          credential: { invariant: true, reason: unauthenticated source }
        ttl_seconds: 60
        max_stale_seconds: 60
";
    let mut expiring = HeaderMap::new();
    expiring.insert("content-type", "application/json".parse().unwrap());
    expiring.insert("cache-control", "max-age=0".parse().unwrap());
    let outage_page = format!("\"{}\"", "x".repeat(100));
    let http = Arc::new(
        FakeTransport::new()
            .respond("/resource", 200, r#"{"active":true}"#, expiring)
            .respond("/resource", 503, &outage_page, json_headers())
            .respond("/resource", 503, &outage_page, json_headers()),
    );
    let engine = engine(policy, &http).await;

    let cached = fetch(&engine, subject("alice")).await;
    assert_eq!(cached.value(), Some(&serde_json::json!({"active": true})));
    for attempt in 1..=2 {
        let outage = fetch(&engine, subject("alice")).await;
        assert_eq!(
            outage.cache(),
            MetadataCacheDisposition::Stale,
            "an oversized 503 serves the retained answer (attempt {attempt})"
        );
        assert_eq!(
            outage.value(),
            Some(&serde_json::json!({"active": true})),
            "an oversized 503 does not withdraw the answer (attempt {attempt})"
        );
    }
}

/// An accepted 401 is still a refusal, so it drops the earlier answer too.
#[tokio::test]
async fn an_accepted_401_drops_the_answer_a_later_outage_would_serve() {
    let policy = "
engine_settings: { dispatch: hooks }
plugins:
  - name: source
    kind: metadata/http
    hooks: [metadata.fetch]
    capabilities: [perform_http, read_subject]
    config:
      request: { method: GET, url: https://metadata.example/resource }
      response: { accepted_statuses: [401] }
      cache:
        key: [subject.id]
        scope:
          principal: subject.id
          tenant: { invariant: true, reason: single tenant }
          credential: { invariant: true, reason: unauthenticated source }
        ttl_seconds: 60
        max_stale_seconds: 60
";
    let mut expiring = HeaderMap::new();
    expiring.insert("content-type", "application/json".parse().unwrap());
    expiring.insert("cache-control", "max-age=0".parse().unwrap());
    let http = Arc::new(
        FakeTransport::new()
            .respond("/resource", 200, r#"{"active":true}"#, expiring)
            .respond("/resource", 401, r#"{"active":false}"#, json_headers())
            .respond("/resource", 503, "{}", json_headers()),
    );
    let engine = engine(policy, &http).await;

    fetch(&engine, subject("alice")).await;
    let refused = fetch(&engine, subject("alice")).await;
    assert_eq!(refused.value(), Some(&serde_json::json!({"active": false})));
    let outage = fetch(&engine, subject("alice")).await;
    assert_eq!(
        outage.value(),
        None,
        "the answer the 401 withdrew is not served stale after it"
    );
}

#[tokio::test]
async fn a_refused_oauth_token_cannot_serve_its_stale_answer() {
    let secrets = SecretDir::new("client-secret");
    let policy = secrets.oauth_policy(
        "      cache:
        key: [subject.id]
        scope:
          principal: subject.id
          tenant: { invariant: true, reason: single tenant }
          credential: secret.oauth-client
        ttl_seconds: 60
        max_stale_seconds: 60
",
    );
    let mut expiring = HeaderMap::new();
    expiring.insert("content-type", "application/json".parse().unwrap());
    expiring.insert("cache-control", "max-age=0".parse().unwrap());
    let mut plain = HeaderMap::new();
    plain.insert("content-type", "application/json".parse().unwrap());
    let http = Arc::new(
        FakeTransport::new()
            .json("/token", 200, &oauth_token("first-token"))
            .json("/token", 200, &oauth_token("second-token"))
            .respond("/resource", 200, r#"{"active":true}"#, expiring.clone())
            .respond("/resource", 401, "{}", plain.clone())
            .respond("/resource", 503, "{}", plain.clone())
            .respond("/resource", 200, r#"{"active":true}"#, expiring)
            .respond("/resource", 503, "{}", plain),
    );
    let engine = engine(&policy, &http).await;

    let cached = fetch(&engine, subject("alice")).await;
    assert_eq!(cached.value(), Some(&serde_json::json!({"active": true})));
    let refused = fetch(&engine, subject("alice")).await;
    assert_eq!(
        refused.value(),
        None,
        "a refused token's answer cannot be served stale"
    );
    assert_eq!(refused.error_code(), Some("metadata.upstream_error"));
    assert_eq!(http.call_count_for("/token"), 2, "one token refresh");

    fetch(&engine, subject("bob")).await;
    let stale = fetch(&engine, subject("bob")).await;
    assert_eq!(
        stale.cache(),
        MetadataCacheDisposition::Stale,
        "an unrefused token's answer is still served stale"
    );
    assert_eq!(stale.value(), Some(&serde_json::json!({"active": true})));
}

#[tokio::test]
async fn an_oversized_401_after_a_refresh_retires_the_refreshed_token() {
    let secrets = SecretDir::new("client-secret");
    let http = Arc::new(
        FakeTransport::new()
            .json("/token", 200, &oauth_token("first-token"))
            .json("/token", 200, &oauth_token("second-token"))
            .json("/token", 200, &oauth_token("third-token"))
            .respond("/resource", 401, "{}", HeaderMap::new())
            .fail(
                "/resource",
                HttpTransportError::UnauthorizedResponseTooLarge {
                    actual: 2,
                    limit: 1,
                },
            )
            .respond("/resource", 200, r#"{"active":true}"#, json_headers()),
    );
    let engine = engine(&secrets.oauth_policy(""), &http).await;

    let refused = fetch(&engine, subject("alice")).await;
    assert_eq!(refused.error_code(), Some("metadata.auth_failed"));
    assert_eq!(
        http.call_count_for("/resource"),
        2,
        "an oversized 401 is not retried"
    );

    let recovered = fetch(&engine, subject("alice")).await;
    assert_eq!(
        recovered.value(),
        Some(&serde_json::json!({"active": true}))
    );
    assert_eq!(
        http.call_count_for("/token"),
        3,
        "the refused refreshed token is not reused"
    );
}

// -----------------------------------------------------------------------------
// RFC 6749 Section 3.3
// -----------------------------------------------------------------------------
/// [RFC 6749 Section 3.3]: an omitted scope is not sent as an empty one.
///
/// [RFC 6749 Section 3.3]: https://datatracker.ietf.org/doc/html/rfc6749#section-3.3
#[tokio::test]
async fn the_token_request_carries_scope_only_when_configured() {
    for (scopes, expected) in [
        (
            "        scopes: [metadata.read]\n",
            Some("scope=metadata.read"),
        ),
        ("", None),
    ] {
        let secrets = SecretDir::new("client-secret");
        let policy = secrets
            .oauth_policy("")
            .replace("        scopes: [metadata.read]\n", scopes);
        let http = Arc::new(
            FakeTransport::new()
                .json("/token", 200, &oauth_token("t"))
                .respond("/resource", 200, r#"{"active":true}"#, json_headers()),
        );
        let engine = engine(&policy, &http).await;
        fetch(&engine, subject("alice")).await;

        let token_request = http
            .requests()
            .into_iter()
            .find(|request| request.url.ends_with("/token"))
            .expect("a token request");
        let body = String::from_utf8(token_request.body.to_vec()).expect("form body");
        assert!(body.contains("grant_type=client_credentials"), "{body}");
        match expected {
            Some(scope) => assert!(body.contains(scope), "{body}"),
            None => assert!(!body.contains("scope"), "{body}"),
        }
    }
}

// -----------------------------------------------------------------------------
// RFC 6749 Section 5.1
// -----------------------------------------------------------------------------
/// [RFC 6749 Section 5.1]: `token_type` is required and case-insensitive.
///
/// [RFC 6749 Section 5.1]: https://datatracker.ietf.org/doc/html/rfc6749#section-5.1
#[tokio::test]
async fn only_a_bearer_token_reaches_the_source() {
    for (token, calls) in [
        (
            r#"{"access_token":"t","token_type":"bearer","expires_in":300}"#,
            1,
        ),
        (
            r#"{"access_token":"t","token_type":"mac","expires_in":300}"#,
            0,
        ),
        (r#"{"access_token":"t","expires_in":300}"#, 0),
    ] {
        let secrets = SecretDir::new("client-secret");
        let http = Arc::new(FakeTransport::new().json("/token", 200, token).respond(
            "/resource",
            200,
            r#"{"active":true}"#,
            json_headers(),
        ));
        let engine = engine(&secrets.oauth_policy(""), &http).await;

        let facts = fetch(&engine, subject("alice")).await;
        let expected = (calls == 0).then_some("metadata.auth_failed");
        assert_eq!(facts.error_code(), expected, "{token}");
        assert_eq!(http.call_count_for("/resource"), calls, "{token}");
    }
}

#[tokio::test]
async fn followers_outlive_a_leader_that_ran_out_of_time_with_one_call() {
    let secrets = SecretDir::new("token");
    let http = Arc::new(
        FakeTransport::new()
            .respond_with("/v1/accounts/", |_| Ok(json_response(r#"{"active":true}"#)))
            .with_latency(Duration::from_millis(100)),
    );
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;

    let leader = evaluate(
        &engine,
        subject("alice").with_invocation_deadline(Duration::from_millis(30)),
    );
    let follower = || async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        evaluate(
            &engine,
            subject("alice").with_invocation_deadline(Duration::from_secs(5)),
        )
        .await
    };
    let (leader, first, second) = tokio::join!(leader, follower(), follower());
    assert_eq!(
        leader.violation.expect("the leader ran out of time").code,
        "metadata.timeout"
    );
    for follower in [&first, &second] {
        assert!(
            follower.continue_processing,
            "a follower had time left: {:?}",
            follower.violation
        );
        assert_eq!(disposition(follower), MetadataCacheDisposition::Miss);
    }
    let retries = http
        .requests()
        .iter()
        .filter(|request| request.timeout > Duration::from_millis(100))
        .count();
    assert_eq!(retries, 1, "the followers share one call");
}

#[tokio::test]
async fn followers_outlive_a_dropped_leader_with_one_call() {
    let secrets = SecretDir::new("token");
    let http = Arc::new(
        FakeTransport::new()
            .respond_with("/v1/accounts/", |_| Ok(json_response(r#"{"active":true}"#)))
            .with_latency(Duration::from_millis(100)),
    );
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;

    let leader = tokio::time::timeout(
        Duration::from_millis(30),
        evaluate(
            &engine,
            subject("alice").with_invocation_deadline(Duration::from_secs(5)),
        ),
    );
    let follower = || async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        evaluate(
            &engine,
            subject("alice").with_invocation_deadline(Duration::from_secs(5)),
        )
        .await
    };
    let (leader, first, second) = tokio::join!(leader, follower(), follower());
    assert!(leader.is_err(), "the leader's caller dropped it mid-call");
    for follower in [&first, &second] {
        assert!(
            follower.continue_processing,
            "a follower outlived its dropped leader: {:?}",
            follower.violation
        );
        assert_eq!(disposition(follower), MetadataCacheDisposition::Miss);
    }
    assert_eq!(
        http.call_count(),
        2,
        "the dropped call and one retry the followers share"
    );
}

#[tokio::test]
async fn a_follower_waits_only_for_its_own_remaining_time() {
    let secrets = SecretDir::new("token");
    let http = Arc::new(
        FakeTransport::new()
            .respond_with("/v1/accounts/", |_| Ok(json_response(r#"{"active":true}"#)))
            .with_latency(Duration::from_millis(200)),
    );
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;

    let leader = evaluate(&engine, subject("alice"));
    let follower = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        evaluate(
            &engine,
            subject("alice").with_invocation_deadline(Duration::from_millis(30)),
        )
        .await
    };
    let (leader, follower) = tokio::join!(leader, follower);
    assert_eq!(
        follower
            .violation
            .expect("the follower ran out of time")
            .code,
        "metadata.timeout"
    );
    assert!(
        leader.continue_processing,
        "the leader is unaffected: {:?}",
        leader.violation
    );
    assert_eq!(http.call_count(), 1);
}

#[tokio::test]
async fn a_post_that_may_have_been_delivered_is_not_made_again() {
    let secrets = SecretDir::new("token");
    let policy = secrets
        .policy_from(CACHE_POLICY)
        .replace("method: GET", "method: POST");
    let http = Arc::new(
        FakeTransport::new()
            .respond_with("/v1/accounts/", |_| Ok(json_response(r#"{"active":true}"#)))
            .with_latency(Duration::from_millis(100)),
    );
    let engine = engine(&policy, &http).await;

    let leader = evaluate(
        &engine,
        subject("alice").with_invocation_deadline(Duration::from_millis(30)),
    );
    let follower = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        evaluate(
            &engine,
            subject("alice").with_invocation_deadline(Duration::from_secs(5)),
        )
        .await
    };
    let (_, follower) = tokio::join!(leader, follower);
    assert_eq!(
        follower.violation.expect("it shares the outcome").code,
        "metadata.timeout"
    );
    assert_eq!(http.call_count(), 1, "the POST is not repeated");
}

#[tokio::test]
async fn a_timeout_of_the_source_itself_is_shared_and_not_repeated() {
    let secrets = SecretDir::new("token");
    let http = Arc::new(
        FakeTransport::new()
            .fail("/v1/accounts/", HttpTransportError::Timeout)
            .with_latency(Duration::from_millis(50)),
    );
    let engine = engine(&secrets.policy_from(CACHE_POLICY), &http).await;

    let leader = evaluate(&engine, subject("alice"));
    let follower = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        evaluate(&engine, subject("alice")).await
    };
    let (leader, follower) = tokio::join!(leader, follower);
    for result in [leader, follower] {
        assert_eq!(
            result.violation.expect("the source timed out").code,
            "metadata.timeout"
        );
    }
    assert_eq!(http.call_count(), 3, "only the leader's attempts");
}

#[tokio::test]
async fn an_etag_counts_against_the_cache_byte_limit() {
    let secrets = SecretDir::new("token");
    let policy = secrets
        .policy_from(CACHE_POLICY)
        .replace("max_bytes: 67108864", "max_bytes: 4096");
    for (length, kept) in [
        (8, MetadataCacheDisposition::Hit),
        (8192, MetadataCacheDisposition::Oversize),
    ] {
        let etag = format!("\"{}\"", "e".repeat(length));
        let http = Arc::new(
            FakeTransport::new().respond_with("/v1/accounts/", move |_| {
                let mut response = json_response(r#"{"active":true}"#);
                response.headers.insert("etag", etag.parse().unwrap());
                Ok(response)
            }),
        );
        let engine = engine(&policy, &http).await;
        evaluate(&engine, subject("alice")).await;
        let repeat = evaluate(&engine, subject("alice")).await;
        assert_eq!(
            disposition(&repeat),
            kept,
            "a {length}-byte ETag under a 4 KiB limit"
        );
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Holds the first call that `gated` selects until `release`.
#[derive(Debug)]
struct GatedTransport {
    arrived: Notify,
    gated: fn(&HttpRequest) -> bool,
    held: AtomicBool,
    inner: FakeTransport,
    release: Notify,
}

impl GatedTransport {
    fn new(gated: fn(&HttpRequest) -> bool, inner: FakeTransport) -> Self {
        Self {
            arrived: Notify::new(),
            gated,
            held: AtomicBool::new(false),
            inner,
            release: Notify::new(),
        }
    }
}

#[async_trait]
impl HttpTransport for GatedTransport {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
        if (self.gated)(&req) && !self.held.swap(true, Ordering::SeqCst) {
            self.arrived.notify_one();
            self.release.notified().await;
        }
        self.inner.execute(req).await
    }
}

async fn fetch(engine: &PolicyEngine, extensions: Extensions) -> AcquiredFacts {
    let (result, _background) = engine
        .invoke_named::<MetadataFetchHook>(
            "metadata.fetch",
            MetadataFetchRequest::new(),
            extensions,
            None,
        )
        .await;
    MetadataFetchRequest::from_pipeline_result(&result)
        .and_then(MetadataFetchRequest::facts)
        .expect("metadata facts")
        .clone()
}

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

/// A file secret provider holding the documented source's token.
struct SecretDir(PathBuf);

impl SecretDir {
    fn new(token: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ppe-metadata-http-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let secrets = Self(dir);
        secrets.write(token);
        secrets
    }

    /// An OAuth 2.0 source over `/resource`, with `extra` appended to its config.
    fn oauth_policy(&self, extra: &str) -> String {
        format!(
            r#"
engine_settings: {{ dispatch: hooks }}
secrets:
  providers:
    local: {{ kind: file, base_dir: {} }}
  values:
    oauth-client: {{ provider: local, ref: account-api.token }}
plugins:
  - name: account_status
    kind: metadata/http
    hooks: [metadata.fetch]
    capabilities: [perform_http, read_subject, "read_secret:oauth-client"]
    config:
      request: {{ method: GET, url: https://metadata.example/resource }}
      auth:
        kind: oauth2_client_credentials
        token_endpoint: https://idp.example/token
        client_id: metadata-client
        client_secret: oauth-client
        scopes: [metadata.read]
{extra}"#,
            self.0.display()
        )
    }

    fn policy(&self) -> String {
        self.policy_from(AUTH_POLICY)
    }

    fn policy_from(&self, document: &str) -> String {
        document.replace("/etc/ppe/secrets", &self.0.display().to_string())
    }

    fn write(&self, token: &str) {
        self.write_named("account-api.token", token);
    }

    fn write_named(&self, name: &str, value: &str) {
        std::fs::write(self.0.join(name), value).expect("write the secret");
    }
}

impl Drop for SecretDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Resolver(PluginConfig);

impl Plugin for Resolver {
    fn config(&self) -> &PluginConfig {
        &self.0
    }
}

impl HookHandler<IdentityHook> for Resolver {
    async fn handle(
        &self,
        payload: &IdentityPayload,
        _extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> PluginResult<IdentityPayload> {
        let mut payload = payload.clone();
        payload.subject = Some(SubjectExtension {
            id: Some("alice".to_owned()),
            ..SubjectExtension::default()
        });
        PluginResult::modify_payload(payload)
    }
}

struct ResolverFactory;

impl PluginFactory for ResolverFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(Resolver(config.clone()));
        let handler = Arc::new(TypedHandlerAdapter::<IdentityHook, _>::new(Arc::clone(
            &plugin,
        )));
        Ok(PluginInstance {
            plugin,
            handlers: vec![(HOOK_IDENTITY_RESOLVE, handler)],
        })
    }
}

fn upstream(content_type: &'static str, body: &'static str) -> Arc<FakeTransport> {
    Arc::new(
        FakeTransport::new().respond_with("/v1/accounts/", move |_| {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", content_type.parse().unwrap());
            Ok(HttpResponse::new(200, Bytes::from_static(body.as_bytes())).with_headers(headers))
        }),
    )
}

async fn engine<T: HttpTransport + 'static>(policy: &str, http: &Arc<T>) -> Arc<PolicyEngine> {
    try_engine(policy, http).await.expect("policy loads")
}

async fn load_error(policy: &str) -> String {
    let http = upstream("application/json", "null");
    try_engine(policy, &http)
        .await
        .err()
        .expect("the engine must not start")
}

async fn try_engine<T: HttpTransport + 'static>(
    policy: &str,
    http: &Arc<T>,
) -> Result<Arc<PolicyEngine>, String> {
    try_engine_with_observer(policy, http, None).await
}

async fn try_engine_with_observer<T: HttpTransport + 'static>(
    policy: &str,
    http: &Arc<T>,
    observer: Option<Arc<dyn CalloutObserver>>,
) -> Result<Arc<PolicyEngine>, String> {
    let engine = Arc::new(PolicyEngine::default());
    let mut providers = SecretProviderRegistry::with_builtin_backends();
    providers.register(Box::new(AliasedFactory));
    assert!(
        engine.set_secret_providers(providers),
        "no providers are installed yet"
    );
    engine.register_factory(KIND, Box::new(MetadataHttpFactory));
    engine.register_factory("test/identity", Box::new(ResolverFactory));
    register_apl(&engine, AplOptions::in_process());
    if let Some(observer) = observer {
        assert!(
            engine.set_callout_observer(observer),
            "the callout observer is installed before config load"
        );
    }
    let transport: Arc<dyn HttpTransport> = http.clone();
    assert!(
        engine.set_http_transport(transport),
        "no transport is installed yet"
    );
    engine
        .load_config_yaml(policy)
        .map_err(|error| error.to_string())?;
    engine
        .initialize()
        .await
        .map_err(|error| error.to_string())?;
    Ok(engine)
}

#[cfg(feature = "valkey")]
fn shared_store_policy(secrets: &SecretDir, endpoint: &str, namespace: &str) -> String {
    let tls = endpoint.starts_with("rediss://");
    let endpoint = serde_yaml::to_string(endpoint)
        .expect("endpoint string")
        .trim()
        .to_owned();
    secrets
        .policy_from(SHARED_CACHE_POLICY)
        .replace(
            "endpoint: rediss://valkey.internal:6379",
            &format!("endpoint: {endpoint}"),
        )
        .replace("tls: true", &format!("tls: {tls}"))
        .replace(
            "key_prefix: metadata:v1",
            &format!("key_prefix: {namespace}"),
        )
}

async fn evaluate(engine: &Arc<PolicyEngine>, extensions: Extensions) -> PipelineResult {
    let (result, _background) = engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(), extensions, None)
        .await;
    result
}

fn payload() -> MessagePayload {
    MessagePayload {
        message: Message {
            schema_version: "1.0".to_owned(),
            role: Role::User,
            content: vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: "call-1".to_owned(),
                    name: "check_account".to_owned(),
                    arguments: HashMap::new(),
                    namespace: None,
                },
            }],
            channel: None,
        },
    }
}

fn extensions() -> Extensions {
    Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("tool".to_owned()),
            entity_name: Some("check_account".to_owned()),
            ..MetaExtension::default()
        })),
        ..Extensions::default()
    }
}

/// A provider whose value names a credential held elsewhere.
struct Aliased;

#[async_trait]
impl SecretProvider for Aliased {
    async fn get_secret(&self, _reference: &str) -> Result<Zeroizing<String>, SecretError> {
        Ok(Zeroizing::new("alias".to_owned()))
    }

    fn tracks_rotation(&self) -> bool {
        false
    }
}

struct AliasedFactory;

impl SecretProviderFactory for AliasedFactory {
    fn kind(&self) -> &'static str {
        "aliased"
    }

    fn build(
        &self,
        _config: &SecretProviderConfig,
    ) -> Result<Arc<dyn SecretProvider>, SecretError> {
        Ok(Arc::new(Aliased))
    }
}

fn json_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", "application/json".parse().unwrap());
    headers
}

fn oauth_token(token: &str) -> String {
    format!(r#"{{"access_token":"{token}","token_type":"Bearer","expires_in":300}}"#)
}

fn json_response(body: &str) -> HttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", "application/json".parse().unwrap());
    HttpResponse::new(200, Bytes::copy_from_slice(body.as_bytes())).with_headers(headers)
}

fn subject(id: &str) -> Extensions {
    Extensions {
        security: Some(Arc::new(SecurityExtension {
            subject: Some(SubjectExtension {
                id: Some(id.to_owned()),
                ..SubjectExtension::default()
            }),
            ..SecurityExtension::default()
        })),
        ..extensions()
    }
}

fn disposition(result: &PipelineResult) -> MetadataCacheDisposition {
    result
        .modified_extensions
        .as_ref()
        .and_then(|extensions| extensions.metadata.as_deref())
        .and_then(|metadata| metadata.get("account_status"))
        .expect("the source published a record")
        .cache()
}
