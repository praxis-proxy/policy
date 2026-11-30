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
use std::sync::atomic::{AtomicUsize, Ordering};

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
    Extensions, MetaExtension, MetadataOutcome, SubjectExtension,
};
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::{HookHandler, PluginResult, TypedHandlerAdapter};
use praxis_policy_core::http::{HeaderMap, HttpResponse, HttpTransport, HttpTransportError};
use praxis_policy_core::http_testing::FakeTransport;
use praxis_policy_core::identity::{
    HOOK_IDENTITY_RESOLVE, IdentityHook, IdentityPayload, TokenSource,
};
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use praxis_policy_core::secrets::SecretProviderRegistry;

const POLICY: &str = include_str!("../../../../docs/content/apl/metadata-http.example.yaml");

const AUTH_POLICY: &str =
    include_str!("../../../../docs/content/apl/metadata-http-auth.example.yaml");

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

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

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

    fn policy(&self) -> String {
        AUTH_POLICY.replace("/etc/ppe/secrets", &self.0.display().to_string())
    }

    fn write(&self, token: &str) {
        std::fs::write(self.0.join("account-api.token"), token).expect("write the secret");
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

async fn engine(policy: &str, http: &Arc<FakeTransport>) -> Arc<PolicyEngine> {
    try_engine(policy, http).await.expect("policy loads")
}

async fn load_error(policy: &str) -> String {
    let http = upstream("application/json", "null");
    try_engine(policy, &http)
        .await
        .err()
        .expect("the engine must not start")
}

async fn try_engine(policy: &str, http: &Arc<FakeTransport>) -> Result<Arc<PolicyEngine>, String> {
    let engine = Arc::new(PolicyEngine::default());
    assert!(
        engine.set_secret_providers(SecretProviderRegistry::with_builtin_backends()),
        "no providers are installed yet"
    );
    engine.register_factory(KIND, Box::new(MetadataHttpFactory));
    engine.register_factory("test/identity", Box::new(ResolverFactory));
    register_apl(&engine, AplOptions::in_process());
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
