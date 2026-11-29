// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test fixtures"
)]

use std::collections::HashMap;
use std::sync::Arc;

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
use praxis_policy_core::http::{HeaderMap, HttpResponse, HttpTransport};
use praxis_policy_core::http_testing::FakeTransport;
use praxis_policy_core::identity::{
    HOOK_IDENTITY_RESOLVE, IdentityHook, IdentityPayload, TokenSource,
};
use praxis_policy_core::plugin::{Plugin, PluginConfig};

const POLICY: &str = include_str!("../../../../docs/content/apl/metadata-http.example.yaml");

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

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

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
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(KIND, Box::new(MetadataHttpFactory));
    engine.register_factory("test/identity", Box::new(ResolverFactory));
    register_apl(&engine, AplOptions::in_process());
    let transport: Arc<dyn HttpTransport> = http.clone();
    assert!(
        engine.set_http_transport(transport),
        "no transport is installed yet"
    );
    engine.load_config_yaml(policy).expect("policy loads");
    engine.initialize().await.expect("engine initializes");
    engine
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
