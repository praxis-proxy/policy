// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "integration test fixtures"
)]

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use praxis_policy_apl_core::route::StructuredInput;
use praxis_policy_apl_core::step::{PdpCall, PdpDecision, PdpDialect, PdpError, PdpResolver};
use praxis_policy_apl_core::{AttributeBag, Decision};
use praxis_policy_apl_runtime::{AplOptions, register_apl};
use praxis_policy_core::cmf::constants::{ENTITY_HTTP, ENTITY_NAME_GLOBAL};
use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{CmfHook, ContentPart, Message, MessagePayload, ToolCall};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::delegation::{DelegationPayload, HOOK_TOKEN_DELEGATE, TokenDelegateHook};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::{PluginError, PluginViolation};
use praxis_policy_core::extensions::raw_credentials::RawDelegatedToken;
use praxis_policy_core::extensions::{
    AcquiredFacts, CandidateConstraintExtension, CredentialConstraintExtension, Extensions,
    HttpExtension, MetaExtension, MetadataCacheDisposition, ResolvedSession, SecurityExtension,
    SessionSource, SubjectExtension,
};
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::{HookHandler, PluginResult, TypedHandlerAdapter};
use praxis_policy_core::host::HostServices as _;
use praxis_policy_core::http::{HttpRequest, HttpResponse, HttpTransport, HttpTransportError};
use praxis_policy_core::http_hook::{HOOK_HTTP_REQUEST, HttpHook, HttpPayload};
use praxis_policy_core::http_retry::RetryPolicy;
use praxis_policy_core::metadata::{MetadataFetchHook, MetadataFetchRequest};
use praxis_policy_core::metadata_callout::MetadataCalloutErrorCode;
use praxis_policy_core::plugin::{Plugin, PluginConfig};

#[derive(Clone, Copy)]
enum SourceResult {
    Success,
    Structured,
    Error,
    ReservedError,
    Hang,
    NoRecord,
    Deny,
    Panic,
    Http,
}

struct Source {
    config: PluginConfig,
    result: SourceResult,
}

impl Plugin for Source {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

impl HookHandler<MetadataFetchHook> for Source {
    async fn handle(
        &self,
        request: &MetadataFetchRequest,
        extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> PluginResult<MetadataFetchRequest> {
        let facts = match self.result {
            SourceResult::NoRecord => return PluginResult::allow(),
            SourceResult::Deny => {
                return PluginResult::deny(PluginViolation::new(
                    "account.refused",
                    "account source refused the lookup",
                ));
            },
            SourceResult::Panic => panic!("metadata source panicked"),
            SourceResult::Http => {
                let response = extensions
                    .http_request(
                        HttpRequest::get("https://metadata.example/account")
                            .timeout(Duration::from_secs(60))
                            .connect_timeout(Duration::from_secs(50)),
                        RetryPolicy::none(),
                    )
                    .await
                    .expect("test metadata callout should succeed");
                AcquiredFacts::success(
                    serde_json::json!({"status": response.status}),
                    Utc::now(),
                    MetadataCacheDisposition::Disabled,
                )
            },
            SourceResult::Success => AcquiredFacts::success(
                serde_json::json!({"active": true}),
                Utc::now(),
                MetadataCacheDisposition::Disabled,
            ),
            SourceResult::Structured => AcquiredFacts::success(
                serde_json::json!({
                    "active": true,
                    "profile": {
                        "details": {"tier": "gold"},
                        "roles": ["admin", "reader"]
                    }
                }),
                Utc::now(),
                MetadataCacheDisposition::Disabled,
            ),
            SourceResult::Error => AcquiredFacts::error(
                MetadataCalloutErrorCode::UpstreamError,
                MetadataCacheDisposition::Disabled,
            ),
            SourceResult::ReservedError => AcquiredFacts::error(
                "elicitation.store_unavailable",
                MetadataCacheDisposition::Disabled,
            ),
            SourceResult::Hang => {
                tokio::time::sleep(Duration::from_secs(60)).await;
                AcquiredFacts::success(
                    serde_json::json!({"active": true}),
                    Utc::now(),
                    MetadataCacheDisposition::Disabled,
                )
            },
        };
        PluginResult::modify_payload(request.clone().with_facts(facts))
    }
}

impl HookHandler<CmfHook> for Source {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        PluginResult::allow()
    }
}

struct SourceFactory(SourceResult);

#[derive(Debug, Default)]
struct DeadlineTransport {
    request: std::sync::Mutex<Option<HttpRequest>>,
}

#[async_trait]
impl HttpTransport for DeadlineTransport {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
        *self
            .request
            .lock()
            .expect("request lock should not be poisoned") = Some(request);
        Ok(HttpResponse::new(200, Default::default()))
    }
}

impl PluginFactory for SourceFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let source = Arc::new(Source {
            config: config.clone(),
            result: self.0,
        });
        Ok(PluginInstance {
            plugin: source.clone(),
            handlers: vec![(
                "metadata.fetch",
                Arc::new(TypedHandlerAdapter::<MetadataFetchHook, _>::new(source)),
            )],
        })
    }
}

struct CountingDualSourceFactory {
    creates: Arc<AtomicUsize>,
}

impl PluginFactory for CountingDualSourceFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        self.creates.fetch_add(1, Ordering::SeqCst);
        let source = Arc::new(Source {
            config: config.clone(),
            result: SourceResult::Success,
        });
        Ok(PluginInstance {
            plugin: source.clone(),
            handlers: vec![
                (
                    "metadata.fetch",
                    Arc::new(TypedHandlerAdapter::<MetadataFetchHook, _>::new(
                        source.clone(),
                    )),
                ),
                (
                    "cmf.tool_pre_invoke",
                    Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(source)),
                ),
            ],
        })
    }
}

struct NoHandlerFactory;

impl PluginFactory for NoHandlerFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        Ok(PluginInstance {
            plugin: Arc::new(Source {
                config: config.clone(),
                result: SourceResult::Success,
            }),
            handlers: Vec::new(),
        })
    }
}

/// Build a request whose flag controls the conditional-fetch scenarios.
fn payload(fetch: bool) -> MessagePayload {
    MessagePayload {
        message: Message {
            schema_version: "1.0".to_owned(),
            role: Role::User,
            content: vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: "call-1".to_owned(),
                    name: "check_account".to_owned(),
                    arguments: HashMap::from([("fetch".to_owned(), serde_json::json!(fetch))]),
                    namespace: None,
                },
            }],
            channel: None,
        },
    }
}

/// Build the request extension view shared by the end-to-end scenarios.
fn extensions() -> Extensions {
    let meta = MetaExtension {
        entity_type: Some("tool".to_owned()),
        entity_name: Some("check_account".to_owned()),
        ..MetaExtension::default()
    };
    Extensions {
        meta: Some(Arc::new(meta)),
        ..Extensions::default()
    }
}

fn extensions_with_headers(request: &[(&str, &str)], response: &[(&str, &str)]) -> Extensions {
    let mut extensions = extensions();
    extensions.http = Some(Arc::new(HttpExtension {
        request_headers: request
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
        response_headers: response
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
        ..HttpExtension::default()
    }));
    extensions
}

/// Load an engine with one controlled metadata source and the supplied policy.
async fn engine(yaml: &str, result: SourceResult) -> Arc<PolicyEngine> {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory("test-source", Box::new(SourceFactory(result)));
    register_apl(&engine, AplOptions::in_process());
    engine.load_config_yaml(yaml).expect("configuration loads");
    engine.initialize().await.expect("engine initializes");
    engine
}

struct MetadataPdp;

#[async_trait]
impl PdpResolver for MetadataPdp {
    fn dialect(&self) -> PdpDialect {
        PdpDialect::Custom("metadata-check".to_owned())
    }

    async fn evaluate(&self, _call: &PdpCall, bag: &AttributeBag) -> Result<PdpDecision, PdpError> {
        let _flat_metadata_is_present = bag.get_bool("metadata.account.active") == Some(true);
        let decision = Decision::Deny {
            reason: Some("structured PDP path was not used".to_owned()),
            rule_source: "metadata-check".to_owned(),
        };
        Ok(PdpDecision {
            cacheable: true,
            decision,
            diagnostics: Vec::new(),
        })
    }

    async fn evaluate_structured(
        &self,
        _call: &PdpCall,
        bag: &AttributeBag,
        structured: &StructuredInput,
    ) -> Result<PdpDecision, PdpError> {
        let projected = structured
            .metadata()
            .and_then(|metadata| metadata.pointer("/account/active"))
            .and_then(serde_json::Value::as_bool);
        if bag.get_bool("metadata.account.active") == Some(true) && projected == Some(true) {
            Ok(PdpDecision {
                cacheable: true,
                decision: Decision::Allow,
                diagnostics: Vec::new(),
            })
        } else {
            Ok(PdpDecision {
                cacheable: true,
                decision: Decision::Deny {
                    reason: Some("structured fetched metadata missing".to_owned()),
                    rule_source: "metadata-check".to_owned(),
                },
                diagnostics: Vec::new(),
            })
        }
    }
}

#[tokio::test]
/// Fetched facts are available to the immediately following APL predicate.
async fn fetched_facts_are_visible_to_the_next_predicate() {
    let engine = engine(
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
routes:
  - tool: check_account
    authorization:
      pre_invocation:
        - "fetch(account)"
        - "require(metadata.account.active)"
"#,
        SourceResult::Success,
    )
    .await;
    let (result, _) = engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(true), extensions(), None)
        .await;
    assert!(
        result.continue_processing,
        "fetched active fact should allow"
    );
    assert!(
        result
            .modified_extensions
            .as_ref()
            .and_then(|extensions| extensions.metadata.as_deref())
            .and_then(|metadata| metadata.get("account"))
            .is_some(),
        "successful fetch should publish its record"
    );
}

#[tokio::test]
/// Fetched facts are included in the immediately following PDP input.
async fn fetched_facts_are_visible_to_the_next_pdp() {
    let yaml = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
routes:
  - tool: check_account
    authorization:
      pre_invocation:
        - "fetch(account)"
        - pdp(metadata-check): {}
"#;
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(
        "test-source",
        Box::new(SourceFactory(SourceResult::Success)),
    );
    let mut options = AplOptions::in_process();
    options.pdps.push(Arc::new(MetadataPdp));
    register_apl(&engine, options);
    engine.load_config_yaml(yaml).expect("configuration loads");
    engine.initialize().await.expect("engine initializes");

    let (result, _) = engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(true), extensions(), None)
        .await;
    assert!(
        result.continue_processing,
        "PDP should see the freshly fetched account record"
    );
}

#[tokio::test]
async fn metadata_assertions_require_a_reachable_prior_fetch() {
    let engine = Arc::new(PolicyEngine::default());
    register_apl(&engine, AplOptions::in_process());
    let error = engine
        .load_config_yaml(
            "
engine_settings:
  dispatch: policy
routes:
  - tool: check_account
    assertions:
      request:
        headers:
          - name: x-account-active
            from: metadata.account.active
    authorization:
      pre_invocation: [allow]
",
        )
        .expect_err("an assertion cannot read a source the route never fetches");
    assert!(error.to_string().contains("fetch(account)"), "{error}");
}

#[tokio::test]
async fn metadata_assertions_accept_a_conditional_prior_fetch() {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(
        "test-source",
        Box::new(SourceFactory(SourceResult::Success)),
    );
    register_apl(&engine, AplOptions::in_process());
    engine
        .load_config_yaml(
            "
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
routes:
  - tool: check_account
    assertions:
      request:
        headers:
          - name: x-account-active
            from: metadata.account.active
            on_missing: omit
    authorization:
      pre_invocation:
        - when: args.fetch
          do: fetch(account)
",
        )
        .expect("conditional absence is handled by on_missing");
}

#[tokio::test]
async fn metadata_assertions_render_nested_values_in_both_directions() {
    let engine = engine(
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
routes:
  - tool: check_account
    assertions:
      request:
        headers:
          - name: x-account-details
            from: metadata.account.profile.details
            encode: json
          - name: x-account-roles
            from: metadata.account.profile.roles
            encode: csv
          - name: x-account-roles-json
            from: metadata.account.profile.roles
            encode: json
          - name: x-account-first-role
            from: metadata.account.profile.roles.0
      response:
        headers:
          - name: x-account-profile
            from: metadata.account.profile
            encode: json
    authorization:
      pre_invocation: ["fetch(account)"]
"#,
        SourceResult::Structured,
    )
    .await;
    let (request_result, _) = engine
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            payload(true),
            extensions_with_headers(
                &[
                    ("X-Account-Details", "spoofed"),
                    ("x-account-details", "spoofed-again"),
                ],
                &[("x-account-profile", "upstream-spoofed")],
            ),
            None,
        )
        .await;
    assert!(
        request_result.continue_processing,
        "request projection should allow: {:?}",
        request_result.violation
    );
    let request_extensions = request_result
        .modified_extensions
        .expect("fetch and request assertions modify extensions");
    let request_headers = &request_extensions
        .http
        .as_deref()
        .expect("an HTTP extension")
        .request_headers;
    assert_eq!(
        request_headers.get("x-account-details").map(String::as_str),
        Some(r#"{"tier":"gold"}"#)
    );
    assert_eq!(
        request_headers.get("x-account-roles").map(String::as_str),
        Some("admin,reader")
    );
    assert_eq!(
        request_headers
            .get("x-account-roles-json")
            .map(String::as_str),
        Some(r#"["admin","reader"]"#)
    );
    assert_eq!(
        request_headers
            .get("x-account-first-role")
            .map(String::as_str),
        Some("admin")
    );
    assert_eq!(
        request_headers
            .keys()
            .filter(|name| name.eq_ignore_ascii_case("x-account-details"))
            .count(),
        1,
        "all spoofed casings must be removed before injection: {request_headers:?}"
    );

    let (response_result, _) = engine
        .invoke_named::<CmfHook>(
            "cmf.tool_post_invoke",
            payload(true),
            request_extensions,
            None,
        )
        .await;
    assert!(
        response_result.continue_processing,
        "response projection should reuse request-acquired facts: {:?}",
        response_result.violation
    );
    let response_extensions = response_result
        .modified_extensions
        .expect("response assertions modify extensions");
    let response_headers = &response_extensions
        .http
        .as_deref()
        .expect("an HTTP extension")
        .response_headers;
    assert_eq!(
        response_headers
            .get("x-account-profile")
            .map(String::as_str),
        Some(r#"{"details":{"tier":"gold"},"roles":["admin","reader"]}"#)
    );
}

#[tokio::test]
async fn skipped_conditional_fetch_obeys_each_missing_source_rule() {
    for (on_missing, should_continue) in [("omit", true), ("deny", false)] {
        let yaml = format!(
            "
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
routes:
  - tool: check_account
    assertions:
      request:
        headers:
          - name: x-account-active
            from: metadata.account.active
            on_missing: {on_missing}
    authorization:
      pre_invocation:
        - when: args.fetch
          do: fetch(account)
"
        );
        let engine = engine(&yaml, SourceResult::Success).await;
        let (result, _) = engine
            .invoke_named::<CmfHook>(
                "cmf.tool_pre_invoke",
                payload(false),
                extensions_with_headers(&[("X-Account-Active", "spoofed")], &[]),
                None,
            )
            .await;

        assert_eq!(
            result.continue_processing, should_continue,
            "on_missing={on_missing}: {:?}",
            result.violation
        );
        let headers = &result
            .modified_extensions
            .as_ref()
            .expect("the targeted spoof is removed")
            .http
            .as_deref()
            .expect("an HTTP extension")
            .request_headers;
        assert!(
            !headers
                .keys()
                .any(|name| name.eq_ignore_ascii_case("x-account-active")),
            "on_missing={on_missing} must not retain a spoofed target: {headers:?}"
        );
    }
}

#[tokio::test]
async fn inherited_metadata_assertions_are_checked_against_the_effective_route() {
    let engine = Arc::new(PolicyEngine::default());
    register_apl(&engine, AplOptions::in_process());
    let error = engine
        .load_config_yaml(
            "
engine_settings:
  dispatch: policy
groups:
  account-readers:
    assertions:
      request:
        headers:
          - name: x-account-active
            from: metadata.account.active
routes:
  - tool: check_account
    groups: account-readers
    authorization:
      pre_invocation: [allow]
",
        )
        .expect_err("an inherited assertion still needs a fetch on the effective route");
    assert!(error.to_string().contains("fetch(account)"), "{error}");
}

#[tokio::test]
async fn entity_default_metadata_assertions_require_a_default_fetch() {
    let engine = Arc::new(PolicyEngine::default());
    register_apl(&engine, AplOptions::in_process());
    let error = engine
        .load_config_yaml(
            "
engine_settings:
  dispatch: policy
global:
  defaults:
    tool:
      assertions:
        request:
          headers:
            - name: x-account-active
              from: metadata.account.active
",
        )
        .expect_err("unmatched tool traffic cannot project metadata without a default fetch");
    let rendered = error.to_string();
    assert!(
        rendered.contains("global.defaults.tool catch-all"),
        "{rendered}"
    );
    assert!(rendered.contains("fetch(account)"), "{rendered}");
}

#[tokio::test]
async fn default_fetch_cannot_satisfy_an_unmatched_http_assertion() {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(
        "test-source",
        Box::new(SourceFactory(SourceResult::Success)),
    );
    register_apl(&engine, AplOptions::in_process());
    let error = engine
        .load_config_yaml(
            r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
global:
  defaults:
    http:
      authorization:
        pre_invocation: ["fetch(account)"]
      assertions:
        request:
          headers:
            - name: x-account-active
              from: metadata.account.active
              on_missing: deny
routes:
  - http: /known
    authorization:
      pre_invocation: [allow]
"#,
        )
        .expect_err("an unmatched request never executes the declared default fetch");
    let rendered = error.to_string();
    assert!(
        rendered.contains("global.defaults.http catch-all"),
        "{rendered}"
    );
    assert!(rendered.contains("fetch(account)"), "{rendered}");
}

#[tokio::test]
async fn global_fetch_satisfies_default_assertions_for_unmatched_http() {
    let engine = engine(
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
global:
  authorization:
    pre_invocation: ["fetch(account)"]
  defaults:
    http:
      assertions:
        request:
          headers:
            - name: x-account-active
              from: metadata.account.active
              on_missing: deny
routes:
  - http: /known
    authorization:
      pre_invocation: [allow]
"#,
        SourceResult::Success,
    )
    .await;
    for path in ["/known", "/other"] {
        let extensions = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some(ENTITY_HTTP.to_owned()),
                entity_name: Some(ENTITY_NAME_GLOBAL.to_owned()),
                ..Default::default()
            })),
            http: Some(Arc::new(HttpExtension {
                method: Some("GET".to_owned()),
                path: Some(path.to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let (result, _background) = engine
            .invoke_named::<HttpHook>(HOOK_HTTP_REQUEST, HttpPayload, extensions, None)
            .await;
        assert!(
            result.continue_processing,
            "global fetch must run for {path}: {:?}",
            result.violation
        );
        assert_eq!(
            result
                .modified_extensions
                .as_ref()
                .and_then(|extensions| extensions.http.as_deref())
                .and_then(|http| http.request_headers.get("x-account-active"))
                .map(String::as_str),
            Some("true"),
            "the default assertion must render the globally acquired fact for {path}"
        );
    }
}

#[tokio::test]
async fn assertion_only_route_still_requires_a_reachable_fetch() {
    let engine = Arc::new(PolicyEngine::default());
    register_apl(&engine, AplOptions::in_process());
    let error = engine
        .load_config_yaml(
            "
engine_settings:
  dispatch: policy
routes:
  - tool: check_account
    assertions:
      request:
        headers:
          - name: x-account-active
            from: metadata.account.active
",
        )
        .expect_err("assertions run even when the route installs no APL handler");
    assert!(error.to_string().contains("fetch(account)"), "{error}");
}

#[tokio::test]
async fn global_catchall_metadata_assertions_require_a_global_fetch() {
    let engine = Arc::new(PolicyEngine::default());
    register_apl(&engine, AplOptions::in_process());
    engine
        .load_config_yaml("engine_settings:\n  dispatch: hooks\n")
        .expect("the initial runtime snapshot loads");
    let error = engine
        .load_config_yaml(
            "
engine_settings:
  dispatch: policy
global:
  assertions:
    request:
      headers:
        - name: x-account-active
          from: metadata.account.active
",
        )
        .expect_err("an entity-less assertion cannot rely on a fetch from a named route");
    let rendered = error.to_string();
    assert!(rendered.contains("global catch-all"), "{rendered}");
    assert!(rendered.contains("fetch(account)"), "{rendered}");
    assert_eq!(
        engine.dispatch_mode(),
        praxis_policy_core::config::DispatchMode::Hooks,
        "a failed preflight must leave the prior runtime snapshot active"
    );
}

#[tokio::test]
/// A failing source denies without leaving a partial metadata record.
async fn failed_source_publishes_nothing_and_stops() {
    let engine = engine(
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
    on_error: fail
routes:
  - tool: check_account
    authorization:
      pre_invocation: ["fetch(account)"]
"#,
        SourceResult::Error,
    )
    .await;
    let (result, _) = engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(true), extensions(), None)
        .await;
    assert!(!result.continue_processing, "on_error fail must stop");
    assert_eq!(
        result
            .violation
            .as_ref()
            .map(|violation| violation.code.as_str()),
        Some("metadata.upstream_error"),
        "the source-owned normalized error must remain the denial code"
    );
    assert!(
        result
            .modified_extensions
            .as_ref()
            .and_then(|extensions| extensions.metadata.as_deref())
            .and_then(|metadata| metadata.get("account"))
            .is_none(),
        "failure must publish no metadata record"
    );
}

#[tokio::test]
/// An ignored source error publishes only its normalized error outcome.
async fn ignored_source_error_is_published_for_later_policy() {
    let engine = engine(
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
    on_error: ignore
routes:
  - tool: check_account
    authorization:
      pre_invocation:
        - "fetch(account)"
        - "require(metadata.account.$outcome == 'error')"
"#,
        SourceResult::Error,
    )
    .await;
    let (result, _) = engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(true), extensions(), None)
        .await;
    assert!(result.continue_processing, "ignored error should continue");
    let facts = result
        .modified_extensions
        .as_ref()
        .and_then(|extensions| extensions.metadata.as_deref())
        .and_then(|metadata| metadata.get("account"))
        .expect("ignored error record is published");
    assert_eq!(facts.error_code(), Some("metadata.upstream_error"));
    assert!(
        facts.value().is_none(),
        "error record must not carry a value"
    );
}

#[tokio::test]
/// A source that returns without a record denies, even under `ignore`.
async fn ignored_source_without_a_record_denies() {
    let engine = engine(
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
    on_error: ignore
routes:
  - tool: check_account
    authorization:
      pre_invocation: ["fetch(account)"]
"#,
        SourceResult::NoRecord,
    )
    .await;

    let (result, _) = engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(true), extensions(), None)
        .await;

    assert!(!result.continue_processing, "a missing record must deny");
    let violation = result.violation.expect("a missing record must deny");
    assert!(
        violation
            .reason
            .contains("metadata source `account` returned no AcquiredFacts record"),
        "{violation:?}"
    );
}

#[tokio::test]
/// A source that denies stops the route, even under `ignore`.
async fn ignored_source_denial_denies() {
    let engine = engine(
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
    on_error: ignore
routes:
  - tool: check_account
    authorization:
      pre_invocation: ["fetch(account)"]
"#,
        SourceResult::Deny,
    )
    .await;

    let (result, _) = engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(true), extensions(), None)
        .await;

    assert!(!result.continue_processing, "a source denial must deny");
    let violation = result.violation.expect("a source denial must deny");
    assert!(
        violation
            .reason
            .contains("account source refused the lookup"),
        "{violation:?}"
    );
}

#[tokio::test]
async fn ignored_source_panic_denies() {
    let engine = engine(
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
    on_error: ignore
routes:
  - tool: check_account
    authorization:
      pre_invocation: ["fetch(account)"]
"#,
        SourceResult::Panic,
    )
    .await;

    let (result, _) = engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(true), extensions(), None)
        .await;

    assert!(!result.continue_processing, "a source panic must deny");
    let violation = result.violation.expect("a source panic must deny");
    assert_ne!(violation.code, "metadata.upstream_error");
    assert!(
        violation
            .reason
            .contains("returned no AcquiredFacts record"),
        "{violation:?}"
    );
}

/// Changes a label, a header and a `custom` value next to a new payload, reports
/// an unmet delegation, mints a token, and records what it was shown.
struct Step {
    config: PluginConfig,
    seen: Arc<std::sync::Mutex<Vec<Extensions>>>,
}

impl Plugin for Step {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

impl HookHandler<CmfHook> for Step {
    async fn handle(
        &self,
        payload: &MessagePayload,
        extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        self.seen.lock().unwrap().push(extensions.clone());
        if self.config.name == "reader" {
            return PluginResult::allow();
        }
        let mut changed = extensions.cow_copy();
        changed
            .security
            .get_or_insert_with(Default::default)
            .add_label("changed");
        let token = changed.http_write_token.as_ref().unwrap();
        let headers = &mut changed.http.as_mut().unwrap().write(token).request_headers;
        headers.insert("x-changed".to_owned(), "yes".to_owned());
        let custom = changed.custom.get_or_insert_default();
        custom.insert("changed".to_owned(), serde_json::json!(true));
        let credentials = Arc::make_mut(changed.raw_credentials.get_or_insert_default());
        credentials.delegation_unmet = true;
        PluginResult::modify(payload.clone(), changed)
    }
}

impl HookHandler<TokenDelegateHook> for Step {
    async fn handle(
        &self,
        payload: &DelegationPayload,
        _extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> PluginResult<DelegationPayload> {
        let mut minted = payload.clone();
        minted.delegated_token = Some(RawDelegatedToken::new(
            "minted",
            "Authorization",
            "api",
            Vec::new(),
            Utc::now() + chrono::Duration::seconds(300),
        ));
        PluginResult::modify_payload(minted)
    }
}

struct StepFactory(Arc<std::sync::Mutex<Vec<Extensions>>>);

impl PluginFactory for StepFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let step = Arc::new(Step {
            config: config.clone(),
            seen: Arc::clone(&self.0),
        });
        Ok(PluginInstance {
            plugin: step.clone(),
            handlers: vec![
                (
                    "cmf.tool_pre_invoke",
                    Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(step.clone())),
                ),
                (
                    HOOK_TOKEN_DELEGATE,
                    Arc::new(TypedHandlerAdapter::<TokenDelegateHook, _>::new(step)),
                ),
            ],
        })
    }
}

/// Every kind of step copies the request on, and so do the transport and the
/// deadline. None of them may drop what an earlier plugin changed.
#[tokio::test]
async fn an_accepted_change_reaches_every_later_step_and_the_host() {
    let engine = Arc::new(PolicyEngine::default());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    assert!(engine.set_http_transport(Arc::new(DeadlineTransport::default())));
    engine.register_factory(
        "test-source",
        Box::new(SourceFactory(SourceResult::Success)),
    );
    engine.register_factory("step", Box::new(StepFactory(Arc::clone(&seen))));
    register_apl(&engine, AplOptions::in_process());
    engine
        .load_config_yaml(
            r#"
engine_settings:
  dispatch: policy
plugins:
  - name: changer
    kind: step
    hooks: [cmf.tool_pre_invoke]
    capabilities: [append_labels, read_labels, read_headers, write_headers]
  - name: reader
    kind: step
    hooks: [cmf.tool_pre_invoke]
    capabilities: [read_labels, read_headers]
  - name: minter
    kind: step
    hooks: [token.delegate]
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
routes:
  - tool: check_account
    authorization:
      pre_invocation:
        - "run(changer)"
        - "run(reader)"
        - "fetch(account)"
        - "run(reader)"
        - "delegate(minter, target: api)"
        - "run(reader)"
        - "taint(tainted, session)"
        - "run(reader)"
"#,
        )
        .expect("configuration should load");
    engine.initialize().await.expect("engine should initialize");

    // The second request loads the label that the first one saved.
    for request in ["first", "second"] {
        let mut extensions = extensions_with_headers(&[("x-kept", "yes")], &[])
            .with_invocation_deadline(Duration::from_secs(10));
        extensions.custom = Some(Arc::new(HashMap::from([(
            "kept".to_owned(),
            serde_json::json!(true),
        )])));
        extensions.candidate_constraint = Some(Arc::new(CandidateConstraintExtension {
            allow_regions: Some(vec!["eu".to_owned()]),
            ..Default::default()
        }));
        // PPE clears a session that the host supplies, and must keep the rest.
        extensions.security = Some(Arc::new(SecurityExtension {
            session: Some(ResolvedSession {
                audit_id: "from-host".to_owned(),
                source: SessionSource::Agent,
            }),
            subject: Some(SubjectExtension {
                id: Some("alice".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        }));
        let (result, _) = engine
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(true), extensions, None)
            .await;
        assert!(result.continue_processing, "{:?}", result.violation);

        // The changer runs first and sees the request as it arrived.
        let mut views = seen.lock().unwrap().split_off(0);
        views.remove(0);
        assert_eq!(views.len(), 4, "the reader runs after every step");
        views.push(result.modified_extensions.unwrap());
        for (step, view) in views.iter().enumerate() {
            let at = format!("{request} request, after step {step}");
            assert!(view.security.as_ref().unwrap().has_label("changed"), "{at}");
            let headers = &view.http.as_ref().unwrap().request_headers;
            assert_eq!(headers.get("x-changed").unwrap(), "yes", "{at}");
            assert_eq!(headers.get("x-kept").unwrap(), "yes", "{at}");
            let custom = view.custom.as_ref().unwrap();
            assert_eq!(custom["changed"], true, "{at}");
            assert_eq!(custom["kept"], true, "{at}");
            let backends = view.candidate_constraint.as_ref().unwrap();
            assert_eq!(backends.allow_regions.as_ref().unwrap(), &["eu"], "{at}");
        }
        let host = views.pop().unwrap();
        assert!(host.security.unwrap().has_label("tainted"), "{request}");
        let credentials = host.raw_credentials.unwrap();
        assert_eq!(credentials.delegated_tokens.len(), 1, "{request}");
        assert!(credentials.delegation_unmet, "{request}");
    }
}

#[tokio::test]
async fn nested_metadata_callout_preserves_the_outer_invocation_deadline() {
    let engine = Arc::new(PolicyEngine::default());
    let transport = Arc::new(DeadlineTransport::default());
    assert!(engine.set_http_transport(transport.clone()));
    engine.register_factory("test-source", Box::new(SourceFactory(SourceResult::Http)));
    register_apl(&engine, AplOptions::in_process());
    engine
        .load_config_yaml(
            r#"
engine_settings:
  dispatch: policy
  plugin_timeout: 30
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
    capabilities: [perform_http]
routes:
  - tool: check_account
    authorization:
      pre_invocation: ["fetch(account)"]
"#,
        )
        .expect("configuration should load");
    engine.initialize().await.expect("engine should initialize");

    let request_extensions = extensions().with_invocation_deadline(Duration::from_secs(10));
    let (result, _) = engine
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            payload(true),
            request_extensions,
            None,
        )
        .await;

    assert!(result.continue_processing, "metadata fetch should succeed");
    let request = transport
        .request
        .lock()
        .expect("request lock should not be poisoned")
        .clone()
        .expect("transport should receive one request");
    assert!(request.timeout <= Duration::from_secs(10));
    assert!(!request.timeout.is_zero());
    assert_eq!(request.connect_timeout, Some(request.timeout));
}

#[tokio::test]
/// The source shares the route handler's `plugin_timeout`, so a source that
/// outlives it times out the whole route, and `ignore` does not apply.
async fn a_source_outliving_plugin_timeout_denies_the_route() {
    let engine = engine(
        r#"
engine_settings:
  dispatch: policy
  plugin_timeout: 1
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
    on_error: ignore
routes:
  - tool: check_account
    authorization:
      pre_invocation: ["fetch(account)"]
"#,
        SourceResult::Hang,
    )
    .await;

    let (result, _) = engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(true), extensions(), None)
        .await;

    assert!(!result.continue_processing, "a missing record must deny");
    assert_eq!(
        result
            .violation
            .as_ref()
            .map(|violation| violation.code.as_str()),
        Some("plugin_timeout"),
        "the route timeout must deny under ignore: {:?}",
        result.violation
    );
}

#[tokio::test]
/// Source codes cannot impersonate framework control signals.
async fn reserved_source_error_code_is_rejected() {
    let engine = engine(
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
    on_error: fail
routes:
  - tool: check_account
    authorization:
      pre_invocation: ["fetch(account)"]
"#,
        SourceResult::ReservedError,
    )
    .await;

    let (result, _) = engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(true), extensions(), None)
        .await;

    let violation = result.violation.expect("invalid source code must deny");
    assert_ne!(violation.code, "elicitation.store_unavailable");
    assert!(violation.reason.contains("must start with `metadata.`"));
}

#[tokio::test]
/// One overridden source shared by `run()` and `fetch()` is instantiated once.
async fn run_and_fetch_share_one_overridden_source_instance() {
    let creates = Arc::new(AtomicUsize::new(0));
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(
        "dual-source",
        Box::new(CountingDualSourceFactory {
            creates: Arc::clone(&creates),
        }),
    );
    register_apl(&engine, AplOptions::in_process());
    engine
        .load_config_yaml(
            r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: dual-source
    hooks: [cmf.tool_pre_invoke, metadata.fetch]
routes:
  - tool: check_account
    plugins:
      account:
        config:
          tenant: route
    authorization:
      pre_invocation:
        - "run(account)"
        - "fetch(account)"
"#,
        )
        .expect("configuration loads");
    engine.initialize().await.expect("engine initializes");
    let base_creates = creates.load(Ordering::SeqCst);

    let (first_result, _) = engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(true), extensions(), None)
        .await;

    assert!(
        first_result.continue_processing,
        "run and fetch should both dispatch successfully: {:?}",
        first_result.violation
    );
    assert!(
        first_result
            .modified_extensions
            .as_ref()
            .and_then(|extensions| extensions.metadata.as_deref())
            .and_then(|metadata| metadata.get("account"))
            .is_some(),
        "fetch should publish account metadata"
    );
    assert_eq!(
        creates.load(Ordering::SeqCst),
        base_creates + 1,
        "run and fetch must share one newly created route-override instance"
    );

    let (second_result, _) = engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(true), extensions(), None)
        .await;

    assert!(
        second_result.continue_processing,
        "the cached route should continue to allow: {:?}",
        second_result.violation
    );
    assert_eq!(
        creates.load(Ordering::SeqCst),
        base_creates + 1,
        "the second evaluation must reuse the route-override instance"
    );
}

#[tokio::test]
/// A false conditional does not dispatch or create a metadata instance.
async fn skipped_conditional_fetch_publishes_no_instance() {
    let engine = engine(
        r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
routes:
  - tool: check_account
    authorization:
      pre_invocation:
        - when: args.fetch == true
          do: "fetch(account)"
"#,
        SourceResult::Success,
    )
    .await;
    let (result, _) = engine
        .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(false), extensions(), None)
        .await;
    assert!(
        result.continue_processing,
        "conditional fetch should be skipped: {:?}",
        result.violation
    );
    assert!(
        result
            .modified_extensions
            .as_ref()
            .and_then(|extensions| extensions.metadata.as_deref())
            .and_then(|metadata| metadata.get("account"))
            .is_none(),
        "skipped fetch publishes no metadata record"
    );
}

#[test]
/// Loading rejects a fetch whose source is absent from the plugin registry.
fn unknown_metadata_source_is_rejected_at_load() {
    let engine = Arc::new(PolicyEngine::default());
    register_apl(&engine, AplOptions::in_process());
    let error = engine
        .load_config_yaml(
            r#"
engine_settings:
  dispatch: policy
plugins: []
routes:
  - tool: check_account
    authorization:
      pre_invocation: ["fetch(missing)"]
"#,
        )
        .expect_err("an unreachable metadata source must fail the load");
    assert!(error.to_string().contains("missing"), "{error}");
}

#[test]
/// Loading rejects a source registered for an incompatible hook family.
fn incompatible_metadata_source_hook_is_rejected_at_load() {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(
        "test-source",
        Box::new(SourceFactory(SourceResult::Success)),
    );
    register_apl(&engine, AplOptions::in_process());
    let error = engine
        .load_config_yaml(
            r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [cmf.tool_pre_invoke]
routes:
  - tool: check_account
    authorization:
      pre_invocation: ["fetch(account)"]
"#,
        )
        .expect_err("a source without metadata.fetch must fail the load");
    assert!(
        error
            .to_string()
            .contains("must declare the `metadata.fetch` hook"),
        "{error}"
    );
}

#[test]
/// Declaring the hook without installing its handler is rejected at load time.
fn metadata_source_without_registered_handler_is_rejected_at_load() {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory("test-source", Box::new(NoHandlerFactory));
    register_apl(&engine, AplOptions::in_process());
    let error = engine
        .load_config_yaml(
            r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
routes:
  - tool: check_account
    authorization:
      pre_invocation: ["fetch(account)"]
"#,
        )
        .expect_err("a declared metadata.fetch source needs a registered handler");
    assert!(
        error.to_string().contains("no registered handler"),
        "{error}"
    );
}

#[test]
/// Route stacking cannot introduce a second fetch of the same source.
fn duplicate_fetch_introduced_by_route_stacking_is_rejected() {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(
        "test-source",
        Box::new(SourceFactory(SourceResult::Success)),
    );
    register_apl(&engine, AplOptions::in_process());
    let error = engine
        .load_config_yaml(
            r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
global:
  authorization:
    pre_invocation: ["fetch(account)"]
routes:
  - tool: check_account
    authorization:
      pre_invocation: ["fetch(account)"]
"#,
        )
        .expect_err("stacked duplicate fetches must fail the load");
    assert!(
        error.to_string().contains("fetched more than once"),
        "{error}"
    );
}

#[test]
/// Fetch sources must use the sequential execution mode.
fn metadata_source_with_non_sequential_mode_is_rejected_at_load() {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(
        "test-source",
        Box::new(SourceFactory(SourceResult::Success)),
    );
    register_apl(&engine, AplOptions::in_process());
    let error = engine
        .load_config_yaml(
            r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
    mode: audit
routes:
  - tool: check_account
    authorization:
      pre_invocation: ["fetch(account)"]
"#,
        )
        .expect_err("a read-only source mode cannot return AcquiredFacts");
    assert!(
        error.to_string().contains("must use `sequential`"),
        "{error}"
    );
}

#[test]
/// Fetch sources reject error policies that cannot preserve fetch semantics.
fn metadata_source_with_disable_error_policy_is_rejected_at_load() {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(
        "test-source",
        Box::new(SourceFactory(SourceResult::Success)),
    );
    register_apl(&engine, AplOptions::in_process());
    let error = engine
        .load_config_yaml(
            r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: test-source
    hooks: [metadata.fetch]
    on_error: disable
routes:
  - tool: check_account
    authorization:
      pre_invocation: ["fetch(account)"]
"#,
        )
        .expect_err("disable has no defined metadata source semantics");
    assert!(
        error
            .to_string()
            .contains("support only `fail` or `ignore`"),
        "{error}"
    );
}

#[tokio::test]
async fn fetched_facts_narrow_the_credentials_a_request_may_bind() {
    for (step, result, expected) in [
        (
            "{ when: \"metadata.account.profile.details.tier == 'gold'\", do: [{ restrict: { allow_credentials: [anthropic] } }] }",
            SourceResult::Structured,
            Some(vec!["anthropic"]),
        ),
        (
            "{ when: \"metadata.account.profile.details.tier == 'basic'\", do: [{ restrict: { allow_credentials: [anthropic] } }] }",
            SourceResult::Structured,
            None,
        ),
        (
            "{ restrict: { allow_credentials: metadata.account.profile.roles } }",
            SourceResult::Structured,
            Some(vec!["admin", "reader"]),
        ),
        (
            "{ restrict: { allow_credentials: metadata.account.profile.roles } }",
            SourceResult::Success,
            Some(vec![]),
        ),
    ] {
        let engine = engine(
            &format!(
                "
engine_settings: {{ dispatch: policy }}
plugins:
  - {{ name: account, kind: test-source, hooks: [metadata.fetch] }}
routes:
  - tool: check_account
    authorization:
      pre_invocation:
        - \"fetch(account)\"
        - {step}
"
            ),
            result,
        )
        .await;
        let (outcome, _) = engine
            .invoke_named::<CmfHook>("cmf.tool_pre_invoke", payload(true), extensions(), None)
            .await;
        assert!(outcome.continue_processing, "{:?}", outcome.violation);
        let narrowed = outcome
            .modified_extensions
            .and_then(|extensions| extensions.credential_constraint);
        assert_eq!(
            narrowed.as_deref(),
            expected.map(CredentialConstraintExtension::new).as_ref(),
            "{step}"
        );
    }
}

#[tokio::test]
async fn default_assertions_on_the_catch_all_are_checked_against_projections() {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(
        "metadata/http",
        Box::new(SourceFactory(SourceResult::Success)),
    );
    register_apl(&engine, AplOptions::in_process());
    let error = engine
        .load_config_yaml(
            r#"
engine_settings:
  dispatch: policy
plugins:
  - name: account
    kind: metadata/http
    hooks: [metadata.fetch]
    config:
      response:
        projection: [/active]
global:
  authorization:
    pre_invocation: ["fetch(account)", "require(metadata.account.active)"]
  defaults:
    http:
      assertions:
        request:
          headers:
            - name: x-account-plan
              from: metadata.account.plan
"#,
        )
        .expect_err("an unrouted request's default assertion reads outside the projection");
    let rendered = error.to_string();
    assert!(
        rendered.contains("global.defaults.http catch-all"),
        "{rendered}"
    );
    assert!(rendered.contains("metadata.account.plan"), "{rendered}");
}
