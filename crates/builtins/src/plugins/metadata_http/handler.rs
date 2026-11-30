// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::sync::{Arc, Weak};

use async_trait::async_trait;
use http::StatusCode;
use praxis_policy_apl_core::AttributeBag;
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::error::PluginError;
use praxis_policy_core::extensions::{Extensions, MetadataCacheDisposition};
use praxis_policy_core::hooks::{HookHandler, PluginResult};
use praxis_policy_core::host::{HostServices as _, HttpRequestError, InitExtensions};
use praxis_policy_core::http::HttpTransportError;
use praxis_policy_core::metadata::{MetadataFetchHook, MetadataFetchRequest, MetadataFetchResult};
use praxis_policy_core::metadata_callout::{
    CalloutObserver, MetadataCalloutAuditEvent, MetadataCalloutErrorCode,
};
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use praxis_policy_core::secrets::{SecretRotationObserver, SecretSnapshot};
use tokio::time::Instant;

use crate::plugins::metadata_common::auth::SharedSecretAuth;
use crate::plugins::metadata_common::cache::{Call, MetadataCache};
use crate::plugins::metadata_common::request::CompiledRequest;
use crate::plugins::metadata_common::{CalloutFailure, Fetched, TracingCalloutObserver};

use super::config::CompiledConfig;

pub(super) struct MetadataHttp {
    config: PluginConfig,
    compiled: Arc<CompiledConfig>,
    observer: Arc<dyn CalloutObserver>,
}

/// One evaluation's result, and how the cache took part in it.
struct Evaluation {
    cache: MetadataCacheDisposition,
    result: Result<Arc<Fetched>, CalloutFailure>,
}

impl Evaluation {
    const fn uncached(result: Result<Arc<Fetched>, CalloutFailure>) -> Self {
        Self {
            cache: MetadataCacheDisposition::Disabled,
            result,
        }
    }
}

impl MetadataHttp {
    pub(super) fn new(config: PluginConfig, compiled: CompiledConfig) -> Self {
        Self::with_observer(config, compiled, Arc::new(TracingCalloutObserver))
    }

    fn with_observer(
        config: PluginConfig,
        compiled: CompiledConfig,
        observer: Arc<dyn CalloutObserver>,
    ) -> Self {
        Self {
            config,
            compiled: Arc::new(compiled),
            observer,
        }
    }

    async fn fetch(&self, extensions: &Extensions) -> Evaluation {
        if self.compiled.require_authenticated && !has_subject(extensions) {
            return Evaluation::uncached(Err(CalloutFailure::new(
                MetadataCalloutErrorCode::SubjectRequired,
            )));
        }
        let deadline = extensions
            .remaining_invocation_time()
            .and_then(|remaining| Instant::now().checked_add(remaining));
        let (bag, snapshot) = match self.inputs(extensions) {
            Ok(inputs) => inputs,
            Err(failure) => return Evaluation::uncached(Err(failure)),
        };
        let generation = match (&self.compiled.auth, &snapshot) {
            (Some(auth), Some(snapshot)) => auth.generation(snapshot),
            _ => None,
        };
        // Before any lookup: a retained answer must not reach an evaluation that
        // may no longer make the call, or whose request would not render.
        let call = match self.start(&bag, snapshot.as_ref(), extensions) {
            Ok(call) => call,
            Err(failure) => return Evaluation::uncached(Err(failure)),
        };
        let cached = self
            .compiled
            .cache
            .as_ref()
            .and_then(|cache| Some((cache, cache.key(&bag, generation)?)));
        let Some((cache, key)) = cached else {
            let result = call.await;
            if let Some(cache) = &self.compiled.cache {
                cache.observe(generation, &result);
            }
            return Evaluation::uncached(result);
        };
        let (cache, result) = cache.fetch(key, generation, deadline, call).await;
        Evaluation { cache, result }
    }

    /// What this evaluation's request and cache key are both made from.
    fn inputs(
        &self,
        extensions: &Extensions,
    ) -> Result<(AttributeBag, Option<SecretSnapshot>), CalloutFailure> {
        let bag = CompiledRequest::attributes(extensions)?;
        let snapshot = self
            .compiled
            .auth
            .as_ref()
            .map(SharedSecretAuth::snapshot)
            .transpose()?;
        Ok((bag, snapshot))
    }

    /// Authorize one upstream call, which is sent only when awaited. It borrows
    /// nothing from this evaluation, so others may wait for it.
    fn start(
        &self,
        bag: &AttributeBag,
        snapshot: Option<&SecretSnapshot>,
        extensions: &Extensions,
    ) -> Result<Call, CalloutFailure> {
        let mut request = self.compiled.request.build(bag, extensions)?;
        if let (Some(auth), Some(snapshot)) = (&self.compiled.auth, snapshot) {
            request = auth.apply(request, snapshot)?;
        }
        let response = extensions
            .start_http_request(request, self.compiled.request.retry_policy())
            .map_err(map_transport_error)?;
        let compiled = Arc::clone(&self.compiled);
        Ok(Box::pin(async move {
            let response = response.await.map_err(map_transport_error)?;
            if response.body.len() > compiled.request.max_response_bytes() {
                return Err(
                    CalloutFailure::new(MetadataCalloutErrorCode::ResponseTooLarge)
                        .with_status(response.status),
                );
            }
            let parsed = compiled.response.parse(&response)?;
            let accepted_status = StatusCode::from_u16(response.status)
                .map_err(|_error| CalloutFailure::new(MetadataCalloutErrorCode::BadResponse))?;
            Ok(Arc::new(Fetched {
                accepted_status,
                response: parsed,
            }))
        }))
    }

    fn audit_event(&self, evaluation: &Evaluation) -> MetadataCalloutAuditEvent {
        let authority = self.compiled.request.authority();
        let (event, counts) = match &evaluation.result {
            Ok(fetched) => (
                MetadataCalloutAuditEvent::success_with_accepted_status(
                    &self.config.name,
                    authority,
                    evaluation.cache,
                    fetched.accepted_status,
                ),
                fetched.response.counts,
            ),
            Err(failure) => (
                MetadataCalloutAuditEvent::error(
                    &self.config.name,
                    authority,
                    evaluation.cache,
                    failure.code(),
                ),
                failure.counts(),
            ),
        };
        let mut event = event.with_response_counts(counts.nodes, counts.rejected_keys);
        if evaluation.cache != MetadataCacheDisposition::Disabled
            && let Some(cache) = &self.compiled.cache
        {
            event = event.with_cache_key_exemptions(cache.exemptions());
        }
        if self.compiled.request.uses_credential_interpolation()
            && !matches!(
                &evaluation.result,
                Err(failure) if failure.code() == MetadataCalloutErrorCode::SubjectRequired
            )
        {
            event = event.with_credential_interpolation();
        }
        event
    }
}

#[async_trait]
impl Plugin for MetadataHttp {
    fn config(&self) -> &PluginConfig {
        &self.config
    }

    async fn initialize_with(&self, ext: &InitExtensions) -> Result<(), Box<PluginError>> {
        let Some(auth) = &self.compiled.auth else {
            return Ok(());
        };
        let observer = self.compiled.cache.as_ref().map(|cache| {
            let observer: Weak<dyn SecretRotationObserver> = Arc::<MetadataCache>::downgrade(cache);
            observer
        });
        auth.resolve(ext, observer).map_err(|error| {
            PluginError::Config {
                message: format!("metadata/http plugin `{}` {error}", self.config.name),
            }
            .boxed()
        })
    }
}

impl HookHandler<MetadataFetchHook> for MetadataHttp {
    async fn handle(
        &self,
        payload: &MetadataFetchRequest,
        extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> MetadataFetchResult {
        let evaluation = self.fetch(extensions).await;
        self.observer.observe(&self.audit_event(&evaluation));
        let facts = match evaluation.result {
            Ok(fetched) => Arc::unwrap_or_clone(fetched)
                .response
                .facts
                .with_cache(evaluation.cache),
            Err(failure) => failure.facts(evaluation.cache),
        };
        PluginResult::modify_payload(payload.clone().with_facts(facts))
    }
}

fn has_subject(extensions: &Extensions) -> bool {
    extensions
        .security
        .as_ref()
        .and_then(|security| security.subject.as_ref())
        .is_some_and(|subject| subject.id.is_some())
}

fn map_transport_error(error: HttpRequestError) -> CalloutFailure {
    let code = match error {
        HttpRequestError::Unavailable(_) => MetadataCalloutErrorCode::UpstreamError,
        HttpRequestError::Transport(HttpTransportError::Timeout) => {
            MetadataCalloutErrorCode::Timeout
        },
        HttpRequestError::Transport(HttpTransportError::ResponseTooLarge { .. }) => {
            MetadataCalloutErrorCode::ResponseTooLarge
        },
        HttpRequestError::Transport(HttpTransportError::Rejected(_)) => {
            MetadataCalloutErrorCode::RejectedDestination
        },
        HttpRequestError::Transport(HttpTransportError::InvalidRequest(_)) => {
            MetadataCalloutErrorCode::BadResponse
        },
        HttpRequestError::Transport(HttpTransportError::Connect(_) | HttpTransportError::Io(_)) => {
            MetadataCalloutErrorCode::UpstreamError
        },
        HttpRequestError::Transport(_) => MetadataCalloutErrorCode::UpstreamError,
    };
    CalloutFailure::new(code)
}

#[cfg(test)]
#[expect(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use praxis_policy_core::engine::PolicyEngine;
    use praxis_policy_core::extensions::raw_credentials::{
        Credential, RawCredentialsExtension, RawInboundToken, TokenKind, TokenRole,
    };
    use praxis_policy_core::extensions::{MetadataOutcome, SecurityExtension, SubjectExtension};
    use praxis_policy_core::http::{HeaderMap, HttpResponse, HttpTransport};
    use praxis_policy_core::http_testing::FakeTransport;
    use praxis_policy_core::metadata::HOOK_METADATA_FETCH;
    use praxis_policy_core::plugin::PluginMode;
    use praxis_policy_core::secrets::SecretRef;
    use serde_json::{Value, json};

    use super::*;
    use crate::plugins::metadata_http::factory::KIND;

    #[derive(Default)]
    struct RecordingObserver {
        events: Mutex<Vec<Value>>,
    }

    impl CalloutObserver for RecordingObserver {
        fn observe(&self, event: &MetadataCalloutAuditEvent) {
            self.events
                .lock()
                .expect("recording observer lock")
                .push(serde_json::to_value(event).expect("audit event serializes"));
        }
    }

    fn config() -> PluginConfig {
        PluginConfig {
            name: "account_status".to_owned(),
            kind: KIND.to_owned(),
            hooks: vec![HOOK_METADATA_FETCH.to_owned()],
            mode: PluginMode::Sequential,
            capabilities: ["perform_http".to_owned()].into(),
            config: Some(json!({
                "require_authenticated": false,
                "request": {
                    "method": "GET",
                    "url": "https://metadata.example",
                    "path_segments": ["v1", "account"]
                },
                "response": {"type": "json"}
            })),
            ..PluginConfig::default()
        }
    }

    fn json_response(body: &str) -> HttpResponse {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        HttpResponse::new(200, Bytes::copy_from_slice(body.as_bytes())).with_headers(headers)
    }

    async fn invoke_with_config(
        http: Arc<FakeTransport>,
        config: PluginConfig,
    ) -> (
        praxis_policy_core::executor::PipelineResult,
        Arc<FakeTransport>,
    ) {
        invoke_with_context(http, config, Extensions::default(), None).await
    }

    async fn invoke_with_context(
        http: Arc<FakeTransport>,
        config: PluginConfig,
        extensions: Extensions,
        observer: Option<Arc<dyn CalloutObserver>>,
    ) -> (
        praxis_policy_core::executor::PipelineResult,
        Arc<FakeTransport>,
    ) {
        let compiled = CompiledConfig::compile(&config).expect("compiled config");
        let source = Arc::new(match observer {
            Some(observer) => MetadataHttp::with_observer(config.clone(), compiled, observer),
            None => MetadataHttp::new(config.clone(), compiled),
        });
        let engine = PolicyEngine::default();
        engine
            .register_handler_for_names::<MetadataFetchHook, _>(
                source,
                config,
                &[HOOK_METADATA_FETCH],
            )
            .expect("register metadata source");
        let transport: Arc<dyn HttpTransport> = http.clone();
        assert!(engine.set_http_transport(transport));
        engine.initialize().await.expect("initialize engine");
        let (result, _background) = engine
            .invoke_named::<MetadataFetchHook>(
                HOOK_METADATA_FETCH,
                MetadataFetchRequest::new(),
                extensions,
                None,
            )
            .await;
        (result, http)
    }

    async fn invoke(
        http: Arc<FakeTransport>,
    ) -> (
        praxis_policy_core::executor::PipelineResult,
        Arc<FakeTransport>,
    ) {
        invoke_with_config(http, config()).await
    }

    #[tokio::test]
    async fn dispatches_through_host_transport_and_returns_unstamped_facts() {
        let http = Arc::new(
            FakeTransport::new()
                .respond_with("/v1/account", |_| Ok(json_response(r#"{"active":true}"#))),
        );
        let (result, http) = invoke(http).await;
        assert!(result.continue_processing);
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(MetadataFetchRequest::facts)
            .expect("source facts");
        assert_eq!(facts.outcome(), MetadataOutcome::Success);
        assert_eq!(facts.value(), Some(&json!({"active": true})));
        assert!(
            facts.source().is_none(),
            "framework stamps provenance later"
        );
        assert_eq!(http.call_count(), 1);
        assert_eq!(
            http.last_request().expect("request").url,
            "https://metadata.example/v1/account"
        );
    }

    #[tokio::test]
    async fn each_method_retries_only_what_is_safe_to_repeat() {
        let io = || HttpTransportError::Io("reset".to_owned());
        let connect = || HttpTransportError::Connect("refused".to_owned());
        let rejected = || HttpTransportError::Rejected("egress policy".to_owned());
        let invalid = || HttpTransportError::InvalidRequest("header".to_owned());
        let oversized = || HttpTransportError::ResponseTooLarge {
            actual: 2,
            limit: 1,
        };
        for (method, failure, calls, code) in [
            ("GET", HttpTransportError::Timeout, 3, "metadata.timeout"),
            ("GET", io(), 3, "metadata.upstream_error"),
            ("GET", connect(), 3, "metadata.upstream_error"),
            ("GET", rejected(), 1, "metadata.rejected_destination"),
            ("GET", invalid(), 1, "metadata.bad_response"),
            ("GET", oversized(), 1, "metadata.response_too_large"),
            ("POST", HttpTransportError::Timeout, 1, "metadata.timeout"),
            ("POST", io(), 1, "metadata.upstream_error"),
            ("POST", connect(), 3, "metadata.upstream_error"),
            ("POST", rejected(), 1, "metadata.rejected_destination"),
            ("POST", invalid(), 1, "metadata.bad_response"),
            ("POST", oversized(), 1, "metadata.response_too_large"),
        ] {
            let case = format!("{method} {failure:?}");
            let http = Arc::new(FakeTransport::new().fail("metadata.example", failure));
            let (result, http) = invoke_with_config(http, config_for(method, &json!({}))).await;
            let facts = MetadataFetchRequest::from_pipeline_result(&result)
                .and_then(MetadataFetchRequest::facts)
                .expect("error facts");
            assert_eq!(facts.error_code(), Some(code), "{case}");
            assert_eq!(facts.value(), None::<&Value>, "{case}");
            assert_eq!(http.call_count(), calls, "{case}");
        }
    }

    #[tokio::test]
    async fn a_retry_recovers_from_a_transient_failure() {
        let failed = AtomicBool::new(false);
        let http = Arc::new(
            FakeTransport::new().respond_with("metadata.example", move |_| {
                if failed.swap(true, Ordering::Relaxed) {
                    Ok(json_response(r#"{"active":true}"#))
                } else {
                    Err(HttpTransportError::Connect("refused".to_owned()))
                }
            }),
        );
        let (result, http) = invoke_with_config(http, config_for("POST", &json!({}))).await;
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(MetadataFetchRequest::facts)
            .expect("source facts");
        assert_eq!(facts.outcome(), MetadataOutcome::Success);
        assert_eq!(http.call_count(), 2);
    }

    #[tokio::test]
    async fn an_http_error_status_is_an_answer_and_is_not_retried() {
        for (status, code) in [
            (302, "metadata.bad_response"),
            (401, "metadata.auth_failed"),
            (503, "metadata.upstream_error"),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("location", "https://other.example/".parse().unwrap());
            let http = Arc::new(FakeTransport::new().respond("", status, "{}", headers));
            let (result, http) = invoke(http).await;
            let facts = MetadataFetchRequest::from_pipeline_result(&result)
                .and_then(MetadataFetchRequest::facts)
                .expect("error facts");
            assert_eq!(facts.error_code(), Some(code));
            assert_eq!(
                http.call_count(),
                1,
                "{status} must reach no other authority"
            );
        }
    }

    #[tokio::test]
    async fn attempts_share_the_total_budget() {
        let http = Arc::new(
            FakeTransport::new()
                .respond_with("metadata.example", |_| Ok(json_response("null")))
                .with_latency(Duration::from_secs(30)),
        );
        let timeouts = json!({
            "attempt_timeout_milliseconds": 200,
            "total_timeout_milliseconds": 300,
            "connect_timeout_milliseconds": 100
        });
        let (result, http) = invoke_with_config(http, config_for("GET", &timeouts)).await;
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(MetadataFetchRequest::facts)
            .expect("error facts");
        assert_eq!(facts.error_code(), Some("metadata.timeout"));
        let attempts: Vec<_> = http
            .requests()
            .iter()
            .map(|request| request.timeout)
            .collect();
        assert_eq!(attempts.first(), Some(&Duration::from_millis(200)));
        assert!(
            attempts.iter().sum::<Duration>() <= Duration::from_millis(300),
            "every attempt fits in the total budget: {attempts:?}"
        );
    }

    #[tokio::test]
    async fn the_invocation_deadline_caps_every_attempt() {
        let http = Arc::new(
            FakeTransport::new()
                .respond_with("metadata.example", |_| Ok(json_response("null")))
                .with_latency(Duration::from_secs(30)),
        );
        let deadline = Duration::from_millis(200);
        let extensions = Extensions::default().with_invocation_deadline(deadline);
        let (result, http) = invoke_with_context(http, config(), extensions, None).await;
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(MetadataFetchRequest::facts)
            .expect("error facts");
        assert_eq!(facts.error_code(), Some("metadata.timeout"));
        let attempts: Vec<_> = http
            .requests()
            .iter()
            .map(|request| request.timeout)
            .collect();
        assert!(!attempts.is_empty(), "the first attempt had time left");
        assert!(
            attempts.iter().sum::<Duration>() <= deadline,
            "no attempt outlives the invocation: {attempts:?}"
        );

        let http = Arc::new(
            FakeTransport::new().respond_with("metadata.example", |_| Ok(json_response("null"))),
        );
        let extensions = Extensions::default().with_invocation_deadline(Duration::ZERO);
        let (_, http) = invoke_with_context(http, config(), extensions, None).await;
        assert_eq!(http.call_count(), 0, "an expired deadline makes no call");
    }

    #[tokio::test]
    async fn rejects_a_transport_that_violates_the_response_byte_ceiling() {
        let mut config = config();
        config
            .config
            .as_mut()
            .and_then(|value| value.pointer_mut("/request"))
            .and_then(Value::as_object_mut)
            .expect("request config")
            .insert("max_response_bytes".to_owned(), json!(2));
        let http = Arc::new(
            FakeTransport::new().respond_with("metadata.example", |_| Ok(json_response("null"))),
        );
        let (result, _) = invoke_with_config(http, config).await;
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(MetadataFetchRequest::facts)
            .expect("error facts");
        assert_eq!(facts.error_code(), Some("metadata.response_too_large"));
        assert!(facts.value().is_none());
    }

    #[tokio::test]
    async fn credential_interpolation_is_marked_in_value_free_audit_event() {
        let mut config = config();
        config
            .capabilities
            .insert("read_inbound_credentials".to_owned());
        config.config.as_mut().expect("config")["allow_credential_interpolation"] = json!(true);
        config.config.as_mut().expect("config")["credential_fields"] =
            json!(["request.json.token"]);
        config.config.as_mut().expect("config")["request"] = json!({
            "method": "POST",
            "url": "https://metadata.example",
            "json": {"token": "{raw_credentials.inbound_tokens.user.token}"}
        });
        let mut raw = RawCredentialsExtension::default();
        raw.inbound_tokens.insert(
            TokenRole::User,
            RawInboundToken::new(
                "never-audited-credential",
                Credential::Header {
                    name: "authorization".to_owned(),
                },
                TokenKind::Opaque,
            ),
        );
        let extensions = Extensions {
            raw_credentials: Some(Arc::new(raw)),
            ..Extensions::default()
        };
        let observer = Arc::new(RecordingObserver::default());
        let observer_handle: Arc<dyn CalloutObserver> = observer.clone();
        let http = Arc::new(FakeTransport::new().respond_with("metadata.example", |_| {
            Ok(json_response(r#"{"active":true}"#))
        }));

        let (result, _) =
            invoke_with_context(http, config, extensions, Some(observer_handle)).await;
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(MetadataFetchRequest::facts)
            .expect("source facts");
        assert_eq!(facts.outcome(), MetadataOutcome::Success);
        let events = observer.events.lock().expect("recording observer lock");
        assert_eq!(events.len(), 1);
        let event = events.first().expect("one audit event");
        assert_eq!(event.get("credential_interpolation"), Some(&json!(true)));
        assert_eq!(event.get("authority"), Some(&json!("metadata.example")));
        assert_eq!(event.get("accepted_status"), Some(&json!(200)));
        assert!(
            !event.to_string().contains("never-audited-credential"),
            "audit event must remain value-free"
        );
    }

    #[tokio::test]
    async fn audit_events_report_response_structure() {
        for (body, nodes, rejected_keys) in
            [(r#"{"a":[1,2,3]}"#, 5, 0), (r#"{"a":1,"b.c":2}"#, 2, 1)]
        {
            let observer = Arc::new(RecordingObserver::default());
            let observer_handle: Arc<dyn CalloutObserver> = observer.clone();
            let http = Arc::new(
                FakeTransport::new()
                    .respond_with("metadata.example", move |_| Ok(json_response(body))),
            );
            invoke_with_context(http, config(), Extensions::default(), Some(observer_handle)).await;

            let events = observer.events.lock().expect("recording observer lock");
            let event = events.first().expect("one audit event");
            assert_eq!(event.get("response_node_count"), Some(&json!(nodes)));
            assert_eq!(event.get("rejected_key_count"), Some(&json!(rejected_keys)));
        }
    }

    #[tokio::test]
    async fn the_default_gate_calls_upstream_only_for_an_authenticated_subject() {
        for (subject, calls, error_code) in [
            (None, 0, Some("metadata.subject_required")),
            (
                Some(SubjectExtension::default()),
                0,
                Some("metadata.subject_required"),
            ),
            (
                Some(SubjectExtension {
                    id: Some("alice".to_owned()),
                    ..SubjectExtension::default()
                }),
                1,
                None,
            ),
        ] {
            let extensions = Extensions {
                security: Some(Arc::new(SecurityExtension {
                    subject,
                    ..SecurityExtension::default()
                })),
                ..Extensions::default()
            };
            let http = Arc::new(
                FakeTransport::new()
                    .respond_with("metadata.example", |_| Ok(json_response("null"))),
            );

            let (result, http) =
                invoke_with_context(http, authenticated_config(), extensions, None).await;
            let facts = MetadataFetchRequest::from_pipeline_result(&result)
                .and_then(MetadataFetchRequest::facts)
                .expect("source facts");
            assert_eq!(facts.error_code(), error_code);
            assert_eq!(
                http.call_count(),
                calls,
                "upstream calls for {error_code:?}"
            );
        }
    }

    #[tokio::test]
    async fn audit_events_never_carry_the_shared_secret() {
        let mut config = config();
        config
            .capabilities
            .insert("read_secret:source-key".to_owned());
        config.config.as_mut().expect("config")["auth"] = json!({
            "kind": "shared_secret",
            "scheme": "bearer",
            "secret": "source-key"
        });
        for (secret, error_code) in [
            ("never-audited-secret", "metadata.upstream_error"),
            ("never-audited-secret\n", "metadata.auth_failed"),
        ] {
            let observer = Arc::new(RecordingObserver::default());
            let observer_handle: Arc<dyn CalloutObserver> = observer.clone();
            let compiled = CompiledConfig::compile(&config).expect("compiled config");
            let source = MetadataHttp::with_observer(config.clone(), compiled, observer_handle);
            source
                .initialize_with(
                    &InitExtensions::new().with_secret("source-key", SecretRef::fixed(secret)),
                )
                .await
                .expect("the secret is granted");
            let result = source
                .handle(
                    &MetadataFetchRequest::new(),
                    &Extensions::default(),
                    &mut PluginContext::default(),
                )
                .await;
            let facts = result
                .modified_payload
                .as_ref()
                .and_then(MetadataFetchRequest::facts)
                .expect("error facts");
            assert_eq!(facts.error_code(), Some(error_code));

            let events = observer.events.lock().expect("recording observer lock");
            let event = events.first().expect("one audit event");
            assert!(
                !format!("{event} {facts:?}").contains("never-audited-secret"),
                "{event}"
            );
        }
    }

    #[test]
    fn the_default_gate_requires_a_subject_capability() {
        let mut config = authenticated_config();
        config.capabilities.remove("read_subject");

        let error = CompiledConfig::compile(&config)
            .err()
            .expect("the gate cannot see the subject");
        assert!(error.contains("read_subject"), "{error}");
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    fn config_for(method: &str, timeouts: &Value) -> PluginConfig {
        let mut config = config();
        let request = config
            .config
            .as_mut()
            .and_then(|value| value.pointer_mut("/request"))
            .and_then(Value::as_object_mut)
            .expect("request config");
        request.insert("method".to_owned(), json!(method));
        request.extend(timeouts.as_object().expect("timeouts").clone());
        config
    }

    fn authenticated_config() -> PluginConfig {
        let mut config = config();
        config.capabilities.insert("read_subject".to_owned());
        config
            .config
            .as_mut()
            .and_then(Value::as_object_mut)
            .expect("source config")
            .remove("require_authenticated");
        config
    }

    #[cfg(feature = "crypto-rustcrypto")]
    mod cached {
        use praxis_policy_core::extensions::MetaExtension;
        use praxis_policy_core::secrets::{
            SecretError, SecretProvider, SecretProviderConfig, SecretProviderFactory,
            SecretProviderRegistry, SecretStore,
        };
        use zeroize::Zeroizing;

        use super::*;
        use crate::plugins::metadata_common::cache::tests::fetched;

        #[tokio::test]
        async fn audit_events_report_the_cache_and_its_exemptions() {
            let mut config = config();
            config
                .config
                .as_mut()
                .and_then(|value| value.pointer_mut("/request"))
                .and_then(Value::as_object_mut)
                .expect("request config")
                .insert("query".to_owned(), json!({"kind": "{meta.entity_type}"}));
            config.config.as_mut().expect("config")["cache"] = json!({
                "key": [],
                "key_exempt": {"meta.entity_type": "the source ignores it"},
                "scope": {
                    "principal": {"invariant": true, "reason": "public"},
                    "tenant": {"invariant": true, "reason": "public"},
                    "credential": {"invariant": true, "reason": "none attached"}
                }
            });
            let observer = Arc::new(RecordingObserver::default());
            let observer_handle: Arc<dyn CalloutObserver> = observer.clone();
            let compiled = CompiledConfig::compile(&config).expect("compiled config");
            let source = Arc::new(MetadataHttp::with_observer(
                config.clone(),
                compiled,
                observer_handle,
            ));
            let http = Arc::new(
                FakeTransport::new()
                    .respond_with("metadata.example", |_| Ok(json_response("null"))),
            );
            let engine = PolicyEngine::default();
            engine
                .register_handler_for_names::<MetadataFetchHook, _>(
                    source,
                    config,
                    &[HOOK_METADATA_FETCH],
                )
                .expect("register metadata source");
            let transport: Arc<dyn HttpTransport> = http.clone();
            assert!(
                engine.set_http_transport(transport),
                "no transport is installed yet"
            );
            engine.initialize().await.expect("initialize engine");
            for _ in 0..2 {
                let extensions = Extensions {
                    meta: Some(Arc::new(MetaExtension {
                        entity_type: Some("tool".to_owned()),
                        ..MetaExtension::default()
                    })),
                    ..Extensions::default()
                };
                engine
                    .invoke_named::<MetadataFetchHook>(
                        HOOK_METADATA_FETCH,
                        MetadataFetchRequest::new(),
                        extensions,
                        None,
                    )
                    .await;
            }

            assert_eq!(http.call_count(), 1);
            let events = observer.events.lock().expect("recording observer lock");
            let field = |name: &str| -> Vec<_> {
                events
                    .iter()
                    .map(|event| event.get(name).cloned().expect("field"))
                    .collect()
            };
            assert_eq!(field("cache"), [json!("miss"), json!("hit")]);
            assert_eq!(field("cache_key_exemptions"), [json!(1), json!(1)]);
            assert_eq!(field("accepted_status"), [json!(200), json!(200)]);
            assert_eq!(field("response_node_count"), [json!(1), json!(1)]);
        }

        #[tokio::test]
        async fn a_refresh_evicts_what_the_old_secret_fetched() {
            let mut config = config();
            config
                .capabilities
                .insert("read_secret:source-key".to_owned());
            config.config.as_mut().expect("config")["auth"] = json!({
                "kind": "shared_secret",
                "scheme": "bearer",
                "secret": "source-key"
            });
            config.config.as_mut().expect("config")["cache"] = json!({
                "key": [],
                "scope": {
                    "principal": {"invariant": true, "reason": "public"},
                    "tenant": {"invariant": true, "reason": "public"},
                    "credential": "secret.source-key"
                }
            });
            let value = Arc::new(Mutex::new("first".to_owned()));
            let store = secret_store(Arc::clone(&value)).await;
            let compiled = CompiledConfig::compile(&config).expect("compiled config");
            let source = MetadataHttp::new(config, compiled);
            let secret = store.secret("source-key").expect("declared");
            source
                .initialize_with(&InitExtensions::new().with_secret("source-key", secret))
                .await
                .expect("the secret is granted");
            let cache = source.compiled.cache.as_ref().expect("cache");
            let key = cache
                .key(&AttributeBag::new(), Some(0))
                .expect("nothing varies");
            let call: Call = Box::pin(std::future::ready(Ok(fetched(json!(1)))));
            cache.fetch(key, Some(0), None, call).await.1.expect("kept");

            store.refresh().await;
            assert!(cache.retains(&key), "an unchanged secret evicts nothing");
            "second".clone_into(&mut value.lock().expect("value lock"));
            store.refresh().await;
            assert!(!cache.retains(&key), "the old partition is gone");
        }

        // -----------------------------------------------------------------------------
        // Test Utilities
        // -----------------------------------------------------------------------------

        async fn secret_store(value: Arc<Mutex<String>>) -> SecretStore {
            let mut registry = SecretProviderRegistry::new();
            registry.register(Box::new(ScriptedFactory(value)));
            let config = serde_yaml::from_str(
            "providers:\n  p: { kind: scripted }\nvalues:\n  source-key: { provider: p, ref: r }\n",
        )
        .expect("secrets config");
            SecretStore::resolve(&config, &registry)
                .await
                .expect("resolves")
        }

        struct Scripted(Arc<Mutex<String>>);

        #[async_trait]
        impl SecretProvider for Scripted {
            async fn get_secret(&self, _reference: &str) -> Result<Zeroizing<String>, SecretError> {
                Ok(Zeroizing::new(self.0.lock().expect("value lock").clone()))
            }
        }

        struct ScriptedFactory(Arc<Mutex<String>>);

        impl SecretProviderFactory for ScriptedFactory {
            fn kind(&self) -> &'static str {
                "scripted"
            }

            fn build(
                &self,
                _config: &SecretProviderConfig,
            ) -> Result<Arc<dyn SecretProvider>, SecretError> {
                Ok(Arc::new(Scripted(Arc::clone(&self.0))))
            }
        }
    }
}
