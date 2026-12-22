// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The shared harness does what the suites rely on it to do.

use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};

use praxis_policy::{SessionStore, SessionStoreFactory};
use praxis_policy_core::cmf::{CmfHook, ContentPart};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::extensions::Extensions;
use praxis_policy_core::http::{HttpRequest, HttpResponse, HttpTransport, form_urlencode};
use praxis_policy_core::http_testing::FakeTransport;
use praxis_policy_core::identity::{
    HOOK_IDENTITY_RESOLVE, IdentityHook, IdentityPayload, TokenSource,
};
use praxis_policy_plugin_audit_logger::{AuditLoggerFactory, KIND as AUDIT_KIND};
use praxis_policy_test_utils::capture::{self, Events};
use praxis_policy_test_utils::fixtures::{self, CLIENT_SECRET, Fixture};
use praxis_policy_test_utils::host::{Call, RefHost, Stage};
use praxis_policy_test_utils::idp::{
    self, ACCESS_TOKEN_TYPE, CIBA_BACKCHANNEL_URL, CIBA_TOKEN_URL, Ciba, CibaPoll, Exchange,
    Persona, TOKEN_EXCHANGE_URL,
};
use praxis_policy_test_utils::secrets::Planted;
use praxis_policy_test_utils::upstream::Upstream;
use praxis_policy_test_utils::{host, mcp};
use serde_json::{Value, json};

/// Build a lowercase header map for direct transport calls.
fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// Invalid Python int inputs return an RPC error while truthy strings reveal the SSN.
#[test]
fn upstream_matches_python_amount_errors_and_truthiness() {
    let upstream = Upstream::new();
    let headers = HashMap::new();
    for amount in [
        json!(null),
        json!({"value": 25_000}),
        json!([25_000]),
        json!("nope"),
    ] {
        let reply = upstream.call(
            &mcp::tool_call_body(
                1,
                "adjust_compensation",
                &json!({"employee_id": "EMP-001234", "amount": amount}),
            ),
            &headers,
        );
        assert_eq!(reply["error"]["code"], -32_000);
    }

    let reply = upstream.call(
        &mcp::tool_call_body(
            2,
            "get_compensation",
            &json!({"employee_id": "EMP-001234", "include_ssn": "yes"}),
        ),
        &headers,
    );
    let record: Value = serde_json::from_str(
        reply["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("record");
    assert_eq!(record["ssn"], "123-45-6789");
    assert_eq!(
        record["salary"], 125_000,
        "rejected adjustments did not apply"
    );

    let reply = upstream.call(
        &mcp::tool_call_body(
            3,
            "adjust_compensation",
            &json!({"employee_id": "EMP-001234", "amount": "25"}),
        ),
        &headers,
    );
    let applied: Value = serde_json::from_str(
        reply["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("record");
    assert_eq!(applied["new_salary"], 125_025);
}

/// Debugging a planted-secret set shows labels while concealing values.
#[test]
fn planted_debug_never_prints_secret_values() {
    let mut planted = Planted::new();
    planted.plant("client secret", CLIENT_SECRET);
    let rendered = format!("{planted:?}");
    assert!(rendered.contains("client secret"));
    assert!(!rendered.contains(CLIENT_SECRET));
}

const CLIENT_AUTH: &str = "Basic cHJheGlzLWdhdGV3YXk6cHJheGlzLWdhdGV3YXktc2VjcmV0";

/// POST `form` to `url` on `transport` and parse the JSON answer.
async fn post_form(transport: &FakeTransport, url: &str, form: &[(&str, &str)]) -> (u16, Value) {
    post_with_auth(transport, url, form, Some(CLIENT_AUTH)).await
}

/// Post a form to the scripted identity provider with client authentication.
async fn post_with_auth(
    transport: &FakeTransport,
    url: &str,
    form: &[(&str, &str)],
    auth: Option<&str>,
) -> (u16, Value) {
    let mut request = HttpRequest::post(url, form_urlencode(form))
        .header("content-type", "application/x-www-form-urlencoded")
        .expect("content type");
    if let Some(auth) = auth {
        request = request
            .header("authorization", auth)
            .expect("authorization");
    }
    let resp = transport
        .execute(request)
        .await
        .expect("a responder answers");
    let body = serde_json::from_slice(&resp.body).expect("JSON body");
    (resp.status, body)
}

const JWT_CONFIG: &str = r#"
engine_settings:
  dispatch: hooks
plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      role: user
      credential:
        kind: header
        name: X-User-Token
      trusted_issuers:
        - issuer: "https://idp.test/realms/policy-demo"
          audiences: ["praxis-gateway"]
          algorithms: ["RS256"]
          decoding_key:
            kind: jwks_url
            url: "https://idp.test/realms/policy-demo/protocol/openid-connect/certs"
      claim_mapper: standard
  - name: jwt-client
    kind: identity/jwt
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      role: client
      credential:
        kind: header
        name: Authorization
      trusted_issuers:
        - issuer: "https://idp.test/realms/policy-demo"
          audiences: ["praxis-gateway"]
          algorithms: ["RS256"]
          decoding_key:
            kind: jwks_url
            url: "https://idp.test/realms/policy-demo/protocol/openid-connect/certs"
      claim_mapper: standard
"#;

/// Every scripted persona token validates with the JWKS the host serves.
#[tokio::test]
async fn persona_tokens_verify_against_the_published_jwks() {
    let transport =
        Arc::new(FakeTransport::new().json(idp::JWKS_URL, 200, &idp::jwks().to_string()));
    let engine = host::engine(Vec::new());
    let shared: Arc<dyn HttpTransport> = transport.clone();
    engine.set_http_transport(shared);
    engine.load_config_yaml(JWT_CONFIG).expect("load");
    engine
        .initialize()
        .await
        .expect("initialize fetches the JWKS");

    let client = format!("Bearer {}", Persona::HrCopilot.token());
    let minted = idp::claims_of(&Persona::Bob.token()).expect("a JWT");
    assert_eq!(
        (&minted["iss"], &minted["aud"]),
        (&json!(idp::ISSUER), &json!(idp::GATEWAY_AUDIENCE))
    );
    let user = idp::sign(&Persona::Bob.claims());
    let payload =
        IdentityPayload::new(String::new(), TokenSource::Bearer).with_headers(headers(&[
            ("x-user-token", &user),
            ("authorization", &client),
        ]));
    let (result, _bg) = engine
        .invoke_named::<IdentityHook>(HOOK_IDENTITY_RESOLVE, payload, Extensions::default(), None)
        .await;
    assert!(result.continue_processing, "denied: {:?}", result.violation);

    let identity = IdentityPayload::from_pipeline_result(&result).expect("resolved identity");
    let subject = identity.subject.expect("a user subject");
    assert_eq!(subject.id.as_deref(), Some(Persona::Bob.sub()));
    assert_eq!(
        subject.claims.get("preferred_username"),
        Some(&json!(Persona::Bob.username()))
    );
    assert!(subject.roles.contains("hr"), "roles: {:?}", subject.roles);
    assert!(
        subject.permissions.contains("view_ssn"),
        "perms: {:?}",
        subject.permissions
    );
    assert!(subject.teams.contains("hr"), "teams: {:?}", subject.teams);
    assert_eq!(
        subject.claims.get("manager"),
        Some(&json!("alice")),
        "CIBA reads the manager claim as the login_hint"
    );
    assert_eq!(identity.client.expect("a client").client_id, "hr-copilot");
}

/// Exchange replies derive their claims from the request form.
#[tokio::test]
async fn token_exchange_mints_from_the_request_form() {
    let subject_token = Persona::Bob.token();
    let form = [
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "workday-api"),
        ("scope", "read_compensation"),
    ];

    let cases = [
        (
            Exchange::Honest,
            "workday-api",
            Persona::Bob.sub(),
            "read_compensation",
            ACCESS_TOKEN_TYPE,
        ),
        (
            Exchange::BroaderScope,
            "workday-api",
            Persona::Bob.sub(),
            "read_compensation admin",
            ACCESS_TOKEN_TYPE,
        ),
        (
            Exchange::DifferentSubject,
            "workday-api",
            Persona::Eve.sub(),
            "read_compensation",
            ACCESS_TOKEN_TYPE,
        ),
        (
            Exchange::UnexpectedTokenType,
            "workday-api",
            Persona::Bob.sub(),
            "read_compensation",
            "urn:ietf:params:oauth:token-type:id_token",
        ),
        (
            Exchange::WrongAudience,
            "not-workday-api",
            Persona::Bob.sub(),
            "read_compensation",
            ACCESS_TOKEN_TYPE,
        ),
    ];
    for (mode, aud, sub, scope, issued) in cases {
        let transport = mode.install(FakeTransport::new());
        let (status, body) = post_form(&transport, TOKEN_EXCHANGE_URL, &form).await;
        assert_eq!(status, 200, "{mode:?}: {body}");
        assert_eq!(body["issued_token_type"], issued, "{mode:?}");
        assert_eq!(body["scope"], scope, "{mode:?}");
        let claims = idp::claims_of(body["access_token"].as_str().expect("a token"))
            .expect("the minted token is a JWT");
        assert_eq!(claims["aud"], aud, "{mode:?}");
        assert_eq!(claims["sub"], sub, "{mode:?}");
        assert_eq!(claims["preferred_username"], "bob", "{mode:?}");
    }

    let transport = Exchange::Honest.install(FakeTransport::new());
    let (status, body) = post_form(
        &transport,
        TOKEN_EXCHANGE_URL,
        &[("audience", "workday-api")],
    )
    .await;
    assert_eq!((status, &body["error"]), (400, &json!("invalid_request")));
}

/// The scripted OP supports pending, approval and terminal poll results.
#[tokio::test]
async fn ciba_answers_pending_then_approved_then_each_terminal_state() {
    let ciba = Ciba::new();
    let transport = ciba.install(FakeTransport::new());

    let (status, ack) = post_form(
        &transport,
        CIBA_BACKCHANNEL_URL,
        &[("login_hint", "alice"), ("scope", "openid")],
    )
    .await;
    assert_eq!(status, 200, "{ack}");
    let id = ack["auth_req_id"]
        .as_str()
        .expect("an auth_req_id")
        .to_owned();
    assert_eq!(ciba.auth_req_ids(), vec![id.clone()]);

    let poll = [
        ("grant_type", "urn:openid:params:grant-type:ciba"),
        ("auth_req_id", id.as_str()),
    ];
    let (status, body) = post_form(&transport, CIBA_TOKEN_URL, &poll).await;
    assert_eq!(
        (status, &body["error"]),
        (400, &json!("authorization_pending"))
    );

    ciba.set(CibaPoll::Approved {
        approver: "alice".to_owned(),
    });
    let (status, body) = post_form(&transport, CIBA_TOKEN_URL, &poll).await;
    assert_eq!(status, 200, "{body}");
    let claims = idp::claims_of(body["id_token"].as_str().expect("an id_token")).expect("a JWT");
    assert_eq!(claims["preferred_username"], "alice");

    for (state, code) in [
        (CibaPoll::Denied, "access_denied"),
        (CibaPoll::Expired, "expired_token"),
    ] {
        ciba.set(state);
        let (status, body) = post_form(&transport, CIBA_TOKEN_URL, &poll).await;
        assert_eq!((status, &body["error"]), (400, &json!(code)));
    }
}

/// The scripted `IdP` refuses unauthenticated and malformed grants.
#[tokio::test]
async fn the_fake_idp_rejects_missing_auth_and_malformed_grants() {
    let ciba = Ciba::new();
    let transport = ciba.install(Exchange::Honest.install(FakeTransport::new()));
    let token = Persona::Bob.token();
    let exchange = vec![
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token", token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "workday-api"),
    ];
    let backchannel = vec![("login_hint", "alice"), ("scope", "openid")];
    let (status, ack) = post_form(&transport, CIBA_BACKCHANNEL_URL, &backchannel).await;
    assert_eq!(status, 200);
    let id = ack["auth_req_id"].as_str().expect("an issued id");
    let poll = vec![
        ("grant_type", "urn:openid:params:grant-type:ciba"),
        ("auth_req_id", id),
    ];
    ciba.set(CibaPoll::Approved {
        approver: "alice".to_owned(),
    });
    for (url, form) in [
        (TOKEN_EXCHANGE_URL, exchange),
        (CIBA_BACKCHANNEL_URL, backchannel),
        (CIBA_TOKEN_URL, poll),
    ] {
        for auth in [None, Some("Basic d3Jvbmc6d3Jvbmc=")] {
            let (status, body) = post_with_auth(&transport, url, &form, auth).await;
            assert_eq!((status, &body["error"]), (400, &json!("invalid_client")));
        }
        for index in 0..form.len() {
            for replacement in [None, Some("invalid")] {
                if replacement.is_some() && matches!(form[index].0, "audience" | "login_hint") {
                    continue;
                }
                let mut invalid = form.clone();
                if let Some(value) = replacement {
                    invalid[index].1 = value;
                } else {
                    invalid.remove(index);
                }
                let (status, _) = post_form(&transport, url, &invalid).await;
                assert_eq!(status, 400, "{url}: {} = {replacement:?}", form[index].0);
            }
        }
        let (status, _) = post_form(&transport, url, &form).await;
        assert_eq!(status, 200, "valid request to {url}");
    }
    ciba.set_for(
        "unissued",
        CibaPoll::Approved {
            approver: "alice".to_owned(),
        },
    );
    let (status, body) = post_form(
        &transport,
        CIBA_TOKEN_URL,
        &[
            ("grant_type", "urn:openid:params:grant-type:ciba"),
            ("auth_req_id", "unissued"),
        ],
    )
    .await;
    assert_eq!((status, &body["error"]), (400, &json!("invalid_grant")));
}

/// An engine running the audit-logger reference plugin on tool calls,
/// emitting through `tracing` with `source` as a per-test marker.
async fn audit_engine(source: &str) -> Arc<PolicyEngine> {
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(AUDIT_KIND, Box::new(AuditLoggerFactory));
    engine
        .load_config_yaml(&format!(
            "
engine_settings:
  dispatch: hooks
plugins:
  - name: audit-log
    kind: audit/logger
    hooks: [cmf.tool_pre_invoke]
    on_error: ignore
    capabilities: [read_subject]
    config:
      destination: tracing
      source: {source}
"
        ))
        .expect("load");
    engine.initialize().await.expect("initialize");
    engine
}

/// Run one tool invoke whose audit event the capture tests inspect.
async fn audited_call(engine: &PolicyEngine, arguments: Value) {
    let ext = mcp::tool_extensions(
        Extensions::default(),
        "send_email",
        &headers(&[("X-Session-Id", "s-1")]),
        Some("s-1"),
    );
    let (result, _bg) = engine
        .invoke_named::<CmfHook>(
            "cmf.tool_pre_invoke",
            mcp::tool_call("call-1", "send_email", &arguments),
            ext,
            None,
        )
        .await;
    assert!(result.continue_processing, "auditing never blocks");
}

/// The audit records `events` holds, asserting they all carry `source`.
fn sources_of(events: &Events) -> Vec<String> {
    events
        .audit_records()
        .iter()
        .map(|r| r["source"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// A spawned audit event stays in the call capture on one runtime thread.
#[tokio::test]
async fn audit_from_a_spawned_plugin_task_is_captured_on_a_current_thread_runtime() {
    let (events, _guard) = capture::capturing();
    let engine = audit_engine("current-thread").await;
    audited_call(&engine, json!({ "to": "partner@example.com" })).await;

    let records = events.audit_records();
    assert_eq!(records.len(), 1, "logs: {:#?}", events.logs());
    assert_eq!(records[0]["source"], "current-thread");
    assert_eq!(records[0]["entity"]["name"], "send_email");
    assert_eq!(records[0]["tool_call"]["args"]["to"], "partner@example.com");
}

/// A worker thread capture records its own spawned audit event.
#[test]
fn audit_from_a_spawned_plugin_task_is_captured_on_a_multi_thread_runtime() {
    let runtime = capture::multi_thread(2);
    runtime.block_on(async {
        let engine = audit_engine("multi-thread").await;
        audited_call(&engine, json!({ "to": "partner@example.com" })).await;
    });
    assert_eq!(sources_of(runtime.events()), vec!["multi-thread"]);
}

/// Four captures at once, two per runtime flavor, each overlapping the
/// others' invokes. Every one sees exactly its own record.
#[test]
fn parallel_captures_each_see_only_their_own_records() {
    let barrier = Arc::new(Barrier::new(4));
    let threads: Vec<_> = (0..4)
        .map(|i| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let marker = format!("parallel-{i}");
                let body = async {
                    let engine = audit_engine(&marker).await;
                    barrier.wait();
                    audited_call(&engine, json!({ "to": marker })).await;
                };
                let events = if i % 2 == 0 {
                    let (events, _guard) = capture::capturing();
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("runtime")
                        .block_on(body);
                    events
                } else {
                    let runtime = capture::multi_thread(2);
                    runtime.block_on(body);
                    runtime.events().clone()
                };
                (marker, sources_of(&events))
            })
        })
        .collect();
    for thread in threads {
        let (marker, sources) = thread.join().expect("capture thread");
        assert_eq!(sources, vec![marker]);
    }
}

/// The leak assertion inspects audit records as well as returned values.
#[tokio::test]
async fn the_leak_assertion_fails_when_a_planted_secret_reaches_an_audit_record() {
    let token = Persona::Bob.token();
    let mut planted = Planted::new();
    planted.plant("bob user token", token.clone());
    planted.plant("ssn", "123-45-6789");

    let (events, _guard) = capture::capturing();
    let engine = audit_engine("leak").await;
    audited_call(&engine, json!({ "to": "partner@example.com" })).await;
    planted.assert_absent_events(&events);

    audited_call(&engine, json!({ "body": format!("token {token}") })).await;
    let panic =
        std::panic::catch_unwind(AssertUnwindSafe(|| planted.assert_absent_events(&events)))
            .expect_err("the planted token is in an audit record");
    let message = panic.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(
        message.contains("bob user token"),
        "names the label: {message}"
    );
    assert!(!message.contains(&token), "never prints the secret");

    let panic = std::panic::catch_unwind(AssertUnwindSafe(|| {
        planted.assert_absent_json("a response", &json!({ "record": { "ssn": "123-45-6789" } }));
    }))
    .expect_err("nested JSON strings are searched");
    let message = panic.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(message.contains("ssn"), "{message}");
}

/// The upstream log records requests and decodes delegated bearer claims.
#[test]
fn the_upstream_records_calls_and_decodes_bearer_claims() {
    let upstream = Upstream::new().with_result("send_email", json!({ "content": [] }));
    let bearer = format!("Bearer {}", Persona::Bob.token());
    let response = upstream.call(
        &mcp::tool_call_body(
            7,
            "get_compensation",
            &json!({ "employee_id": "EMP-001234", "include_ssn": true }),
        ),
        &headers(&[("Authorization", &bearer)]),
    );
    assert_eq!(response["id"], 7);
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("a text part");
    let record: Value = serde_json::from_str(text).expect("the text part is the record");
    assert_eq!(record["ssn"], "123-45-6789");
    assert_eq!(record["salary"], 125_000);

    let overridden = upstream.call(
        &mcp::tool_call_body(8, "send_email", &json!({})),
        &headers(&[]),
    );
    assert_eq!(overridden["result"], json!({ "content": [] }));
    let unknown = upstream.call(&mcp::tool_call_body(9, "rm_rf", &json!({})), &headers(&[]));
    assert_eq!(unknown["error"]["code"], -32601);

    let seen = upstream.requests();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0].tool, "get_compensation");
    assert_eq!(seen[0].arguments["include_ssn"], true);
    let claims = seen[0]
        .jwt_claims("authorization")
        .expect("a decoded bearer");
    assert_eq!(claims["sub"], Persona::Bob.sub());
    assert!(seen[1].jwt_claims("authorization").is_none());
}

/// MCP helper payloads match the fields the praxis filter expects.
#[test]
fn mcp_builders_match_the_filter_shapes() {
    let ext = mcp::tool_extensions(
        Extensions::default(),
        "get_compensation",
        &headers(&[("X-Session-Id", "s-9")]),
        Some("s-9"),
    );
    let meta = ext.meta.as_deref().expect("meta");
    assert_eq!(meta.entity_type.as_deref(), Some("tool"));
    assert_eq!(meta.entity_name.as_deref(), Some("get_compensation"));
    let http = ext.http.as_deref().expect("http");
    assert_eq!(
        http.request_headers.get("x-session-id").map(String::as_str),
        Some("s-9")
    );
    let agent = ext.agent.as_deref().expect("agent");
    assert_eq!(agent.asserted_session_id.as_deref(), Some("s-9"));
    assert_eq!(
        agent.session_id, None,
        "a request header is never a host session"
    );

    let call = mcp::tool_call("c-1", "get_compensation", &json!({ "employee_id": "E" }));
    let ContentPart::ToolCall { content } = &call.message.content[0] else {
        panic!("a tool call part");
    };
    assert_eq!(content.arguments.get("employee_id"), Some(&json!("E")));

    let result = mcp::tool_result("c-1", "get_compensation", json!({ "ssn": "x" }), false);
    let ContentPart::ToolResult { content } = &result.message.content[0] else {
        panic!("a tool result part");
    };
    assert_eq!(content.content["ssn"], "x");
}

// -----------------------------------------------------------------------------
// The reference host
// -----------------------------------------------------------------------------

/// The Jane Smith record, which `server.py` answers with an SSN when asked.
fn jane_with_ssn() -> Value {
    json!({ "employee_id": "EMP-001234", "include_ssn": true })
}

/// Each policy fixture can initialize the full reference host.
#[tokio::test]
async fn every_fixture_loads_and_initializes() {
    for fixture in Fixture::ALL {
        let host = RefHost::hermetic(fixture).await;
        assert!(
            host.transport().call_count_for(idp::JWKS_URL) >= 1,
            "{}: initialize fetches the JWKS",
            fixture.name()
        );
        assert_eq!(
            host.transport().call_count_for(TOKEN_EXCHANGE_URL),
            0,
            "{}: nothing delegates before a call",
            fixture.name()
        );
    }
}

/// Missing identity material denies before any upstream request.
#[tokio::test]
async fn a_call_without_tokens_is_denied_at_the_identity_gate() {
    for fixture in Fixture::ALL {
        let host = RefHost::hermetic(fixture).await;
        let out = host.call(Call::anonymous("get_compensation")).await;
        let pdp = fixture.name();
        assert_eq!(out.denied_at, Some(Stage::Identity), "{pdp}");
        assert_eq!(
            out.violation_code(),
            Some("auth.missing_credential"),
            "{pdp}"
        );
        assert!(
            out.events.audit_records().is_empty(),
            "{pdp}: no CMF hook ran, so the audit plugin did not"
        );
        assert_eq!(
            host.transport().call_count_for(TOKEN_EXCHANGE_URL),
            0,
            "{pdp}"
        );
        assert!(out.upstream.is_none(), "{pdp}");
        assert!(host.upstream().requests().is_empty(), "{pdp}");
    }
}

/// An allowed call forwards its delegated bearer to the upstream.
#[tokio::test]
async fn an_allowed_call_reaches_the_upstream_with_a_delegated_token() {
    for fixture in Fixture::ALL {
        let pdp = fixture.name();
        let host = RefHost::hermetic(fixture).await;
        let call = Call::new(Persona::Bob, "get_compensation")
            .args(jane_with_ssn())
            .session("s-1");
        let mut planted = call.planted();
        planted.plant("client secret", CLIENT_SECRET);
        let out = host.call(call).await;
        assert!(out.allowed(), "{pdp}: {:?}", out.violation);

        let seen = out.upstream.as_ref().expect("the upstream was called");
        let bearer = seen
            .jwt_claims("authorization")
            .expect("a delegated bearer");
        assert_eq!(bearer["aud"], "workday-api", "{pdp}");
        assert_eq!(bearer["sub"], Persona::Bob.sub(), "{pdp}");
        assert_eq!(bearer["scope"], "read_compensation", "{pdp}");
        assert!(
            !seen.headers.contains_key("x-user-token"),
            "{pdp}: assertions strip the user's own token: {:?}",
            seen.headers.keys()
        );
        assert_eq!(
            seen.headers.get("x-auth-user-id").map(String::as_str),
            Some(Persona::Bob.sub()),
            "{pdp}"
        );
        assert_eq!(seen.arguments["include_ssn"], true, "{pdp}");
        assert_eq!(
            host.transport().call_count_for(TOKEN_EXCHANGE_URL),
            1,
            "{pdp}: the delegator caches nothing by default"
        );

        let record = out.record().expect("the tool's record");
        assert_eq!(record["ssn"], "123-45-6789", "{pdp}: Bob holds view_ssn");
        let audit = out.events.audit_records();
        assert_eq!(audit.len(), 1, "{pdp}");
        assert_eq!(
            audit[0]["delegated_tokens"][0]["audience"], "workday-api",
            "{pdp}"
        );

        let minted = seen.headers["authorization"].trim_start_matches("Bearer ");
        planted.plant("minted workday token", minted);
        out.assert_no_leaks(&planted);
    }
}

#[tokio::test]
async fn a_bare_scheme_prefix_forwards_the_delegated_token_without_a_scheme() {
    let anchor = "      default_outbound_header: \"Authorization\"\n";
    let bare = "      default_outbound_header: \"X-Service-Token\"\n      scheme_prefix: \"\"\n";
    let yaml = Fixture::Cedar.hermetic().replacen(anchor, bare, 1);
    assert_ne!(yaml, Fixture::Cedar.hermetic(), "the anchor matched");
    let host = RefHost::builder()
        .start(&yaml)
        .await
        .expect("the bare-prefix fixture starts");
    let call = Call::new(Persona::Bob, "get_compensation").args(jane_with_ssn());
    let mut planted = call.planted();
    planted.plant("client secret", CLIENT_SECRET);
    let out = host.call(call).await;
    assert!(out.allowed(), "{:?}", out.violation);

    let seen = out.upstream.as_ref().expect("the upstream was called");
    let minted = seen
        .headers
        .get("x-service-token")
        .expect("the delegated token under its configured header");
    assert!(
        !minted.starts_with("Bearer "),
        "an empty prefix sends no scheme: {minted}"
    );
    let claims = seen
        .jwt_claims("x-service-token")
        .expect("the bare value is the minted JWT");
    assert_eq!(claims["aud"], "workday-api");
    assert_eq!(claims["sub"], Persona::Bob.sub());
    assert!(
        !seen.headers.contains_key("authorization"),
        "nothing else carries the delegated token: {:?}",
        seen.headers.keys()
    );

    planted.plant("minted workday token", minted);
    out.assert_no_leaks(&planted);
}

/// A PDP deny retains the violation selected by the fixture.
#[tokio::test]
async fn the_pdp_step_denies_with_the_fixture_violation() {
    for fixture in Fixture::ALL {
        let host = RefHost::hermetic(fixture).await;
        let call = Call::new(Persona::Alice, "search_repos")
            .args(json!({ "repo_name": "partner-sdk", "visibility": "external" }));
        let planted = call.planted();
        let out = host.call(call).await;
        assert_eq!(out.denied_at, Some(Stage::Request), "{}", fixture.name());
        assert_eq!(out.violation_code(), Some(fixture.deny_violation()));
        assert_eq!(host.transport().call_count_for(TOKEN_EXCHANGE_URL), 0);
        assert!(host.upstream().requests().is_empty());
        out.assert_no_leaks(&planted);
    }
}

/// No route names the tool and `dispatch: policy` has no catch-all, so the
/// call passes on identity alone. Nothing delegates, so the agent's own
/// bearer reaches the upstream, while assertions still strip the user token
/// and assert the subject.
#[tokio::test]
async fn an_unknown_tool_passes_on_identity_with_the_global_assertions() {
    for fixture in Fixture::ALL {
        let pdp = fixture.name();
        let host = RefHost::hermetic(fixture).await;
        let call = Call::new(Persona::Bob, "delete_records").args(json!({ "all": true }));
        let planted = call.planted();
        let out = host.call(call).await;
        assert!(out.allowed(), "{pdp}: {:?}", out.violation);
        let seen = out.upstream.as_ref().expect("the upstream was called");
        assert_eq!(seen.tool, "delete_records", "{pdp}");
        let bearer = seen.jwt_claims("authorization").expect("a bearer");
        assert_eq!(
            bearer["azp"], "hr-copilot",
            "{pdp}: the inbound agent token"
        );
        assert!(!seen.headers.contains_key("x-user-token"), "{pdp}");
        assert_eq!(
            seen.headers.get("x-auth-username").map(String::as_str),
            Some("bob"),
            "{pdp}"
        );
        assert_eq!(
            host.transport().call_count_for(TOKEN_EXCHANGE_URL),
            0,
            "{pdp}"
        );
        assert!(
            out.events.audit_records().is_empty(),
            "{pdp}: no route runs audit-log"
        );
        assert_eq!(
            out.response.as_ref().map(|r| r["error"]["code"].clone()),
            Some(json!(-32601)),
            "{pdp}: the upstream's own answer"
        );
        out.assert_no_leaks(&planted);
    }
}

/// Pending approval exposes its protocol code and correlation details.
#[tokio::test]
async fn a_pending_elicitation_carries_its_protocol_code_and_details() {
    let host = RefHost::hermetic(Fixture::Cedar).await;
    let adjust = || {
        Call::new(Persona::Bob, "adjust_compensation")
            .args(json!({ "employee_id": "EMP-001234", "amount": 25_000 }))
    };
    let call = adjust();
    let mut planted = call.planted();
    planted.plant("client secret", CLIENT_SECRET);
    let out = host.call(call).await;
    assert_eq!(out.denied_at, Some(Stage::Request));
    assert_eq!(out.violation_code(), Some("elicitation.pending"));
    assert_eq!(out.proto_error_code(), Some(-32_120));
    assert_eq!(out.detail("approver"), Some(&json!("alice")));
    assert_eq!(out.detail("channel"), Some(&json!("ciba")));
    let id = out
        .detail("elicitation_id")
        .and_then(Value::as_str)
        .expect("an elicitation id")
        .to_owned();
    assert_eq!(
        host.ciba().auth_req_ids(),
        vec![id.clone()],
        "the CIBA auth_req_id is the elicitation id the caller echoes"
    );
    out.assert_no_leaks(&planted);

    let peek = host.call(adjust().elicitation_id(&id).peek()).await;
    assert_eq!(peek.violation_code(), Some("elicitation.pending"));
    assert!(host.upstream().requests().is_empty());
}

/// A secret assertion is visible to the upstream but absent from diagnostics.
#[tokio::test]
async fn a_secret_assertion_reaches_only_the_upstream_in_clear() {
    const KEY: &str = "sk-hr-mcp-0f9e8d7c";
    let host = RefHost::builder()
        .transport(fixtures::vault(FakeTransport::new(), KEY))
        .start(fixtures::SECRET_HEADER)
        .await
        .expect("the secret fixture starts");
    let call = Call::new(Persona::Bob, "get_directory").args(json!({ "department": "hr" }));
    let mut planted = call.planted();
    planted.plant("vault-sourced api key", KEY);
    planted.plant("vault client token", "hvs.ppe-tests");
    let out = host.call(call).await;
    assert!(out.allowed(), "{:?}", out.violation);

    let seen = out.upstream.as_ref().expect("the upstream was called");
    assert_eq!(seen.headers.get("x-api-key").map(String::as_str), Some(KEY));
    assert!(!seen.headers.contains_key("x-user-token"));

    let marker = format!("<redacted secret.{}>", fixtures::SECRET_NAME);
    let views = host.header_views();
    let hooks: Vec<&str> = views.iter().map(|(hook, _)| hook.as_str()).collect();
    assert_eq!(hooks, ["cmf.tool_pre_invoke", "cmf.tool_post_invoke"]);
    assert!(
        !views[0].1.contains_key("x-api-key"),
        "a pre-invoke plugin runs before the contract renders: {:?}",
        views[0].1
    );
    assert_eq!(
        views[1].1.get("x-api-key"),
        Some(&marker),
        "a later hook sees the marker, not the value"
    );
    let mut key_only = Planted::new();
    key_only.plant("vault-sourced api key", KEY);
    for (hook, headers) in &views {
        key_only.assert_absent_json(hook, &json!(headers));
    }
    assert_eq!(out.events.audit_records().len(), 1);
    out.assert_no_leaks(&planted);
}

/// A session store that cannot be reached, standing in for an outage.
struct Unreachable;

impl SessionStoreFactory for Unreachable {
    fn kind(&self) -> &str {
        "test/unreachable"
    }

    fn build(
        &self,
        _config: &serde_yaml::Value,
    ) -> Result<Arc<dyn SessionStore>, Box<dyn std::error::Error + Send + Sync>> {
        Err("session store unreachable".into())
    }
}

/// A custom session store registered by the builder loads by kind.
#[tokio::test]
async fn a_builder_session_store_is_selectable_by_kind() {
    let yaml = Fixture::Cedar.hermetic().replacen(
        "\nroutes:",
        "\n  session_store:\n    kind: test/unreachable\n\nroutes:",
        1,
    );
    let err = RefHost::builder()
        .session_store(Arc::new(Unreachable))
        .start(&yaml)
        .await
        .expect_err("the store fails to build");
    assert!(
        err.to_string().contains("session store unreachable"),
        "{err}"
    );
}

/// The response hook receives the request session for policy evaluation.
#[tokio::test]
async fn http_response_policy_loads_the_request_session() {
    let yaml = Fixture::Cedar.hermetic().replacen("global:\n", r#"global:
  authorization:
    post_invocation:
      - "http.status == 200 & security.labels contains 'secret': deny('tainted response', 'response_tainted')"
"#, 1);
    let host = RefHost::builder()
        .start(&yaml)
        .await
        .expect("response policy");
    for (tool, session, denied) in [
        ("get_directory", "response-session", false),
        ("get_compensation", "response-session", true),
        ("get_directory", "response-session", true),
        ("get_directory", "fresh-session", false),
    ] {
        let call = Call::new(Persona::Bob, tool)
            .args(jane_with_ssn())
            .session(session);
        let planted = call.planted();
        let out = host.call(call).await;
        assert_eq!(
            out.denied_at,
            denied.then_some(Stage::Response),
            "{tool}: {:?}",
            out.violation
        );
        assert_eq!(out.violation_code(), denied.then_some("response_tainted"));
        assert!(out.upstream.is_some());
        out.assert_no_leaks(&planted);
    }
}

/// A depth limit holds against the `act` chain an inbound token carries.
#[tokio::test]
async fn delegation_depth_limit_reads_the_act_chain_of_the_user_token() {
    let yaml = Fixture::Cedar.hermetic().replacen(
        "  - tool: send_email\n    authorization:\n      pre_invocation:\n",
        "  - tool: send_email\n    authorization:\n      pre_invocation:\n        \
         - \"delegation.depth > 1: deny('delegation too deep', 'delegation_too_deep')\"\n",
        1,
    );
    assert!(yaml.contains("delegation_too_deep"), "the rule is in place");
    let host = RefHost::builder().start(&yaml).await.expect("depth policy");
    let agent = Persona::HrCopilot.token();
    let with_act = |act: Option<Value>| {
        let mut claims = Persona::Bob.claims();
        if let Some(act) = act {
            claims["act"] = act;
        }
        idp::sign(&claims)
    };
    let direct = with_act(None);
    let one_hop = with_act(Some(json!({"sub": "hr-copilot"})));
    let two_hops = with_act(Some(
        json!({"sub": "hr-copilot", "act": {"sub": "planner"}}),
    ));
    let email = json!({
        "to": "partner@example.com",
        "subject": "FYI",
        "body": "Quarterly planning notes, nothing sensitive here.",
    });

    for (token, denied) in [(&direct, false), (&one_hop, false), (&two_hops, true)] {
        let call = Call::with_tokens("send_email", token, &agent).args(email.clone());
        let planted = call.planted();
        let out = host.call(call).await;
        assert_eq!(
            out.denied_at,
            denied.then_some(Stage::Request),
            "{:?}",
            out.violation
        );
        assert_eq!(
            out.violation_code(),
            denied.then_some("delegation_too_deep")
        );
        assert_eq!(
            out.upstream.is_some(),
            !denied,
            "a deny reaches no upstream"
        );
        out.assert_no_leaks(&planted);
    }
}

/// Run `rule` on `send_email` for Bob's token with each `act`, expecting each
/// call to be denied at the request or reach the upstream.
async fn send_email_under(rule: &str, cases: &[(Option<Value>, bool)]) {
    let yaml = Fixture::Cedar.hermetic().replacen(
        "  - tool: send_email\n    authorization:\n      pre_invocation:\n",
        &format!(
            "  - tool: send_email\n    authorization:\n      pre_invocation:\n        - \"{rule}\"\n"
        ),
        1,
    );
    assert!(yaml.contains(rule), "the rule is in place");
    let host = RefHost::builder()
        .start(&yaml)
        .await
        .expect("delegation policy");
    let agent = Persona::HrCopilot.token();
    let email = json!({
        "to": "partner@example.com",
        "subject": "FYI",
        "body": "Quarterly planning notes, nothing sensitive here.",
    });

    for (act, denied) in cases {
        let mut claims = Persona::Bob.claims();
        if let Some(act) = act {
            claims["act"] = act.clone();
        }
        let token = idp::sign(&claims);
        let call = Call::with_tokens("send_email", &token, &agent).args(email.clone());
        let planted = call.planted();
        let out = host.call(call).await;
        assert_eq!(
            out.denied_at,
            denied.then_some(Stage::Request),
            "{rule} with act {act:?}: {:?}",
            out.violation
        );
        assert_eq!(
            out.upstream.is_some(),
            !denied,
            "a deny reaches no upstream"
        );
        out.assert_no_leaks(&planted);
    }
}

/// The documented actor rule admits only the named current actor. A direct
/// call has no actor, so it is refused too.
#[tokio::test]
async fn an_actor_rule_admits_only_the_named_current_actor() {
    send_email_under(
        "require(delegation.actor_subject_id == 'hr-copilot')",
        &[
            (Some(json!({"sub": "hr-copilot"})), false),
            (Some(json!({"sub": "planner"})), true),
            (
                Some(json!({"sub": "planner", "act": {"sub": "hr-copilot"}})),
                true,
            ),
            (None, true),
        ],
    )
    .await;
}

/// A direct call carries no `delegation.depth`, so a bare depth requirement
/// refuses it and the documented guard admits it.
#[tokio::test]
async fn a_depth_requirement_needs_the_delegated_guard_for_direct_calls() {
    let one_hop = json!({"sub": "hr-copilot"});
    let two_hops = json!({"sub": "hr-copilot", "act": {"sub": "planner"}});
    send_email_under(
        "require(delegation.depth <= 1)",
        &[(None, true), (Some(one_hop.clone()), false)],
    )
    .await;
    send_email_under(
        "require(!delegated | delegation.depth <= 1)",
        &[
            (None, false),
            (Some(one_hop), false),
            (Some(two_hops), true),
        ],
    )
    .await;
}

/// Add a recorded token to the secrets checked against an outcome.
fn assert_recorded_token(out: &mut host::Outcome, token: &str, label: &str) {
    out.response_headers
        .insert("x-leak".to_owned(), token.to_owned());
    let panic = std::panic::catch_unwind(AssertUnwindSafe(|| out.assert_no_leaks(&Planted::new())))
        .expect_err("dependency token must be planted automatically");
    let message = panic.downcast_ref::<String>().expect("assertion message");
    assert!(message.contains(label), "the failure names the token label");
    assert!(
        !message.contains(token),
        "the failure must not print the token"
    );
    out.response_headers.remove("x-leak");
}

/// Script one endpoint with a fixed JSON response.
fn fixed_reply(url: &str, body: Value) -> FakeTransport {
    let body = body.to_string();
    FakeTransport::new().respond_with(url, move |_| {
        Ok(HttpResponse::new(200, body.clone().into()))
    })
}

/// CIBA tokens from earlier calls remain in later leak checks.
#[tokio::test]
async fn leak_checks_retain_ciba_tokens_across_calls() {
    let access = "ciba-access-secret-180";
    let refresh = "ciba-refresh-secret-180";
    let id_token = Persona::Alice.token();
    let approved = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&approved);
    let tokens = json!({"access_token": access, "id_token": id_token,
        "refresh_token": refresh, "token_type": "Bearer"})
    .to_string();
    let transport = FakeTransport::new().respond_with(CIBA_TOKEN_URL, move |_| {
        let (status, body) = if flag.load(Ordering::SeqCst) {
            (200, tokens.clone())
        } else {
            (400, json!({"error": "authorization_pending"}).to_string())
        };
        Ok(HttpResponse::new(status, body.into()))
    });
    let host = RefHost::builder()
        .transport(transport)
        .start(Fixture::Cedar.hermetic())
        .await
        .expect("CIBA fixture");
    let call = Call::new(Persona::Bob, "adjust_compensation")
        .args(json!({"employee_id": "EMP-001234", "amount": 25_000}));
    let pending = host.call(call.clone()).await;
    let id = pending
        .detail("elicitation_id")
        .and_then(Value::as_str)
        .expect("pending id");
    approved.store(true, Ordering::SeqCst);
    let mut approved = host.call(call.elicitation_id(id).peek()).await;
    assert_eq!(approved.violation_code(), Some("elicitation.approved"));
    approved.assert_no_leaks(&Planted::new());
    assert!(host.upstream().requests().is_empty());
    for (token, label) in [
        (access, "access_token"),
        (id_token.as_str(), "id_token"),
        (refresh, "refresh_token"),
    ] {
        assert_recorded_token(&mut approved, token, label);
    }
    let mut later = host.call(Call::new(Persona::Bob, "get_directory")).await;
    assert!(later.allowed());
    assert_recorded_token(&mut later, access, "access_token");
}

/// A token minted before a deny remains subject to leak checks.
#[tokio::test]
async fn leak_checks_include_tokens_minted_before_a_denial() {
    let minted = "minted-before-denial-180";
    let host = RefHost::builder()
        .transport(fixed_reply(
            TOKEN_EXCHANGE_URL,
            json!({"access_token": minted, "token_type": "Bearer", "scope": "read_directory"}),
        ))
        .start(Fixture::Cedar.hermetic())
        .await
        .expect("exchange fixture");
    let mut out = host
        .call(Call::new(Persona::Bob, "get_compensation").args(jane_with_ssn()))
        .await;
    assert_eq!(out.violation_code(), Some("delegation.scope_too_broad"));
    assert!(out.upstream.is_none());
    out.assert_no_leaks(&Planted::new());
    assert_recorded_token(&mut out, minted, "access_token");
}

/// The agent's token bound to the foreign key, which signs its RS256 proofs.
const DPOP_CONFIG: &str = r#"
engine_settings:
  dispatch: policy
plugins:
  - name: jwt-client
    kind: identity/jwt
    hooks: [identity.resolve]
    capabilities: [perform_http, read_headers]
    config:
      role: client
      credential:
        kind: header
        name: Authorization
      trusted_issuers:
        - issuer: "https://idp.test/realms/policy-demo"
          audiences: ["praxis-gateway"]
          algorithms: ["RS256"]
          decoding_key:
            kind: jwks_url
            url: "https://idp.test/realms/policy-demo/protocol/openid-connect/certs"
          dpop:
            mode: required
            algorithms: ["RS256"]
            external_base_url: "https://gateway.test"
      claim_mapper: standard
global:
  authentication:
    - jwt-client
"#;

/// The host resolves identity at the HTTP gate and again at the tool with one
/// context table, so one proof serves both; a second request cannot reuse it.
#[tokio::test]
async fn a_dpop_bound_call_resolves_at_the_gate_and_the_tool_with_one_proof() {
    use praxis_policy_builtins::plugins::identity_jwt::dpop::{access_token_hash, jwk_thumbprint};

    let host = RefHost::builder()
        .start(DPOP_CONFIG)
        .await
        .expect("DPoP fixture");
    let key = idp::foreign_jwk("agent-key");
    let mut claims = Persona::HrCopilot.claims();
    claims["cnf"] = json!({ "jkt": jwk_thumbprint(&key).expect("thumbprint") });
    let token = idp::sign(&claims);
    let proof = idp::forge(
        &json!({ "typ": "dpop+jwt", "alg": "RS256", "jwk": key }),
        &json!({
            "htm": "POST",
            "htu": "https://gateway.test/mcp",
            "iat": claims["iat"],
            "jti": "host-dpop-1",
            "ath": access_token_hash(&token).expect("ath"),
        }),
        idp::Signer::Foreign,
    );
    let call = Call::anonymous("delete_records")
        .header("authorization", &format!("DPoP {token}"))
        .header("dpop", &proof);

    let out = host.call(call.clone()).await;
    assert!(
        out.allowed(),
        "the tool resolution reuses the gate's proof: {:?}",
        out.violation
    );
    let replay = host.call(call).await;
    assert_eq!(
        replay.denied_at,
        Some(Stage::Identity),
        "the replayed call is denied at the identity stage"
    );
    assert_eq!(
        replay.violation_code(),
        Some("auth.dpop_replay"),
        "the replay carries the DPoP replay code"
    );
}

const HS256_SECRET: &str = "test-secret-at-least-32-bytes-long!!";

const COOKIE_CONFIG: &str = r#"
engine_settings:
  dispatch: hooks
plugins:
  - name: jwt-cookie
    kind: identity/jwt
    hooks: [identity.resolve]
    config:
      role: user
      credential:
        kind: cookie
        name: __Host-jwt
      trusted_issuers:
        - issuer: "https://idp.test/realms/policy-demo"
          audiences: ["praxis-gateway"]
          algorithms: ["HS256"]
          decoding_key:
            kind: secret
            secret: "test-secret-at-least-32-bytes-long!!"
      claim_mapper: standard
"#;

const QUERY_PARAM_CONFIG: &str = r#"
engine_settings:
  dispatch: hooks
plugins:
  - name: jwt-query
    kind: identity/jwt
    hooks: [identity.resolve]
    capabilities: [read_query]
    config:
      role: user
      credential:
        kind: query_param
        name: access_token
      trusted_issuers:
        - issuer: "https://idp.test/realms/policy-demo"
          audiences: ["praxis-gateway"]
          algorithms: ["HS256"]
          decoding_key:
            kind: secret
            secret: "test-secret-at-least-32-bytes-long!!"
      claim_mapper: standard
"#;

fn hs256_token(claims: &Value) -> String {
    idp::forge(
        &json!({"alg": "HS256", "typ": "JWT"}),
        claims,
        idp::Signer::Hs256(HS256_SECRET.as_bytes()),
    )
}

fn standard_claims() -> Value {
    json!({
        "iss": idp::ISSUER,
        "aud": idp::GATEWAY_AUDIENCE,
        "sub": "cookie-user",
        "preferred_username": "cookie-user",
        "exp": 4_102_444_800_u64,
    })
}

#[tokio::test]
async fn cookie_credential_resolves_identity() {
    let engine = host::engine(Vec::new());
    engine.load_config_yaml(COOKIE_CONFIG).expect("load");
    engine.initialize().await.expect("initialize");

    let token = hs256_token(&standard_claims());
    let payload = IdentityPayload::new(String::new(), TokenSource::Bearer)
        .with_headers(headers(&[("cookie", &format!("__Host-jwt={token}"))]));
    let (result, _bg) = engine
        .invoke_named::<IdentityHook>(HOOK_IDENTITY_RESOLVE, payload, Extensions::default(), None)
        .await;
    assert!(result.continue_processing, "denied: {:?}", result.violation);

    let identity = IdentityPayload::from_pipeline_result(&result).expect("resolved identity");
    let subject = identity.subject.expect("a user subject");
    assert_eq!(subject.id.as_deref(), Some("cookie-user"));
}

#[tokio::test]
async fn query_param_credential_resolves_identity() {
    use praxis_policy_core::extensions::HttpExtension;

    let engine = host::engine(Vec::new());
    engine.load_config_yaml(QUERY_PARAM_CONFIG).expect("load");
    engine.initialize().await.expect("initialize");

    let token = hs256_token(&standard_claims());
    let payload = IdentityPayload::new(String::new(), TokenSource::Bearer);
    let ext = Extensions {
        http: Some(std::sync::Arc::new(HttpExtension {
            query: Some(format!("access_token={token}")),
            ..Default::default()
        })),
        ..Default::default()
    };
    let (result, _bg) = engine
        .invoke_named::<IdentityHook>(HOOK_IDENTITY_RESOLVE, payload, ext, None)
        .await;
    assert!(result.continue_processing, "denied: {:?}", result.violation);

    let identity = IdentityPayload::from_pipeline_result(&result).expect("resolved identity");
    let subject = identity.subject.expect("a user subject");
    assert_eq!(subject.id.as_deref(), Some("cookie-user"));
}

mod query_identity_and_policy {
    use super::*;
    use praxis_policy_core::cmf::constants::{ENTITY_HTTP, ENTITY_NAME_GLOBAL};
    use praxis_policy_core::extensions::{HttpExtension, MetaExtension};
    use praxis_policy_core::http_hook::{HOOK_HTTP_REQUEST, HttpHook, HttpPayload};

    fn query_ext(query: Option<String>) -> Extensions {
        let meta = MetaExtension {
            entity_type: Some(ENTITY_HTTP.to_owned()),
            entity_name: Some(ENTITY_NAME_GLOBAL.to_owned()),
            ..Default::default()
        };
        Extensions {
            http: Some(std::sync::Arc::new(HttpExtension {
                method: Some("GET".to_owned()),
                path: Some("/query-auth".to_owned()),
                query,
                ..Default::default()
            })),
            meta: Some(std::sync::Arc::new(meta)),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn identity_resolves_from_query_param() {
        let engine = host::engine(Vec::new());
        engine.load_config_yaml(QUERY_PARAM_CONFIG).expect("load");
        engine.initialize().await.expect("initialize");

        let token = hs256_token(&standard_claims());
        let qs = format!("access_token={token}&format=json");
        let payload = IdentityPayload::new(String::new(), TokenSource::Bearer);
        let ext = query_ext(Some(qs));
        let (result, _bg) = engine
            .invoke_named::<IdentityHook>(HOOK_IDENTITY_RESOLVE, payload, ext, None)
            .await;
        assert!(result.continue_processing, "denied: {:?}", result.violation);

        let identity = IdentityPayload::from_pipeline_result(&result).expect("resolved identity");
        let subject = identity.subject.as_ref().expect("a user subject");
        assert_eq!(subject.id.as_deref(), Some("cookie-user"));

        let pipeline_ext = result
            .modified_extensions
            .clone()
            .expect("identity result carries the request extensions");
        let policy_ext = identity.apply_to_extensions(pipeline_ext);
        let http = policy_ext
            .http
            .as_ref()
            .expect("HttpExtension survives apply_to_extensions");
        assert!(
            http.query
                .as_ref()
                .is_some_and(|q| q.contains("format=json")),
            "policy must see the full query for http.query predicates"
        );
    }

    #[tokio::test]
    async fn no_query_rejects_as_missing() {
        let engine = host::engine(Vec::new());
        engine.load_config_yaml(QUERY_PARAM_CONFIG).expect("load");
        engine.initialize().await.expect("initialize");

        let payload = IdentityPayload::new(String::new(), TokenSource::Bearer);
        let (result, _bg) = engine
            .invoke_named::<IdentityHook>(HOOK_IDENTITY_RESOLVE, payload, query_ext(None), None)
            .await;
        assert!(!result.continue_processing);
        let v = result.violation.expect("violation surfaced");
        assert_eq!(v.code, "auth.missing_credential");
    }

    #[tokio::test]
    async fn bare_question_mark_rejects_as_missing() {
        let engine = host::engine(Vec::new());
        engine.load_config_yaml(QUERY_PARAM_CONFIG).expect("load");
        engine.initialize().await.expect("initialize");

        let payload = IdentityPayload::new(String::new(), TokenSource::Bearer);
        let (result, _bg) = engine
            .invoke_named::<IdentityHook>(
                HOOK_IDENTITY_RESOLVE,
                payload,
                query_ext(Some(String::new())),
                None,
            )
            .await;
        assert!(!result.continue_processing);
        let v = result.violation.expect("violation surfaced");
        assert_eq!(v.code, "auth.missing_credential");
    }

    #[tokio::test]
    async fn extra_params_identity_resolves_policy_sees_full_query() {
        let engine = host::engine(Vec::new());
        engine.load_config_yaml(QUERY_PARAM_CONFIG).expect("load");
        engine.initialize().await.expect("initialize");

        let token = hs256_token(&standard_claims());
        let qs = format!("page=2&access_token={token}&limit=50");
        let payload = IdentityPayload::new(String::new(), TokenSource::Bearer);
        let ext = query_ext(Some(qs));
        let (result, _bg) = engine
            .invoke_named::<IdentityHook>(HOOK_IDENTITY_RESOLVE, payload, ext, None)
            .await;
        assert!(result.continue_processing, "denied: {:?}", result.violation);

        let identity = IdentityPayload::from_pipeline_result(&result).expect("resolved identity");
        assert!(identity.subject.is_some());

        let pipeline_ext = result
            .modified_extensions
            .clone()
            .expect("identity result carries the request extensions");
        let policy_ext = identity.apply_to_extensions(pipeline_ext);
        let http = policy_ext.http.as_ref().expect("http present");
        assert!(http.query.as_ref().is_some_and(|q| q.contains("page=2")));
        assert!(http.query.as_ref().is_some_and(|q| q.contains("limit=50")));
    }

    #[tokio::test]
    async fn policy_reads_the_query_carried_through_identity_resolution() {
        let identity_engine = host::engine(Vec::new());
        identity_engine
            .load_config_yaml(QUERY_PARAM_CONFIG)
            .expect("load identity config");
        identity_engine
            .initialize()
            .await
            .expect("initialize identity");

        let token = hs256_token(&standard_claims());
        let matching_query = format!("access_token={token}&format=json");
        let policy_engine = host::engine(Vec::new());
        policy_engine
            .load_config_yaml(&format!(
                "engine_settings:\n  dispatch: policy\nroutes:\n  - http:\n      path: /query-auth\n    authorization:\n      pre_invocation:\n        - \"http.query == '{matching_query}': deny\"\n"
            ))
            .expect("load query policy");
        policy_engine.initialize().await.expect("initialize policy");

        for (query, should_deny) in [
            (matching_query, true),
            (format!("access_token={token}&format=xml"), false),
        ] {
            let payload = IdentityPayload::new(String::new(), TokenSource::Bearer);
            let (identity_result, _bg) = identity_engine
                .invoke_named::<IdentityHook>(
                    HOOK_IDENTITY_RESOLVE,
                    payload,
                    query_ext(Some(query)),
                    None,
                )
                .await;
            assert!(
                identity_result.continue_processing,
                "identity denied: {:?}",
                identity_result.violation
            );
            let identity =
                IdentityPayload::from_pipeline_result(&identity_result).expect("resolved identity");
            let pipeline_ext = identity_result
                .modified_extensions
                .expect("identity result carries the request extensions");
            let policy_ext = identity.apply_to_extensions(pipeline_ext);
            let (policy_result, _bg) = policy_engine
                .invoke_named::<HttpHook>(HOOK_HTTP_REQUEST, HttpPayload, policy_ext, None)
                .await;
            assert_eq!(
                !policy_result.continue_processing,
                should_deny,
                "http.query predicate selected the wrong outcome; code: {:?}",
                policy_result.violation.as_ref().map(|v| v.code.as_str())
            );
        }
    }

    #[tokio::test]
    async fn denied_request_diagnostics_do_not_leak_token() {
        let engine = host::engine(Vec::new());
        engine.load_config_yaml(QUERY_PARAM_CONFIG).expect("load");
        engine.initialize().await.expect("initialize");

        let token = idp::forge(
            &json!({"alg": "HS256", "typ": "JWT"}),
            &json!({
                "iss": "https://evil.example",
                "aud": "praxis-gateway",
                "sub": "attacker",
                "exp": 4_102_444_800_u64,
            }),
            idp::Signer::Hs256(HS256_SECRET.as_bytes()),
        );
        let qs = format!("access_token={token}");
        let payload = IdentityPayload::new(String::new(), TokenSource::Bearer);
        let (result, _bg) = engine
            .invoke_named::<IdentityHook>(HOOK_IDENTITY_RESOLVE, payload, query_ext(Some(qs)), None)
            .await;
        assert!(!result.continue_processing);
        let v = result.violation.expect("violation surfaced");
        assert!(
            !v.reason.contains(&token),
            "the raw token must not appear in denial diagnostics: {}",
            v.reason,
        );
    }

    #[tokio::test]
    async fn http_extension_debug_and_serialize_redact_query() {
        let token = hs256_token(&standard_claims());
        let qs = format!("access_token={token}");
        let http = HttpExtension {
            query: Some(qs),
            ..Default::default()
        };
        let debug = format!("{http:?}");
        let json = serde_json::to_string(&http).expect("serialize HttpExtension");
        for output in [&debug, &json] {
            assert!(
                !output.contains(&token),
                "token leaked into output: {output}"
            );
            assert!(output.contains("[REDACTED]"), "missing redaction: {output}");
        }
    }
}

mod query_capability_isolation {
    use praxis_policy_core::extensions::HttpExtension;
    use praxis_policy_core::extensions::filter::filter_extensions;
    use praxis_policy_core::hooks::payload::Extensions;
    use std::collections::HashSet;
    use std::sync::Arc;

    fn http_ext_with_query() -> Extensions {
        let mut http = HttpExtension::default();
        http.set_request_header("x-request-id", "123");
        http.method = Some("GET".to_owned());
        http.path = Some("/api/data".to_owned());
        http.query = Some("access_token=secret&format=json".to_owned());
        Extensions {
            http: Some(Arc::new(http)),
            ..Default::default()
        }
    }

    #[test]
    fn read_query_without_read_headers_sees_query_only() {
        let ext = http_ext_with_query();
        let caps: HashSet<String> = ["read_query".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        let http = filtered.http.as_ref().expect("read_query grants HTTP");
        assert_eq!(
            http.query.as_deref(),
            Some("access_token=secret&format=json"),
        );
        assert!(http.request_headers.is_empty());
        assert!(http.method.is_none());
        assert!(http.path.is_none());
    }

    #[test]
    fn read_headers_without_read_query_hides_query() {
        let ext = http_ext_with_query();
        let caps: HashSet<String> = ["read_headers".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        let http = filtered.http.as_ref().expect("read_headers grants HTTP");
        assert_eq!(http.query, None, "query must be hidden without read_query");
        assert_eq!(http.get_request_header("x-request-id"), Some("123"));
        assert_eq!(http.method.as_deref(), Some("GET"));
    }

    #[test]
    fn both_capabilities_expose_everything() {
        let ext = http_ext_with_query();
        let caps: HashSet<String> = ["read_headers".to_owned(), "read_query".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        let http = filtered.http.as_ref().expect("both grant HTTP");
        assert_eq!(
            http.query.as_deref(),
            Some("access_token=secret&format=json"),
        );
        assert_eq!(http.get_request_header("x-request-id"), Some("123"));
        assert_eq!(http.method.as_deref(), Some("GET"));
    }

    #[test]
    fn serialized_roundtrip_redacts_query_even_with_read_query() {
        let ext = http_ext_with_query();
        let caps: HashSet<String> = ["read_query".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        let http = filtered.http.as_ref().expect("read_query grants HTTP");

        assert_eq!(
            http.query.as_deref(),
            Some("access_token=secret&format=json"),
        );

        let json = serde_json::to_string(http.as_ref()).expect("serialize HttpExtension");
        assert!(!json.contains("secret"), "token leaked in JSON: {json}");
        let back: HttpExtension = serde_json::from_str(&json).expect("deserialize HttpExtension");
        assert_eq!(
            back.query.as_deref(),
            Some("[REDACTED]"),
            "round-trip must recover the placeholder, not the value"
        );
    }
}

/// Load a document with one CIBA plugin whose `store` is omitted for `None`.
fn load_ciba_store(store: Option<&str>, global: &str) -> Result<(), String> {
    let engine = Arc::new(PolicyEngine::default());
    praxis_policy::install_builtins(&engine);
    let store = store.map_or(String::new(), |s| format!("      store: {s}\n"));
    engine
        .load_config_yaml(&format!(
            "
plugins:
  - name: manager-approver
    kind: elicitation/ciba
    hooks: [elicit]
    capabilities: [perform_http]
    config:
      backchannel_endpoint: https://idp.example/ciba/auth
      token_endpoint: https://idp.example/token
      client_id: praxis-policy-gateway
      client_secret_source: {{ kind: literal, secret: shh }}
{store}routes:
  - tool: approve_raise
    authorization:
      pre_invocation:
        - 'require_approval(manager-approver, from: claim.manager, purpose: \"Approve\")'
{global}"
        ))
        .map_err(|e| e.to_string())
}

const VALKEY_GLOBAL: &str =
    "global:\n  session_store:\n    kind: valkey\n    endpoint: localhost:6379\n";

#[test]
fn an_omitted_ciba_store_fails_even_with_a_valkey_session_store() {
    for global in ["", VALKEY_GLOBAL] {
        let err = load_ciba_store(None, global).expect_err("store choice is required");
        assert!(err.contains("store"), "global={global:?}: {err}");
    }
}

#[test]
fn an_explicit_memory_store_loads() {
    load_ciba_store(Some("{ kind: memory }"), "").expect("load");
}

#[test]
fn a_ciba_store_can_reference_the_valkey_session_store() {
    load_ciba_store(
        Some("{ kind: valkey, connection: session_store, key_prefix: ciba:v1, password: ciba-secret }"),
        VALKEY_GLOBAL,
    )
    .expect("the reference resolves against global.session_store");
}

#[test]
fn a_ciba_store_reference_without_a_valkey_session_store_fails_to_load() {
    let err = load_ciba_store(Some("{ kind: valkey, connection: session_store }"), "")
        .expect_err("nothing to reference");
    assert!(
        err.contains("manager-approver") && err.contains("global.session_store"),
        "{err}"
    );
}
