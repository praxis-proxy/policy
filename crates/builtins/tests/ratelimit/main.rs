// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The embedded Limitador plugin, dispatched from `rate_limits:` on the
//! pre-identity, post-identity, llm-input, and llm-output rate-limit hooks.

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "integration tests inspect the rate-limit decision"
)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use praxis_policy_apl_cmf::constants::{DETAIL_HTTP_HEADERS, DETAIL_HTTP_STATUS};
use praxis_policy_apl_runtime::{AplOptions, DispatchCache, MemorySessionStore, register_apl};
use praxis_policy_builtins::plugins::ratelimit::{
    CODE_CHECK_FAILED, CODE_EXCEEDED, CODE_MISSING_ATTRIBUTE, CODE_NO_HTTP_METHOD,
    CODE_NO_IDENTITY, CODE_UNSUPPORTED_ATTRIBUTE, DETAIL_LIMIT, DETAIL_REMAINING,
    DETAIL_RETRY_AFTER_SECONDS, DETAIL_WINDOW_SECONDS, KIND, RateLimitFactory,
};
use praxis_policy_core::cmf::constants::{
    ENTITY_HTTP, ENTITY_LLM, ENTITY_NAME_GLOBAL, ENTITY_TOOL,
};
use praxis_policy_core::cmf::{CmfHook, Message, MessagePayload, Role};
use praxis_policy_core::context::PluginContextTable;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::{PluginError, PluginViolation};
#[cfg(feature = "fips")]
use praxis_policy_core::extensions::llm::{
    LlmInstruction, LlmInstructionRole, LlmRequest, LlmRequestParts,
};
use praxis_policy_core::extensions::{
    CompletionExtension, Extensions, HttpExtension, LLMExtension, MetaExtension, SecurityExtension,
    SubjectExtension, TokenUsage,
};
use praxis_policy_core::factory::PluginFactory as _;
use praxis_policy_core::http_hook::{HttpHook, HttpPayload};
use praxis_policy_core::plugin::PluginConfig;
use praxis_policy_core::ratelimit_hook::{
    HOOK_RATELIMIT_LLM_INPUT, HOOK_RATELIMIT_LLM_OUTPUT, HOOK_RATELIMIT_POST_IDENTITY,
    HOOK_RATELIMIT_PRE_IDENTITY,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

#[cfg(feature = "fips")]
const CRYPTO_FAILURE_INSTRUCTION: &str = "private instruction for crypto failure coverage";

const POLICY: &str = r#"
plugins:
  - name: app-ratelimit
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject, read_headers]
    config:
      namespace: toystore
      counter_capacity: 1000
      limits:
        - max: 5
          seconds: 60
          conditions: ["subject_id == 'alice'", "http_method == 'GET'"]
        - max: 2
          seconds: 60
          conditions: ["subject_id == 'bob'", "http_method == 'GET'"]
global:
  rate_limits: [app-ratelimit]
"#;

const CLAIM_POLICY: &str = r#"
plugins:
  - name: app-ratelimit
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject, read_claims, read_headers]
    config:
      namespace: claim-demo
      bindings:
        subject_id: subject.id
        http_method: http.method
        plan: claim.plan
      limits:
        - max: 1
          seconds: 60
          conditions: ["subject_id == 'alice'", "http_method == 'GET'", "plan == 'free'"]
global:
  rate_limits: [app-ratelimit]
"#;

const GLOBAL_AND_ROUTE_POLICY: &str = r#"
plugins:
  - name: global-ratelimit
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject, read_headers]
    config:
      namespace: global-demo
      limits:
        - max: 5
          seconds: 60
          conditions: ["subject_id == 'alice'", "http_method == 'GET'"]
  - name: toys-ratelimit
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject, read_headers]
    config:
      namespace: toys-demo
      limits:
        - max: 2
          seconds: 60
          conditions: ["subject_id == 'bob'", "http_method == 'GET'"]
global:
  rate_limits: [global-ratelimit]
routes:
  - http: /toys
    rate_limits: [toys-ratelimit]
  - http:
      path_prefix: /
"#;

const ROUTE_OVERRIDE_POLICY: &str = r#"
plugins:
  - name: app-ratelimit
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject, read_headers]
    config:
      namespace: toystore
      limits:
        - max: 5
          seconds: 60
          conditions: ["subject_id == 'alice'", "http_method == 'GET'"]
global:
  rate_limits: [app-ratelimit]
routes:
  - http: /toys
    rate_limits:
      replace_inherited: true
      steps:
        - name: app-ratelimit
          config:
            namespace: route-override
            limits:
              - max: 1
                seconds: 60
"#;

const MACRO_POLICY: &str = r#"
plugins:
  - name: app-ratelimit
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject, read_headers]
    config:
      namespace: macro-demo
      bindings:
        path: http.path
        subject_id: subject.id
      limits:
        - max: 1
          seconds: 60
          conditions: ["['/api/'].exists(prefix, [prefix].all(prefix, path.startsWith(prefix)))"]
          variables: ["['alice', 'bob'].filter(id, id == subject_id).map(id, id)[0]"]
global:
  rate_limits: [app-ratelimit]
"#;

const HEADER_POLICY: &str = r#"
plugins:
  - name: global-ratelimit
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_headers]
    config:
      namespace: header-global-test
      bindings:
        demo_user: http.request_headers.x-demo-user
        http_method: http.method
      limits:
        - max: 5
          seconds: 300
          conditions: ["demo_user == 'alice'", "http_method == 'GET'"]
  - name: toys-ratelimit
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_headers]
    config:
      namespace: header-toys-test
      bindings:
        demo_user: http.request_headers.x-demo-user
        http_method: http.method
      limits:
        - max: 2
          seconds: 300
          conditions: ["demo_user == 'bob'", "http_method == 'GET'"]
global:
  rate_limits: [global-ratelimit]
routes:
  - http: /toys
    rate_limits: [toys-ratelimit]
  - http:
      path_prefix: /
"#;

const PER_USER_POLICY: &str = r#"
plugins:
  - name: per-user-limits
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject, read_claims, read_headers]
    config:
      namespace: per-user
      bindings:
        subject_id: subject.id
        http_method: http.method
        plan: claim.plan
      limits:
        - max: 2
          seconds: 60
          variables: [subject_id]
        - max: 1
          seconds: 60
          conditions: ["plan == 'free'", "http_method == 'POST'"]
          variables: [subject_id]
global:
  rate_limits: [per-user-limits]
"#;

const EDGE_POLICY: &str = "
plugins:
  - name: edge-limits
    kind: ratelimit/limitador
    hooks: [ratelimit.pre_identity]
    capabilities: [read_headers]
    config:
      namespace: edge
      bindings:
        client: http.client_address
      limits:
        - max: 5
          seconds: 60
          variables: [client]
        - max: 2
          seconds: 60
global:
  rate_limits: [edge-limits]
";

const FIRST_CLIENT: &str = "203.0.113.7";

const SECOND_CLIENT: &str = "198.51.100.4";

type Verdict = (bool, Option<(String, Option<i64>)>);

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn counts_alice_and_bob_independently_and_returns_429() {
    let manager = engine().await;

    let post = verdict(&manager, Some("alice"), Some("POST")).await;
    assert!(
        post.0,
        "POST does not match either GET limit and must leave Alice's balance alone"
    );
    for number in 1..=5 {
        let result = verdict(&manager, Some("alice"), Some("GET")).await;
        assert!(result.0, "Alice's GET #{number} is within her limit of 5");
    }
    for number in 1..=2 {
        let result = verdict(&manager, Some("bob"), Some("GET")).await;
        assert!(result.0, "Bob's GET #{number} is within his limit of 2");
    }

    let alice_denied = verdict(&manager, Some("alice"), Some("GET")).await;
    assert_eq!(
        alice_denied,
        (false, Some((CODE_EXCEEDED.to_owned(), Some(429)))),
        "Alice's sixth GET exceeds her limit with a 429"
    );
    let bob_denied = verdict(&manager, Some("bob"), Some("GET")).await;
    assert_eq!(
        bob_denied,
        (false, Some((CODE_EXCEEDED.to_owned(), Some(429)))),
        "Bob's third GET exceeds his limit with a 429"
    );
}

#[tokio::test]
async fn a_string_claim_from_the_ppe_bag_selects_a_limit() {
    let manager = engine_with(CLAIM_POLICY).await;
    let free = || request_with_plan(Some("alice"), Some("GET"), Some("free"));
    let paid = || request_with_plan(Some("alice"), Some("GET"), Some("paid"));

    assert!(
        verdict_request(&manager, free()).await.0,
        "the first free-plan GET is within the limit"
    );
    assert_eq!(
        verdict_request(&manager, free()).await,
        (false, Some((CODE_EXCEEDED.to_owned(), Some(429)))),
        "the second free-plan GET exceeds the limit of 1"
    );
    assert!(
        verdict_request(&manager, paid()).await.0,
        "a paid-plan GET matches no limit"
    );
    assert_eq!(
        verdict_request(&manager, request(Some("alice"), Some("GET")))
            .await
            .1,
        Some((CODE_MISSING_ATTRIBUTE.to_owned(), Some(400))),
        "a request without the bound claim denies"
    );
}

#[tokio::test]
async fn demo_global_and_route_scoped_rate_limits() {
    let manager = engine_with(GLOBAL_AND_ROUTE_POLICY).await;

    for number in 1..=5 {
        let result = verdict_request(&manager, request_at_path("alice", "GET", "/other")).await;
        assert!(result.0, "Alice's global GET #{number} is within the limit");
    }
    let global_denied = verdict_request(&manager, request_at_path("alice", "GET", "/other")).await;
    assert_eq!(
        global_denied,
        (false, Some((CODE_EXCEEDED.to_owned(), Some(429)))),
        "Alice's sixth GET exceeds the global limit"
    );

    for number in 1..=2 {
        let result = verdict_request(&manager, request_at_path("bob", "GET", "/toys")).await;
        assert!(
            result.0,
            "Bob's /toys GET #{number} is within the route limit"
        );
    }
    let route_denied = verdict_request(&manager, request_at_path("bob", "GET", "/toys")).await;
    assert_eq!(
        route_denied,
        (false, Some((CODE_EXCEEDED.to_owned(), Some(429)))),
        "Bob's third /toys GET exceeds the route limit"
    );

    let outside_route = verdict_request(&manager, request_at_path("bob", "GET", "/other")).await;
    assert!(
        outside_route.0,
        "the route limit does not apply outside /toys"
    );
}

#[tokio::test]
async fn header_binding_sets_http_429() {
    let manager = engine_with(HEADER_POLICY).await;

    for _ in 0..5 {
        assert!(
            verdict_request(&manager, gateway_request("alice", "/other"))
                .await
                .0,
            "Alice is within the global header-selected limit"
        );
    }
    let (result, _) = manager
        .invoke_named::<HttpHook>(
            HOOK_RATELIMIT_POST_IDENTITY,
            HttpPayload,
            gateway_request("alice", "/other"),
            None,
        )
        .await;
    assert!(
        !result.continue_processing,
        "Alice's sixth request is denied"
    );
    let violation = result
        .violation
        .expect("Alice exceeds the global rate limit");
    assert_eq!(
        violation.code, CODE_EXCEEDED,
        "the denial is a rate-limit excess"
    );
    assert_eq!(
        violation.proto_error_code,
        Some(429),
        "the denial carries HTTP 429"
    );
    assert_eq!(
        violation.details.get(DETAIL_HTTP_STATUS),
        Some(&serde_json::json!(429)),
        "the details carry the HTTP status"
    );

    for _ in 0..2 {
        assert!(
            verdict_request(&manager, gateway_request("bob", "/toys"))
                .await
                .0,
            "Bob is within the /toys header-selected limit"
        );
    }
    assert_eq!(
        verdict_request(&manager, gateway_request("bob", "/toys"))
            .await
            .1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "Bob's third /toys request exceeds the route limit"
    );
    assert!(
        verdict_request(&manager, gateway_request("bob", "/other"))
            .await
            .0,
        "the route limit does not apply outside /toys"
    );
}

#[tokio::test]
async fn missing_identity_or_http_method_denies_before_the_counter() {
    let manager = engine().await;
    assert_eq!(
        verdict(&manager, None, Some("GET")).await.1,
        Some((CODE_NO_IDENTITY.to_owned(), Some(401))),
        "a request without a subject denies"
    );
    assert_eq!(
        verdict(&manager, Some("alice"), None).await.1,
        Some((CODE_NO_HTTP_METHOD.to_owned(), Some(400))),
        "a request without a method denies"
    );
    assert!(
        verdict(&manager, Some("alice"), Some("GET")).await.0,
        "denied requests leave Alice's counter untouched"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_do_not_exceed_the_in_memory_limit() {
    let manager = engine().await;
    let barrier = Arc::new(tokio::sync::Barrier::new(20));
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let manager = Arc::clone(&manager);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            verdict(&manager, Some("alice"), Some("GET")).await.0
        }));
    }
    let mut admitted = 0;
    for task in tasks {
        admitted += usize::from(task.await.expect("request task completes"));
    }
    assert_eq!(admitted, 5, "concurrent requests admit exactly the limit");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_first_requests_share_the_route_override_counter() {
    let manager = engine_with(ROUTE_OVERRIDE_POLICY).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(20));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let manager = Arc::clone(&manager);
        let barrier = Arc::clone(&barrier);
        tasks.spawn(async move {
            barrier.wait().await;
            verdict(&manager, Some("alice"), Some("GET")).await
        });
    }
    let mut admitted = 0;
    while let Some(result) = tasks.join_next().await {
        let verdict = result.expect("request task completes");
        if verdict.0 {
            admitted += 1;
        } else {
            assert_eq!(
                verdict.1,
                Some((CODE_EXCEEDED.to_owned(), Some(429))),
                "every refused first request is a rate-limit excess"
            );
        }
    }
    assert_eq!(
        admitted, 1,
        "all first requests must share the same counter"
    );
    assert_eq!(
        verdict(&manager, Some("alice"), Some("GET")).await.1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "later requests must retain the installed counter"
    );
}

#[tokio::test]
async fn cel_macros_select_limits_and_partition_counters() {
    let manager = engine_with(MACRO_POLICY).await;
    for subject in ["alice", "bob"] {
        for _ in 0..2 {
            assert!(
                verdict_request(&manager, request_at_path(subject, "GET", "/public"))
                    .await
                    .0,
                "nonmatching paths must leave counters unchanged"
            );
        }
        assert!(
            verdict_request(&manager, request_at_path(subject, "GET", "/api/toys"))
                .await
                .0,
            "each subject must get an independent counter"
        );
        assert_eq!(
            verdict_request(&manager, request_at_path(subject, "GET", "/api/toys"))
                .await
                .1,
            Some((CODE_EXCEEDED.to_owned(), Some(429))),
            "matching macro conditions must enforce the counter for {subject}"
        );
    }
}

#[tokio::test]
async fn limit_metadata_conditions_select_and_enforce_a_limit() {
    let policy = POLICY.replace("max: 5", "max: 1").replace(
        "subject_id == 'alice'",
        "limit.name == null && limit.id == null && subject_id == 'alice'",
    );
    let manager = engine_with(&policy).await;
    assert!(
        verdict(&manager, Some("alice"), Some("GET")).await.0,
        "the first GET is within the limit"
    );
    assert_eq!(
        verdict(&manager, Some("alice"), Some("GET")).await.1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "the limit metadata condition selects the limit of 1"
    );
    assert!(
        verdict(&manager, Some("alice"), Some("POST")).await.0,
        "a POST matches no limit"
    );
}

#[tokio::test]
async fn limit_conditions_evaluate_in_limitadors_cel_environment() {
    for condition in [
        "limit.name == null && subject_id.upperAscii() == 'ALICE'",
        "['alice'].exists(limit, limit == subject_id)",
    ] {
        let policy = POLICY
            .replace("max: 5", "max: 1")
            .replace("subject_id == 'alice'", condition);
        let manager = engine_with(&policy).await;
        assert_eq!(
            verdict(&manager, Some("alice"), Some("GET")).await,
            (true, None),
            "`{condition}`: the first GET is within the limit"
        );
        assert_eq!(
            verdict(&manager, Some("alice"), Some("GET")).await.1,
            Some((CODE_EXCEEDED.to_owned(), Some(429))),
            "`{condition}`: the second GET is over the limit, not a failed check"
        );
        assert!(
            verdict(&manager, Some("charlie"), Some("GET")).await.0,
            "`{condition}`: another subject matches no limit"
        );
    }
}

#[tokio::test]
async fn a_global_limiter_applies_after_identity_on_a_tool_route() {
    let manager = engine_with(&format!("{HEADER_POLICY}  - tool: get_toys\n")).await;
    let tool_request = || {
        let mut extensions = gateway_request("alice", "/mcp");
        extensions.meta = Some(Arc::new(MetaExtension {
            entity_type: Some(ENTITY_TOOL.to_owned()),
            entity_name: Some("get_toys".to_owned()),
            ..Default::default()
        }));
        extensions
    };

    for number in 1..=5 {
        assert!(
            verdict_request(&manager, tool_request()).await.0,
            "Alice's tool call #{number} is within the inherited global limit"
        );
    }
    assert_eq!(
        verdict_request(&manager, tool_request()).await.1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "the inherited global limit counts tool calls"
    );

    let mut without_http = tool_request();
    without_http.http = None;
    assert_eq!(
        verdict_request(&manager, without_http).await.1,
        Some((CODE_MISSING_ATTRIBUTE.to_owned(), Some(400))),
        "a tool call without its HTTP request fails closed"
    );
}

#[tokio::test]
async fn a_condition_evaluation_error_denies_as_check_failed() {
    let policy = POLICY.replace("subject_id == 'alice'", "int(subject_id) > 1");
    let manager = engine_with(&policy).await;
    assert_eq!(
        verdict(&manager, Some("alice"), Some("GET")).await,
        (false, Some((CODE_CHECK_FAILED.to_owned(), Some(503)))),
        "a non-numeric subject must deny"
    );
    assert!(
        verdict(&manager, Some("7"), Some("GET")).await.0,
        "the limiter must keep serving after a condition evaluation error"
    );

    let with_metadata = POLICY.replace(
        "subject_id == 'alice'",
        "limit.name == null && int(subject_id) > 1",
    );
    let manager = engine_with(&with_metadata).await;
    assert_eq!(
        verdict(&manager, Some("alice"), Some("GET")).await,
        (false, Some((CODE_CHECK_FAILED.to_owned(), Some(503)))),
        "a condition using limit metadata fails closed"
    );
}

#[tokio::test]
async fn an_unresolved_computed_key_denies_before_other_counters_change() {
    let policy = r#"
plugins:
  - name: app-ratelimit
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject, read_headers]
    config:
      namespace: computed-key
      bindings:
        subject_id: subject.id
        http_method: http.method
      limits:
        - max: 1
          seconds: 60
          variables: [subject_id]
        - max: 1
          seconds: 60
          conditions: ["http_method == 'GET'"]
          variables: [subject_id, "{'alice': 'known'}[subject_id]"]
global:
  rate_limits: [app-ratelimit]
"#;
    let manager = engine_with(policy).await;

    start_capture();
    let violation = violation_at(
        &manager,
        HOOK_RATELIMIT_POST_IDENTITY,
        request(Some("charlie"), Some("GET")),
    )
    .await
    .expect("a matching rule with no computed key denies");
    let errors = finish_capture(tracing::Level::ERROR);
    assert_eq!(
        (violation.code.as_str(), violation.proto_error_code),
        (CODE_CHECK_FAILED, Some(503)),
        "a missing computed key denies even when another rule has a counter"
    );
    assert_eq!(
        violation.details.len(),
        1,
        "the client sees only the status, not the rule or expression"
    );
    assert!(
        errors.iter().any(|event| {
            event.contains("limits[1]") && event.contains("{'alice': 'known'}[subject_id]")
        }),
        "the operator log names the unresolved expression: {errors:?}"
    );
    assert!(
        verdict(&manager, Some("charlie"), Some("POST")).await.0,
        "the failed GET must leave the other rule's counter untouched"
    );
    assert_eq!(
        verdict(&manager, Some("charlie"), Some("POST")).await.1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "the other rule must still enforce its own counter"
    );
    assert!(
        verdict(&manager, Some("alice"), Some("GET")).await.0,
        "a computed key that resolves must count normally"
    );
    assert_eq!(
        verdict(&manager, Some("alice"), Some("GET")).await.1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "resolved computed keys must enforce their limit"
    );
}

#[tokio::test]
async fn a_computed_key_that_fails_to_evaluate_denies_as_check_failed() {
    let policy = r#"
plugins:
  - name: app-ratelimit
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject, read_headers]
    config:
      namespace: computed-key-error
      bindings:
        subject_id: subject.id
      limits:
        - max: 5
          seconds: 60
          variables: ["[subject_id]"]
global:
  rate_limits: [app-ratelimit]
"#;
    let manager = engine_with(policy).await;

    start_capture();
    let violation = violation_at(
        &manager,
        HOOK_RATELIMIT_POST_IDENTITY,
        request(Some("alice"), Some("GET")),
    )
    .await
    .expect("a counter expression that cannot form a key denies");
    let errors = finish_capture(tracing::Level::ERROR);
    assert_eq!(
        (violation.code.as_str(), violation.proto_error_code),
        (CODE_CHECK_FAILED, Some(503)),
        "an expression evaluating to a list cannot key a counter"
    );
    assert!(
        errors
            .iter()
            .any(|event| event.contains("limits[0]") && event.contains("failed")),
        "the operator log names the failing expression: {errors:?}"
    );
}

#[tokio::test]
async fn a_failing_condition_on_a_computed_key_rule_denies_as_check_failed() {
    let policy = r#"
plugins:
  - name: app-ratelimit
    kind: ratelimit/limitador
    hooks: [ratelimit.post_identity]
    capabilities: [read_subject, read_headers]
    config:
      namespace: computed-key-condition-error
      bindings:
        subject_id: subject.id
      limits:
        - max: 5
          seconds: 60
          conditions: ["int(subject_id) > 1"]
          variables: ["{'7': 'known'}[subject_id]"]
global:
  rate_limits: [app-ratelimit]
"#;
    let manager = engine_with(policy).await;

    assert_eq!(
        verdict_at(
            &manager,
            HOOK_RATELIMIT_POST_IDENTITY,
            request(Some("alice"), Some("GET")),
        )
        .await,
        (false, Some((CODE_CHECK_FAILED.to_owned(), Some(503)))),
        "a condition that fails while checking computed keys denies"
    );
    assert!(
        verdict_at(
            &manager,
            HOOK_RATELIMIT_POST_IDENTITY,
            request(Some("7"), Some("GET")),
        )
        .await
        .0,
        "the limiter keeps serving requests whose condition evaluates"
    );
}

#[tokio::test]
async fn an_unreferenced_binding_does_not_require_its_attribute() {
    let manager = engine_with(&CLAIM_POLICY.replace(", \"plan == 'free'\"", "")).await;
    assert!(
        verdict(&manager, Some("alice"), Some("GET")).await.0,
        "no limit references `plan`, so a request without the claim must pass"
    );
    assert_eq!(
        verdict(&manager, Some("alice"), Some("GET")).await.1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "the referenced bindings must still select the limit"
    );
}

#[tokio::test]
async fn a_numeric_claim_is_an_unsupported_attribute() {
    let manager = engine_with(CLAIM_POLICY).await;
    let mut extensions = request(Some("alice"), Some("GET"));
    let security = Arc::make_mut(extensions.security.as_mut().expect("security fixture"));
    security
        .subject
        .as_mut()
        .expect("subject fixture")
        .claims
        .insert("plan".to_owned(), serde_json::json!(3));
    assert_eq!(
        verdict_request(&manager, extensions).await.1,
        Some((CODE_UNSUPPORTED_ATTRIBUTE.to_owned(), Some(400))),
        "a bound attribute present with a non-string value must deny"
    );
}

#[tokio::test]
async fn a_per_user_limit_counts_each_subject_and_a_free_post_counts_twice() {
    let manager = engine_with(PER_USER_POLICY).await;
    let alice = |method| request_with_plan(Some("alice"), Some(method), Some("free"));
    let bob = || request_with_plan(Some("bob"), Some("GET"), Some("paid"));

    assert!(
        verdict_request(&manager, alice("POST")).await.0,
        "Alice's first POST is within both limits"
    );
    assert_eq!(
        verdict_request(&manager, alice("POST")).await.1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "the free-plan POST limit of 1 is spent"
    );
    assert!(
        verdict_request(&manager, alice("GET")).await.0,
        "the refused POST did not spend Alice's per-user balance"
    );
    assert_eq!(
        verdict_request(&manager, alice("GET")).await.1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "the first POST and one GET spent Alice's per-user limit of 2"
    );
    for number in 1..=2 {
        assert!(
            verdict_request(&manager, bob()).await.0,
            "Bob's GET #{number} counts on his own per-user counter"
        );
    }
    assert_eq!(
        verdict_request(&manager, bob()).await.1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "Bob's third GET exceeds his own per-user limit"
    );
}

#[tokio::test]
async fn a_pre_identity_limit_counts_each_client_address() {
    let manager = engine_with(&EDGE_POLICY.replace("max: 2", "max: 100")).await;
    for number in 1..=5 {
        assert!(
            pre_identity_verdict(&manager, edge_request(Some(FIRST_CLIENT)))
                .await
                .0,
            "request #{number} from the first address is within its limit"
        );
    }
    assert_eq!(
        pre_identity_verdict(&manager, edge_request(Some(FIRST_CLIENT)))
            .await
            .1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "the first address exceeds its limit of 5"
    );
    assert!(
        pre_identity_verdict(&manager, edge_request(Some(SECOND_CLIENT)))
            .await
            .0,
        "the second address counts on its own counter"
    );
    assert_eq!(
        pre_identity_verdict(&manager, edge_request(Some("[::ffff:203.0.113.7]:4431")))
            .await
            .1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "a mapped, port-bearing form of the first address shares its counter"
    );
}

#[tokio::test]
async fn the_client_address_needs_read_headers() {
    let manager = engine_with(&EDGE_POLICY.replace("[read_headers]", "[read_query]")).await;
    assert_eq!(
        pre_identity_verdict(&manager, edge_request(Some(FIRST_CLIENT)))
            .await
            .1,
        Some((CODE_MISSING_ATTRIBUTE.to_owned(), Some(400))),
        "without read_headers the address is filtered out and the limiter fails closed"
    );
}

#[tokio::test]
async fn a_missing_client_address_denies_before_any_counter_changes() {
    let manager = engine_with(EDGE_POLICY).await;
    for _ in 0..3 {
        assert_eq!(
            pre_identity_verdict(&manager, edge_request(None)).await.1,
            Some((CODE_MISSING_ATTRIBUTE.to_owned(), Some(400))),
            "a request without a client address denies"
        );
    }
    for number in 1..=2 {
        assert!(
            pre_identity_verdict(&manager, edge_request(Some(FIRST_CLIENT)))
                .await
                .0,
            "request #{number} is within the shared limit, so the denials spent none of it"
        );
    }
    assert_eq!(
        pre_identity_verdict(&manager, edge_request(Some(SECOND_CLIENT)))
            .await
            .1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "the shared limit of 2 is spent by addressed requests only"
    );
}

#[tokio::test]
async fn a_post_identity_limiter_does_not_run_at_pre_identity() {
    let manager = engine().await;
    for _ in 0..10 {
        assert!(
            pre_identity_verdict(&manager, request(Some("alice"), Some("GET")))
                .await
                .0,
            "a post-identity limiter registers on its own hook only"
        );
    }
    assert!(
        verdict(&manager, Some("alice"), Some("GET")).await.0,
        "the pre-identity calls spent none of the post-identity balance"
    );
}

#[tokio::test]
async fn a_429_carries_only_client_safe_details() {
    let manager = engine_with(&POLICY.replace("max: 5", "max: 1")).await;
    assert!(
        verdict(&manager, Some("alice"), Some("GET")).await.0,
        "the first GET is within the limit of 1"
    );

    let violation = violation_at(
        &manager,
        HOOK_RATELIMIT_POST_IDENTITY,
        request(Some("alice"), Some("GET")),
    )
    .await
    .expect("the second GET exceeds the limit");

    assert_eq!(violation.code, CODE_EXCEEDED, "the denial is an excess");
    assert_eq!(violation.proto_error_code, Some(429), "the status is 429");
    let mut keys: Vec<&str> = violation.details.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            DETAIL_HTTP_HEADERS,
            DETAIL_HTTP_STATUS,
            DETAIL_LIMIT,
            DETAIL_REMAINING,
            DETAIL_RETRY_AFTER_SECONDS,
            DETAIL_WINDOW_SECONDS,
        ],
        "the details hold the client-safe fields and nothing else"
    );
    assert_eq!(
        violation.details[DETAIL_HTTP_STATUS],
        serde_json::json!(429),
        "the details carry the HTTP status"
    );
    assert_eq!(
        violation.details[DETAIL_REMAINING],
        serde_json::json!(0),
        "nothing remains"
    );
    assert_eq!(
        violation.details[DETAIL_LIMIT],
        serde_json::json!(1),
        "the limit is the configured max"
    );
    assert_eq!(
        violation.details[DETAIL_WINDOW_SECONDS],
        serde_json::json!(60),
        "the window is the configured seconds"
    );
    let retry_after = violation.details[DETAIL_RETRY_AFTER_SECONDS]
        .as_u64()
        .expect("retry_after_seconds is a whole number");
    assert!(
        (1..=60).contains(&retry_after),
        "retry_after_seconds is positive and within the window: {retry_after}"
    );
    let headers = &violation.details[DETAIL_HTTP_HEADERS];
    assert_eq!(
        headers["X-RateLimit-Limit"],
        serde_json::json!("1, 1;w=60"),
        "the limit header is the draft-03 quota policy: {headers}"
    );
    assert_eq!(
        headers["X-RateLimit-Remaining"],
        serde_json::json!("0"),
        "nothing remains on denial: {headers}"
    );
    let reset: u64 = headers["X-RateLimit-Reset"]
        .as_str()
        .and_then(|value| value.parse().ok())
        .expect("X-RateLimit-Reset is whole seconds");
    assert!(
        reset <= retry_after,
        "the reset is the counter's expiry, which `Retry-After` rounds up: {reset} > {retry_after}"
    );
    assert_eq!(
        headers.as_object().map(serde_json::Map::len),
        Some(3),
        "only the three rate-limit headers are set: {headers}"
    );
    let rendered = format!("{} {:?}", violation.reason, violation.details);
    for leaked in ["toystore", "subject_id", "read_subject", "read_headers"] {
        assert!(
            !rendered.contains(leaked),
            "the response must not reveal `{leaked}`: {rendered}"
        );
    }
}

#[tokio::test]
async fn a_429_describes_the_most_restrictive_matched_counter() {
    let manager = engine_with(PER_USER_POLICY).await;
    let alice_post = || request_with_plan(Some("alice"), Some("POST"), Some("free"));
    assert!(
        verdict_request(&manager, alice_post()).await.0,
        "the first POST is within both limits"
    );

    let violation = violation_at(&manager, HOOK_RATELIMIT_POST_IDENTITY, alice_post())
        .await
        .expect("the second POST exceeds the free-plan limit");

    assert_eq!(
        violation.details[DETAIL_LIMIT],
        serde_json::json!(1),
        "the free-plan limit of 1 has less left than the per-user limit of 2"
    );
    assert_eq!(
        violation.details[DETAIL_REMAINING],
        serde_json::json!(0),
        "the most restrictive counter has nothing left"
    );
    let headers = &violation.details[DETAIL_HTTP_HEADERS];
    assert_eq!(
        headers["X-RateLimit-Limit"],
        serde_json::json!("1, 1;w=60, 2;w=60"),
        "the limit header leads with the most restrictive counter and lists every matched \
         one: {headers}"
    );
    assert_eq!(
        headers["X-RateLimit-Remaining"],
        serde_json::json!("0"),
        "the remaining header is the most restrictive counter's: {headers}"
    );
}

#[tokio::test]
async fn a_429_on_two_exhausted_counters_waits_for_the_longer_window() {
    let policy = PER_USER_POLICY
        .replace(
            "- max: 2\n          seconds: 60",
            "- max: 1\n          seconds: 3600",
        )
        .replace(
            "- max: 1\n          seconds: 60\n          conditions: [\"plan == 'free'\", \
             \"http_method == 'POST'\"]",
            "- max: 1\n          seconds: 1",
        );
    let manager = engine_with(&policy).await;
    let alice = || request_with_plan(Some("alice"), Some("GET"), Some("free"));
    assert!(
        verdict_request(&manager, alice()).await.0,
        "the first request is within both limits"
    );

    let violation = violation_at(&manager, HOOK_RATELIMIT_POST_IDENTITY, alice())
        .await
        .expect("the second request exhausts both counters");

    assert_eq!(
        violation.details[DETAIL_WINDOW_SECONDS],
        serde_json::json!(3600),
        "the hour counter is the one a client waits on: {:?}",
        violation.details
    );
    let retry_after = violation.details[DETAIL_RETRY_AFTER_SECONDS]
        .as_u64()
        .expect("retry_after_seconds is a whole number");
    assert!(
        retry_after > 1,
        "retrying after the one-second window would be denied again: {retry_after}"
    );
    let headers = &violation.details[DETAIL_HTTP_HEADERS];
    assert!(
        headers["X-RateLimit-Limit"]
            .as_str()
            .is_some_and(|limit| limit.starts_with("1, 1;w=3600")),
        "the headers describe the same counter as `retry_after_seconds`: {headers}"
    );
    let reset: u64 = headers["X-RateLimit-Reset"]
        .as_str()
        .and_then(|value| value.parse().ok())
        .expect("X-RateLimit-Reset is whole seconds");
    assert!(
        reset > 1 && reset <= retry_after,
        "the reset follows the hour counter, not the one-second one: {reset}"
    );
}

#[tokio::test]
async fn a_lowercase_method_matches_an_uppercase_limit() {
    let manager = engine_with(&POLICY.replace("max: 5", "max: 1")).await;
    assert!(
        verdict(&manager, Some("alice"), Some("get")).await.0,
        "the first lowercase GET is within the limit"
    );
    assert_eq!(
        verdict(&manager, Some("alice"), Some("get")).await,
        (false, Some((CODE_EXCEEDED.to_owned(), Some(429)))),
        "a lowercase `get` counts against the `http_method == 'GET'` limit"
    );
    assert_eq!(
        verdict(&manager, Some("alice"), Some("GET")).await.1,
        Some((CODE_EXCEEDED.to_owned(), Some(429))),
        "both spellings share one counter"
    );
}

#[tokio::test]
async fn a_missing_binding_logs_its_hint_and_keeps_it_out_of_the_response() {
    let manager = engine_with(&EDGE_POLICY.replace("[read_headers]", "[read_query]")).await;

    start_capture();
    let violation = violation_at(
        &manager,
        HOOK_RATELIMIT_PRE_IDENTITY,
        edge_request(Some(FIRST_CLIENT)),
    )
    .await
    .expect("an unreadable client address denies");
    for _ in 0..5 {
        assert_eq!(
            pre_identity_verdict(&manager, edge_request(Some(FIRST_CLIENT)))
                .await
                .1,
            Some((CODE_MISSING_ATTRIBUTE.to_owned(), Some(400))),
            "every request lacking the attribute is denied"
        );
    }
    let logged = finish_capture(tracing::Level::WARN);

    assert_eq!(
        violation.code, CODE_MISSING_ATTRIBUTE,
        "the denial is a missing attribute"
    );
    assert_eq!(
        violation.proto_error_code,
        Some(400),
        "a request lacking what the limit needs is a bad request"
    );
    assert_eq!(
        violation.details.get(DETAIL_HTTP_STATUS),
        Some(&serde_json::json!(400)),
        "the details carry the HTTP status"
    );
    let rendered = format!("{} {:?}", violation.reason, violation.details);
    for leaked in ["client", "http.client_address", "read_headers", "edge"] {
        assert!(
            !rendered.contains(leaked),
            "the response must not reveal `{leaked}`: {rendered}"
        );
    }
    let hints: Vec<&String> = logged
        .iter()
        .filter(|event| event.contains(CODE_MISSING_ATTRIBUTE))
        .collect();
    assert_eq!(
        hints.len(),
        1,
        "six denials inside one interval warn once, so a host fault is visible at default \
         levels without flooding: {logged:?}"
    );
    for needle in [
        "edge-limits",
        "\"client\"",
        "http.client_address",
        "read_headers",
        "capabilities",
        "suppressed",
    ] {
        assert!(
            hints[0].contains(needle),
            "the operator hint names `{needle}`: {hints:?}"
        );
    }
}

#[cfg(feature = "fips")]
#[tokio::test]
async fn a_crypto_failure_denies_and_logs_once_per_interval() {
    let policy = POLICY
        .replace(
            "[read_subject, read_headers]",
            "[read_subject, read_headers, read_llm_request]",
        )
        .replace("subject_id == 'alice'", "int(subject_id) > 1");
    let config = praxis_policy_core::config::parse_config(&policy).expect("valid policy");
    let instance = RateLimitFactory
        .create(&config.plugins[0])
        .expect("limiter builds");
    instance
        .plugin
        .initialize()
        .await
        .expect("limiter initializes");
    let handler = &instance.handlers[0].1;

    start_capture();
    let violation = direct_violation(handler.as_ref(), request(Some("alice"), Some("GET"))).await;
    assert_eq!(
        (violation.code, violation.proto_error_code),
        (CODE_CHECK_FAILED.to_owned(), Some(503)),
        "a generic evaluation error must not suppress the first crypto alarm"
    );
    for number in 1..=20 {
        let mut extensions = request(Some("alice"), Some("GET"));
        extensions.llm_request = Some(LlmRequest::from_parts(LlmRequestParts {
            instructions: vec![LlmInstruction {
                role: LlmInstructionRole::System,
                text: CRYPTO_FAILURE_INSTRUCTION.to_owned(),
            }],
            ..Default::default()
        }));
        let violation = direct_violation(handler.as_ref(), extensions).await;

        assert_eq!(
            violation.code, CODE_CHECK_FAILED,
            "request #{number} denies"
        );
        assert_eq!(violation.proto_error_code, Some(503));
        assert_eq!(
            violation.details.get(DETAIL_HTTP_STATUS),
            Some(&serde_json::json!(503))
        );
        let rendered = format!("{} {:?}", violation.reason, violation.details);
        for leaked in [
            "OpenSSL",
            "fips=yes",
            CRYPTO_FAILURE_INSTRUCTION,
            "app-ratelimit",
        ] {
            assert!(
                !rendered.contains(leaked),
                "request #{number} must not expose {leaked}: {rendered}"
            );
        }
    }
    let errors = finish_capture(tracing::Level::ERROR);
    let crypto_failures: Vec<&String> = errors
        .iter()
        .filter(|event| event.contains("policy_crypto_failure"))
        .collect();
    assert_eq!(
        crypto_failures.len(),
        1,
        "twenty hashing failures log one crypto alarm despite a prior generic failure: {errors:?}"
    );
    for field in [
        "attribute_bag",
        "app-ratelimit",
        "suppressed=0",
        "interval_seconds=60",
    ] {
        assert!(
            crypto_failures[0].contains(field),
            "the crypto alarm includes {field}: {crypto_failures:?}"
        );
    }
}

#[tokio::test]
async fn a_check_failure_is_a_503_without_the_raw_error() {
    let policy = POLICY.replace("subject_id == 'alice'", "int(subject_id) > 1");
    let manager = engine_with(&policy).await;

    let violation = violation_at(
        &manager,
        HOOK_RATELIMIT_POST_IDENTITY,
        request(Some("alice"), Some("GET")),
    )
    .await
    .expect("a condition evaluation error denies");

    assert_eq!(violation.code, CODE_CHECK_FAILED, "the check failed");
    assert_eq!(
        violation.proto_error_code,
        Some(503),
        "a limiter that cannot check is unavailable"
    );
    let rendered = format!("{} {:?}", violation.reason, violation.details);
    for leaked in ["int(", "subject_id", "panic", "Limitador", "toystore"] {
        assert!(
            !rendered.contains(leaked),
            "the response must not reveal `{leaked}`: {rendered}"
        );
    }
}

#[tokio::test]
async fn a_persistent_check_failure_logs_once_per_interval() {
    let policy = POLICY.replace("subject_id == 'alice'", "int(subject_id) > 1");
    let manager = engine_with(&policy).await;

    start_capture();
    for number in 1..=20 {
        assert_eq!(
            verdict(&manager, Some("alice"), Some("GET")).await.1,
            Some((CODE_CHECK_FAILED.to_owned(), Some(503))),
            "request #{number} fails closed"
        );
    }
    let errors = finish_capture(tracing::Level::ERROR);

    assert!(
        errors
            .iter()
            .all(|event| !event.contains("policy_crypto_failure")),
        "generic evaluation errors are not crypto failures: {errors:?}"
    );
    let failures: Vec<&String> = errors
        .iter()
        .filter(|event| event.contains("rate limit check failed"))
        .collect();
    assert_eq!(
        failures.len(),
        1,
        "twenty failures inside one interval log once: {errors:?}"
    );
    assert!(
        failures[0].contains("app-ratelimit")
            && failures[0].contains("condition failed")
            && !failures[0].contains("panicked"),
        "the one log names the plugin and the cause: {failures:?}"
    );
}

#[test]
fn a_small_capacity_for_a_client_address_counter_warns_at_load() {
    let config = |capacity: u64| {
        plugin_config(
            &[HOOK_RATELIMIT_PRE_IDENTITY],
            serde_json::json!({
                "namespace": "edge",
                "counter_capacity": capacity,
                "bindings": {"client": "http.client_address"},
                "limits": [{"max": 5, "seconds": 60, "variables": ["client"]}],
            }),
        )
    };

    let (built, warnings) = warnings_while(|| RateLimitFactory.create(&config(100)).is_ok());

    assert!(built, "a small capacity still loads");
    assert_eq!(
        warnings.len(),
        1,
        "one unbounded counter key warns once: {warnings:?}"
    );
    for needle in [
        "app-ratelimit",
        "client",
        "http.client_address",
        "counter_capacity=100",
    ] {
        assert!(
            warnings[0].contains(needle),
            "the warning names `{needle}`: {warnings:?}"
        );
    }
    let (built, warnings) = warnings_while(|| RateLimitFactory.create(&config(10_000)).is_ok());
    assert!(built, "the default capacity loads");
    assert!(
        warnings.is_empty(),
        "the default capacity does not warn: {warnings:?}"
    );
}

#[test]
fn a_pre_identity_binding_to_an_identity_attribute_fails_to_load() {
    for attribute in ["subject.id", "claim.plan", "delegation.origin_subject_id"] {
        let policy = EDGE_POLICY.replace("http.client_address", attribute);
        let error = load_error(&policy);
        for needle in [
            "edge-limits",
            "binding 'client'",
            attribute,
            "ratelimit.pre_identity",
            "ratelimit.post_identity",
        ] {
            assert!(
                error.contains(needle),
                "the error for {attribute} must name `{needle}`: {error}"
            );
        }
    }
}

#[test]
fn an_unreferenced_identity_binding_loads_at_pre_identity() {
    let config = plugin_config(
        &[HOOK_RATELIMIT_PRE_IDENTITY],
        serde_json::json!({
            "namespace": "edge",
            "limits": [{"max": 1, "seconds": 60}],
        }),
    );
    assert!(
        RateLimitFactory.create(&config).is_ok_and(|instance| {
            instance.handlers.len() == 1 && instance.handlers[0].0 == HOOK_RATELIMIT_PRE_IDENTITY
        }),
        "the default subject binding is never resolved when no limit references it"
    );
}

#[test]
fn a_factory_registers_only_on_its_declared_stage() {
    for hook in [HOOK_RATELIMIT_PRE_IDENTITY, HOOK_RATELIMIT_POST_IDENTITY] {
        let config = plugin_config(&[hook], minimal_config());
        let instance = RateLimitFactory
            .create(&config)
            .expect("a single-stage config builds");
        let hooks: Vec<&str> = instance.handlers.iter().map(|(name, _)| *name).collect();
        assert_eq!(hooks, vec![hook], "the instance serves {hook} alone");
    }
}

#[test]
fn hooks_other_than_one_rate_limit_hook_fail_to_load() {
    for (hooks, expected) in [
        (
            &[HOOK_RATELIMIT_PRE_IDENTITY, HOOK_RATELIMIT_POST_IDENTITY][..],
            "an instance runs at one stage",
        ),
        (&["http.request"][..], "hook `http.request` is not served"),
        (
            &[HOOK_RATELIMIT_POST_IDENTITY, "http.request"][..],
            "hook `http.request` is not served",
        ),
        (&[][..], "no rate-limit hook is declared"),
    ] {
        let error = construction_error(&plugin_config(hooks, minimal_config()));
        assert!(
            error.contains("plugin 'app-ratelimit':") && error.contains(expected),
            "{hooks:?}: {error}"
        );
    }
}

#[test]
fn on_error_other_than_fail_and_non_sequential_modes_fail_to_load() {
    for (key, value, expected) in [
        ("on_error", "ignore", "`on_error: ignore`"),
        ("on_error", "disable", "`on_error: disable`"),
        ("mode", "concurrent", "`mode: concurrent`"),
        ("mode", "audit", "`mode: audit`"),
    ] {
        let policy = POLICY.replace(
            "    hooks: [ratelimit.post_identity]",
            &format!("    hooks: [ratelimit.post_identity]\n    {key}: {value}"),
        );
        let error = load_error(&policy);
        assert!(
            error.contains("app-ratelimit") && error.contains(expected),
            "{key}: {value} must be refused: {error}"
        );
    }
}

#[test]
fn a_pre_identity_counter_keyed_on_a_caller_header_fails_to_load() {
    for attribute in [
        "http.request_headers.x-user",
        "http.query",
        "http.path",
        "http.host",
        "agent.session_id",
        "custom.tenant",
        "meta.properties.owner",
        "request.trace_id",
    ] {
        let policy = EDGE_POLICY.replace("http.client_address", attribute);
        let error = load_error(&policy);
        for needle in [
            "edge-limits",
            "binding 'client'",
            attribute,
            "ratelimit.pre_identity",
            "http.client_address",
        ] {
            assert!(
                error.contains(needle),
                "the error for {attribute} must name `{needle}`: {error}"
            );
        }
    }
}

#[test]
fn a_pre_identity_condition_on_a_caller_header_loads() {
    let config = plugin_config(
        &[HOOK_RATELIMIT_PRE_IDENTITY],
        serde_json::json!({
            "namespace": "edge",
            "bindings": {"user": "http.request_headers.x-user"},
            "limits": [{"max": 1, "seconds": 60, "conditions": ["user == 'alice'"]}],
        }),
    );
    assert!(
        RateLimitFactory.create(&config).is_ok(),
        "a caller header may select a limit, since it cannot mint a counter"
    );
}

#[test]
fn a_post_identity_counter_keyed_on_a_caller_header_loads_with_one_warning() {
    for attribute in [
        "http.request_headers.x-user",
        "agent.session_id",
        "request.request_id",
    ] {
        let config = plugin_config(
            &[HOOK_RATELIMIT_POST_IDENTITY],
            serde_json::json!({
                "namespace": "user",
                "bindings": {"user": attribute},
                "limits": [{"max": 1, "seconds": 60, "variables": ["user"]}],
            }),
        );
        let (built, warnings) = warnings_while(|| RateLimitFactory.create(&config).is_ok());
        assert!(built, "a post-identity counter on {attribute} still loads");
        assert_eq!(
            warnings.len(),
            1,
            "construction warns exactly once for {attribute}: {warnings:?}"
        );
        for needle in ["app-ratelimit", "user", attribute] {
            assert!(
                warnings[0].contains(needle),
                "the warning must name `{needle}`: {warnings:?}"
            );
        }
    }
}

#[test]
fn malformed_condition_fails_during_plugin_construction() {
    let config = plugin_config(
        &[HOOK_RATELIMIT_POST_IDENTITY],
        serde_json::json!({
            "namespace": "toystore",
            "limits": [{
                "max": 5,
                "seconds": 60,
                "conditions": ["subject_id =="],
            }],
        }),
    );
    let error = RateLimitFactory
        .create(&config)
        .err()
        .expect("malformed CEL must fail at construction");
    assert!(
        matches!(*error, PluginError::Config { .. }),
        "malformed CEL is a config error: {error}"
    );
}

#[test]
fn reports_the_first_unbound_cel_variable_in_name_order() {
    let config = plugin_config(
        &[HOOK_RATELIMIT_POST_IDENTITY],
        serde_json::json!({
            "namespace": "toystore",
            "limits": [{
                "max": 5,
                "seconds": 60,
                "conditions": ["tier == plan"],
            }],
        }),
    );
    let error = RateLimitFactory
        .create(&config)
        .err()
        .expect("unbound CEL variable must fail at construction");
    assert!(
        matches!(*error, PluginError::Config { .. }),
        "an unbound variable is a config error: {error}"
    );
    assert!(
        error.to_string().contains("unbound CEL variable 'plan'"),
        "the error names the unbound variable: {error}"
    );
}

#[test]
fn cel_macro_locals_do_not_hide_unbound_free_variables() {
    for (field, source, missing) in [
        (
            "conditions",
            "['/api/'].exists(prefix, missing.startsWith(prefix))",
            "missing",
        ),
        (
            "conditions",
            "['/api/'].exists(prefix, path.startsWith(prefix)) && prefix == ''",
            "prefix",
        ),
        ("variables", "[prefix].map(prefix, prefix)[0]", "prefix"),
        ("variables", "['a'].map(item, item + missing)[0]", "missing"),
    ] {
        let config = plugin_config(
            &[HOOK_RATELIMIT_POST_IDENTITY],
            serde_json::json!({
                "namespace": "toystore",
                "bindings": {"path": "http.path"},
                "limits": [{"max": 1, "seconds": 60, (field): [source]}],
            }),
        );
        let error = RateLimitFactory
            .create(&config)
            .err()
            .expect("free names must be bound");
        assert!(
            error
                .to_string()
                .contains(&format!("unbound CEL variable '{missing}'")),
            "{source}: {error}"
        );
    }
}

#[test]
fn limit_metadata_in_counter_expressions_fails_during_plugin_construction() {
    for expression in ["limit.name", "limit.id", "string(limit.name)"] {
        let config = plugin_config(
            &[HOOK_RATELIMIT_POST_IDENTITY],
            serde_json::json!({
                "namespace": "toystore",
                "limits": [{
                    "max": 1,
                    "seconds": 60,
                    "variables": [expression],
                }],
            }),
        );
        let error = RateLimitFactory
            .create(&config)
            .err()
            .expect("unsupported limit metadata must fail at construction");
        assert!(
            matches!(*error, PluginError::Config { .. }),
            "{expression}: {error}"
        );
        assert!(
            error
                .to_string()
                .contains("'limit' is supported only in conditions"),
            "{expression}: {error}"
        );
    }
}

#[test]
fn invalid_configs_fail_during_plugin_construction() {
    for (label, config, expected) in [
        ("missing config", None, "ratelimit config is required"),
        (
            "unknown field",
            Some(serde_json::json!({
                "namespace": "toystore",
                "limits": [{"max": 1, "seconds": 60}],
                "store": "redis",
            })),
            "unknown field `store`",
        ),
        (
            "duplicate limits",
            Some(serde_json::json!({
                "namespace": "toystore",
                "limits": [
                    {"max": 1, "seconds": 60, "conditions": ["subject_id == 'alice'"]},
                    {"max": 1, "seconds": 60, "conditions": ["subject_id == 'alice'"]},
                ],
            })),
            "limits[1] duplicates an earlier limit",
        ),
    ] {
        let config = PluginConfig {
            config,
            ..plugin_config(&[HOOK_RATELIMIT_POST_IDENTITY], minimal_config())
        };
        let error = RateLimitFactory
            .create(&config)
            .err()
            .expect("invalid config must fail at construction");
        assert!(
            matches!(*error, PluginError::Config { .. }),
            "{label}: {error}"
        );
        let message = error.to_string();
        assert!(
            message.contains("plugin 'app-ratelimit':"),
            "{label}: {message}"
        );
        assert!(message.contains(expected), "{label}: {message}");
    }
}

#[tokio::test]
async fn maximum_safe_window_loads_and_checks_a_request() {
    let policy = POLICY.replace("seconds: 60", "seconds: 9223372036854");
    let manager = engine_with(&policy).await;

    let result = verdict_request(&manager, request_at_path("alice", "GET", "/other")).await;
    assert!(
        result.0,
        "the maximum safe window must count a matching request: {result:?}"
    );
}

#[test]
fn oversized_windows_fail_to_load_in_base_and_route_override_configs() {
    let base = POLICY.replacen("seconds: 60", "seconds: 9223372036855", 1);
    let override_policy = ROUTE_OVERRIDE_POLICY.replacen(
        "                seconds: 60",
        "                seconds: 9223372036855",
        1,
    );

    for (label, policy) in [("base", base), ("route override", override_policy)] {
        let error = load_error(&policy);
        assert!(
            error.contains("limits[0] seconds must be at most 9223372036854"),
            "{label} config must fail at load: {error}"
        );
    }
}

// -----------------------------------------------------------------------------
// LLM Input Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn llm_input_counts_per_model_and_returns_429() {
    let policy = r#"
plugins:
  - name: model-limit
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input]
    capabilities: [read_subject]
    config:
      namespace: llm-requests
      bindings:
        model: llm.model.id
        subject_id: subject.id
      limits:
        - { max: 2,  seconds: 60, conditions: ["model == 'gpt-4o'"], variables: [subject_id, model] }
        - { max: 10, seconds: 60, conditions: ["model == 'mini'"],   variables: [subject_id, model] }
routes:
  - llm: "*"
    rate_limits: [model-limit]
"#;
    let manager = engine_with(policy).await;

    for number in 1..=2 {
        assert!(
            llm_verdict(&manager, "alice", "gpt-4o").await.0,
            "Alice's gpt-4o request #{number} is within the limit of 2"
        );
    }
    assert_eq!(
        llm_verdict(&manager, "alice", "gpt-4o").await,
        (false, Some((CODE_EXCEEDED.to_owned(), Some(429)))),
        "Alice's third gpt-4o request exceeds the limit of 2 with a 429"
    );
    assert!(
        llm_verdict(&manager, "alice", "mini").await.0,
        "mini has its own counter, unaffected by gpt-4o exhaustion"
    );
}

#[tokio::test]
async fn an_llm_input_429_carries_the_rate_limit_headers() {
    let policy = r#"
plugins:
  - name: model-limit
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input]
    capabilities: [read_subject]
    config:
      namespace: llm-requests
      bindings:
        model: llm.model.id
        subject_id: subject.id
      limits:
        - { max: 1, seconds: 60, variables: [subject_id, model] }
routes:
  - llm: "*"
    rate_limits: [model-limit]
"#;
    let manager = engine_with(policy).await;
    let invoke = || {
        manager.invoke_named::<CmfHook>(
            HOOK_RATELIMIT_LLM_INPUT,
            MessagePayload {
                message: Message::text(Role::User, ""),
            },
            llm_request("alice", "gpt-4o"),
            None,
        )
    };
    let (allowed, _background) = invoke().await;
    assert!(
        allowed.continue_processing && allowed.violation.is_none(),
        "an allowed request carries no rate-limit headers"
    );

    let (denied, _background) = invoke().await;
    let violation = denied
        .violation
        .expect("the second request exceeds the limit");
    assert_eq!(violation.proto_error_code, Some(429));
    let headers = &violation.details[DETAIL_HTTP_HEADERS];
    assert_eq!(headers["X-RateLimit-Limit"], serde_json::json!("1, 1;w=60"));
    assert_eq!(headers["X-RateLimit-Remaining"], serde_json::json!("0"));
    assert!(
        headers["X-RateLimit-Reset"]
            .as_str()
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|reset| reset <= 60),
        "the reset is whole seconds within the window: {headers}"
    );
}

#[tokio::test]
async fn an_annotated_llm_route_still_enforces_the_ratelimit_llm_input_limit() {
    let policy = r#"
plugins:
  - name: model-limit
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input]
    capabilities: [read_subject]
    config:
      namespace: llm-annotated
      bindings: { model: llm.model.id, subject_id: subject.id }
      limits:
        - { max: 2, seconds: 60, conditions: ["model == 'gpt-4o'"], variables: [subject_id, model] }
routes:
  - llm: "gpt-4o"
    authorization:
      pre_invocation:
        - "require(authenticated)"
    rate_limits: [model-limit]
"#;
    let manager = engine_with_apl(policy).await;

    for number in 1..=2 {
        assert!(
            llm_verdict(&manager, "alice", "gpt-4o").await.0,
            "Alice's request #{number} is within the limit on the annotated route"
        );
    }
    assert_eq!(
        llm_verdict(&manager, "alice", "gpt-4o").await,
        (false, Some((CODE_EXCEEDED.to_owned(), Some(429)))),
        "the annotation short-circuit on cmf.llm_input does not affect ratelimit.llm_input"
    );
}

#[tokio::test]
async fn a_request_on_an_llm_route_without_rate_limits_is_not_counted() {
    let policy = r#"
plugins:
  - name: model-limit
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input]
    capabilities: [read_subject]
    config:
      namespace: llm-route-scope
      bindings: { model: llm.model.id, subject_id: subject.id }
      limits:
        - { max: 2, seconds: 60, variables: [subject_id, model] }
routes:
  - llm: "gpt-4o"
    rate_limits: [model-limit]
  - llm: "mini"
"#;
    let manager = engine_with(policy).await;

    for _ in 0..2 {
        assert!(llm_verdict(&manager, "alice", "gpt-4o").await.0);
    }
    assert_eq!(
        llm_verdict(&manager, "alice", "gpt-4o").await,
        (false, Some((CODE_EXCEEDED.to_owned(), Some(429)))),
        "gpt-4o limit is exhausted"
    );
    for number in 1..=5 {
        assert!(
            llm_verdict(&manager, "alice", "mini").await.0,
            "mini is on a route with no rate_limits, request #{number} passes freely"
        );
    }
}

#[tokio::test]
async fn a_step_config_override_builds_its_own_counters() {
    let policy = r#"
plugins:
  - name: model-limit
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input]
    capabilities: [read_subject]
    config:
      namespace: llm-base
      bindings: { model: llm.model.id, subject_id: subject.id }
      limits:
        - { max: 10, seconds: 60, variables: [subject_id, model] }
routes:
  - llm: "gpt-4o"
    rate_limits:
      replace_inherited: true
      steps:
        - name: model-limit
          config:
            namespace: llm-override
            bindings: { model: llm.model.id, subject_id: subject.id }
            limits:
              - { max: 1, seconds: 60, variables: [subject_id, model] }
  - llm: "mini"
    rate_limits: [model-limit]
"#;
    let manager = engine_with(policy).await;

    assert!(llm_verdict(&manager, "alice", "gpt-4o").await.0);
    assert_eq!(
        llm_verdict(&manager, "alice", "gpt-4o").await,
        (false, Some((CODE_EXCEEDED.to_owned(), Some(429)))),
        "the override counter (max: 1) is exhausted"
    );
    for number in 1..=10 {
        assert!(
            llm_verdict(&manager, "alice", "mini").await.0,
            "mini uses the base counter (max: 10), request #{number} is within it"
        );
    }
    assert_eq!(
        llm_verdict(&manager, "alice", "mini").await,
        (false, Some((CODE_EXCEEDED.to_owned(), Some(429)))),
        "mini's base counter is now exhausted at 10"
    );
}

#[test]
fn invalid_llm_input_plugin_configurations_fail_to_load() {
    for (hook, label) in [
        ("cmf.llm_input", "cmf.llm_input"),
        ("cmf.llm_output", "cmf.llm_output"),
    ] {
        let error = load_error(&format!(
            "plugins:\n  - name: model-limit\n    kind: ratelimit/limitador\n    \
             hooks: [{hook}]\n    config:\n      namespace: x\n      \
             limits: [{{max: 1, seconds: 60}}]\nglobal:\n  rate_limits: [model-limit]\n"
        ));
        assert!(
            error.contains("model-limit") && error.contains("ratelimit.llm_input"),
            "{label} must be refused, pointing at ratelimit.llm_input: {error}"
        );
    }

    let error = load_error(
        "plugins:\n  - name: model-limit\n    kind: ratelimit/limitador\n    \
         hooks: [ratelimit.llm_input]\n    config:\n      namespace: x\n      \
         limits: [{max: 1, seconds: 60}]\nroutes:\n  - tool: get_toys\n    \
         rate_limits: [model-limit]\n",
    );
    assert!(
        error.contains("model-limit"),
        "ratelimit.llm_input on a tool: route must fail: {error}"
    );
}

#[test]
fn run_step_naming_a_ratelimit_llm_input_plugin_fails_to_load() {
    let error = load_error_with_apl(
        "plugins:\n  - name: model-limit\n    kind: ratelimit/limitador\n    \
         hooks: [ratelimit.llm_input]\n    config:\n      namespace: x\n      \
         limits: [{max: 1, seconds: 60}]\nroutes:\n  - llm: m\n    \
         authorization:\n      pre_invocation:\n        - \"run(model-limit)\"\n",
    );
    assert!(
        error.contains("model-limit") && error.contains("rate_limits:"),
        "run(model-limit) must be refused, pointing at rate_limits:: {error}"
    );
}

#[test]
fn redis_requires_the_feature_and_a_host_provider() {
    let yaml = POLICY.replace("counter_capacity: 1000", "storage: redis");
    let error = load_error(&yaml);
    assert!(error.contains("experimental-ratelimit-redis"), "{error}");
    assert!(
        error.contains("host-provided connection provider"),
        "{error}"
    );
}

#[test]
fn redis_rejects_an_explicit_counter_capacity_even_at_the_memory_default() {
    let yaml = POLICY.replace(
        "counter_capacity: 1000",
        "storage: redis\n      counter_capacity: 10000",
    );
    let error = load_error(&yaml);
    assert!(
        error.contains("counter_capacity requires storage: memory"),
        "{error}"
    );
}

#[cfg(feature = "experimental-ratelimit-redis")]
#[test]
fn a_redis_client_address_counter_warns_about_index_growth_at_load() {
    let engine = Arc::new(PolicyEngine::default());
    let factory = RateLimitFactory::with_redis_provider(Arc::new(Unavailable::default()));
    engine.register_factory(KIND, Box::new(factory));
    let policy = EDGE_POLICY
        .replace("namespace: edge", "namespace: edge\n      storage: redis")
        .replace(
            "[read_headers]",
            "[read_headers, check_persistent_ratelimit]",
        );
    let (loaded, warnings) = warnings_while(|| engine.load_config_yaml(&policy));
    loaded.expect("Redis policy loads");
    assert!(
        warnings.iter().any(|event| event.contains("http.client_address")
            && event.contains("per-limit index")),
        "an address-keyed Redis counter warns about index growth: {warnings:?}"
    );
}

#[test]
fn an_outage_override_requires_redis_and_names_invalid_values() {
    for (value, detail) in [
        ("allow", "requires storage: redis"),
        ("ignore", "unknown variant"),
    ] {
        let policy = POLICY.replace(
            "counter_capacity: 1000",
            &format!("counter_capacity: 1000\n      on_store_error: {value}"),
        );
        let error = load_error(&policy);
        assert!(
            error.contains("app-ratelimit") && error.contains(detail),
            "{error}"
        );
    }
}

#[cfg(feature = "experimental-ratelimit-redis")]
#[tokio::test]
async fn redis_outage_admission_is_opt_in_and_observable() {
    use std::sync::atomic::Ordering;

    let provider = Arc::new(Unavailable::default());
    let policy = POLICY
        .replace("counter_capacity: 1000", "storage: redis")
        .replace("read_headers]", "read_headers, check_persistent_ratelimit]");

    for mode in ["deny", "allow"] {
        let manager = Arc::new(PolicyEngine::default());
        manager.register_factory(
            KIND,
            Box::new(RateLimitFactory::with_redis_provider(provider.clone())),
        );
        let yaml = policy.replace(
            "storage: redis",
            &format!("storage: redis\n      on_store_error: {mode}"),
        );
        let before = provider.acquisitions.load(Ordering::Relaxed);
        manager.load_config_yaml(&yaml).expect("policy loads");
        manager.initialize().await.expect("initialization is local");
        assert_eq!(provider.acquisitions.load(Ordering::Relaxed), before);

        start_capture();
        let outcome = verdict(&manager, Some("alice"), Some("GET")).await;
        let warnings = finish_capture(tracing::Level::WARN);
        if mode == "allow" {
            assert_eq!(outcome, (true, None));
            assert!(
                warnings.iter().any(|event| {
                    event.contains("app-ratelimit")
                        && event.contains("transient_store")
                        && event.contains("fail_open")
                }),
                "{warnings:?}"
            );
        } else {
            assert_eq!(
                outcome,
                (false, Some((CODE_CHECK_FAILED.to_owned(), Some(503))))
            );
        }
        assert_eq!(provider.acquisitions.load(Ordering::Relaxed), before + 1);

        let expired =
            request(Some("alice"), Some("GET")).with_invocation_deadline(std::time::Duration::ZERO);
        start_capture();
        let outcome = verdict_request(&manager, expired).await;
        let warnings = finish_capture(tracing::Level::WARN);
        assert_eq!(
            outcome,
            (false, Some((CODE_CHECK_FAILED.to_owned(), Some(503)))),
            "an already expired deadline denies in {mode} mode"
        );
        assert_eq!(
            provider.acquisitions.load(Ordering::Relaxed),
            before + 1,
            "the expired check never tries to acquire a connection"
        );
        assert!(
            warnings.iter().all(|event| !event.contains("fail_open")),
            "expiry before the check is not logged as fail-open: {warnings:?}"
        );
    }
}

#[cfg(feature = "experimental-ratelimit-redis")]
#[tokio::test(start_paused = true)]
async fn a_stalled_redis_check_fails_when_its_invocation_deadline_expires() {
    use std::time::Duration;

    let mut settings = minimal_config();
    settings["storage"] = serde_json::json!("redis");
    let mut config = plugin_config(&[HOOK_RATELIMIT_POST_IDENTITY], settings);
    config
        .capabilities
        .insert("check_persistent_ratelimit".to_owned());
    let factory = RateLimitFactory::with_redis_provider(Arc::new(StalledProvider));
    let instance = factory.create(&config).expect("Redis policy loads");
    let mut extensions = Extensions::default().with_invocation_deadline(Duration::from_secs(1));
    extensions.check_persistent_ratelimit = true;
    let check = direct_violation(instance.handlers[0].1.as_ref(), extensions);
    tokio::pin!(check);
    assert!(
        futures::poll!(&mut check).is_pending(),
        "the granted check starts with time remaining"
    );
    let denied = tokio::time::timeout(Duration::from_secs(2), check)
        .await
        .expect("the handler enforces its one-second deadline");
    assert_eq!(denied.code, CODE_CHECK_FAILED);
    assert_eq!(denied.proto_error_code, Some(503));
}

#[cfg(feature = "experimental-ratelimit-redis")]
#[tokio::test(start_paused = true)]
async fn redis_stalls_follow_the_selected_mode_with_or_without_a_host_deadline() {
    use std::time::Duration;

    use praxis_policy_core::context::PluginContext;

    let factory = RateLimitFactory::with_redis_provider(Arc::new(StalledProvider));
    for mode in ["deny", "allow"] {
        let mut settings = minimal_config();
        settings["storage"] = serde_json::json!("redis");
        settings["on_store_error"] = serde_json::json!(mode);
        let mut config = plugin_config(&[HOOK_RATELIMIT_POST_IDENTITY], settings);
        config
            .capabilities
            .insert("check_persistent_ratelimit".to_owned());
        let instance = factory.create(&config).expect("Redis policy loads");
        for deadline in [None, Some(Duration::from_millis(250))] {
            let mut ext = Extensions {
                check_persistent_ratelimit: true,
                ..Default::default()
            };
            if let Some(deadline) = deadline {
                ext = ext.with_invocation_deadline(deadline);
            }
            let started = tokio::time::Instant::now();
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                instance.handlers[0]
                    .1
                    .invoke(&HttpPayload, &ext, &mut PluginContext::new()),
            )
            .await
            .expect("the check is bounded")
            .expect("the handler returns a decision");
            let result =
                praxis_policy_core::executor::extract_erased(result).expect("typed result");
            assert_eq!(
                started.elapsed(),
                deadline.unwrap_or(Duration::from_secs(1))
            );
            assert_eq!(result.continue_processing, mode == "allow");
            if let Some(violation) = result.violation {
                assert_eq!(violation.code, CODE_CHECK_FAILED);
                assert_eq!(violation.proto_error_code, Some(503));
            }
        }
    }
}

#[cfg(feature = "experimental-ratelimit-redis")]
#[tokio::test(start_paused = true)]
async fn redis_fail_open_distinguishes_store_and_executor_timeouts() {
    use std::time::Duration;

    let manager = Arc::new(PolicyEngine::default());
    manager.register_factory(
        KIND,
        Box::new(RateLimitFactory::with_redis_provider(Arc::new(
            StalledProvider,
        ))),
    );
    let policy = format!(
        "engine_settings:\n  plugin_timeout: 1\n{}",
        POLICY
            .replace(
                "counter_capacity: 1000",
                "storage: redis\n      on_store_error: allow"
            )
            .replace("read_headers]", "read_headers, check_persistent_ratelimit]"),
    );
    manager.load_config_yaml(&policy).expect("policy loads");
    manager.initialize().await.expect("initialization is local");

    let short =
        request(Some("alice"), Some("GET")).with_invocation_deadline(Duration::from_millis(250));
    assert_eq!(verdict_request(&manager, short).await, (true, None));

    let long = request(Some("alice"), Some("GET")).with_invocation_deadline(Duration::from_secs(2));
    let violation = violation_at(&manager, HOOK_RATELIMIT_POST_IDENTITY, long)
        .await
        .expect("the engine timeout is a denial");
    assert_eq!(violation.code, "plugin_timeout");
}

#[cfg(feature = "experimental-ratelimit-redis")]
#[tokio::test]
async fn fail_open_still_denies_withheld_grants_and_non_transient_store_errors() {
    use std::sync::atomic::Ordering;

    let provider = Arc::new(Unavailable {
        permanent: true,
        ..Default::default()
    });
    let factory = RateLimitFactory::with_redis_provider(provider.clone());
    let mut settings = minimal_config();
    settings["storage"] = serde_json::json!("redis");
    settings["on_store_error"] = serde_json::json!("allow");
    let mut config = plugin_config(&[HOOK_RATELIMIT_POST_IDENTITY], settings);
    config
        .capabilities
        .insert("check_persistent_ratelimit".to_owned());
    let instance = factory.create(&config).expect("Redis policy loads");
    let handler = instance.handlers[0].1.as_ref();

    let withheld = direct_violation(handler, Extensions::default()).await;
    assert_eq!(withheld.code, CODE_CHECK_FAILED);
    assert_eq!(withheld.proto_error_code, Some(503));
    assert_eq!(provider.acquisitions.load(Ordering::Relaxed), 0);

    let ext = Extensions {
        check_persistent_ratelimit: true,
        ..Default::default()
    };
    assert_eq!(
        direct_violation(handler, ext).await.proto_error_code,
        Some(503)
    );
    assert_eq!(provider.acquisitions.load(Ordering::Relaxed), 1);
}

#[cfg(feature = "experimental-ratelimit-redis")]
#[tokio::test]
async fn registered_redis_factory_requires_a_grant_and_checks_through_its_provider() {
    use std::sync::atomic::Ordering;

    let manager = Arc::new(PolicyEngine::default());
    let provider = Arc::new(Unavailable::default());
    manager.register_factory(KIND, Box::new(RateLimitFactory));
    manager.register_factory(
        KIND,
        Box::new(RateLimitFactory::with_redis_provider(provider.clone())),
    );
    let redis = POLICY.replace("counter_capacity: 1000", "storage: redis");
    let error = manager
        .load_config_yaml(&redis)
        .expect_err("Redis requires the grant");
    assert!(error.to_string().contains("check_persistent_ratelimit"));
    let granted = redis.replace("read_headers]", "read_headers, check_persistent_ratelimit]");
    manager
        .load_config_yaml(&granted)
        .expect("Redis policy loads");
    manager.initialize().await.expect("initialization is local");
    assert_eq!(provider.acquisitions.load(Ordering::Relaxed), 0);
    assert_eq!(
        verdict(&manager, Some("alice"), Some("GET")).await,
        (false, Some((CODE_CHECK_FAILED.to_owned(), Some(503))))
    );
    assert_eq!(provider.acquisitions.load(Ordering::Relaxed), 1);

    let expired =
        request(Some("alice"), Some("GET")).with_invocation_deadline(std::time::Duration::ZERO);
    assert_eq!(
        verdict_request(&manager, expired).await,
        (false, Some((CODE_CHECK_FAILED.to_owned(), Some(503))))
    );
    assert_eq!(
        provider.acquisitions.load(Ordering::Relaxed),
        1,
        "an expired request cannot charge a counter"
    );

    let entries = manager.find_plugin_entries("app-ratelimit");
    let (_, entry) = entries.first().expect("registered limiter has a handler");
    let denied =
        direct_violation(entry.handler.as_ref(), request(Some("alice"), Some("GET"))).await;
    assert_eq!(denied.code, CODE_CHECK_FAILED);
    assert_eq!(denied.proto_error_code, Some(503));
    assert_eq!(
        provider.acquisitions.load(Ordering::Relaxed),
        1,
        "withheld invocation must not acquire a connection"
    );
}

// -----------------------------------------------------------------------------
// Token Accounting Tests
// -----------------------------------------------------------------------------

const TOKEN_POLICY: &str = r#"
plugins:
  - name: token-limit
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input, ratelimit.llm_output]
    capabilities: [read_subject]
    config:
      namespace: llm-tokens
      unit: tokens
      missing_usage_charge: 10
      bindings: { subject_id: subject.id }
      limits:
        - { max: 100, seconds: 60, variables: [subject_id] }
routes:
  - llm: "*"
    rate_limits: [token-limit]
"#;

const CONTEXT_KEY: &str = "ratelimit.context";

#[cfg(feature = "experimental-ratelimit-redis")]
#[tokio::test]
async fn redis_token_hooks_respect_the_invocation_grant_and_report_storage_failures() {
    use praxis_policy_core::context::PluginContext;
    use std::sync::atomic::Ordering;

    let provider = Arc::new(Unavailable::default());
    let factory = RateLimitFactory::with_redis_provider(provider.clone());
    let mut config = plugin_config(
        &[HOOK_RATELIMIT_LLM_INPUT, HOOK_RATELIMIT_LLM_OUTPUT],
        serde_json::json!({
            "namespace": "token-errors", "storage": "redis", "unit": "tokens",
            "missing_usage_charge": 1, "limits": [{"max": 2, "seconds": 60}]
        }),
    );
    config
        .capabilities
        .insert("check_persistent_ratelimit".to_owned());
    let instance = factory.create(&config).expect("token policy loads");
    let payload = MessagePayload {
        message: Message::text(Role::User, ""),
    };
    for (hook, handler) in instance.handlers {
        for (granted, expired) in [(false, false), (true, true), (true, false)] {
            let mut ctx = PluginContext::new();
            ctx.set_local(CONTEXT_KEY, serde_json::json!({}));
            let mut ext = Extensions {
                check_persistent_ratelimit: granted,
                ..Default::default()
            };
            if expired {
                ext = ext.with_invocation_deadline(std::time::Duration::ZERO);
            }
            let before = provider.acquisitions.load(Ordering::Relaxed);
            let result = handler
                .invoke(&payload, &ext, &mut ctx)
                .await
                .expect("handler returns");
            let result =
                praxis_policy_core::executor::extract_erased(result).expect("handler result");
            assert_eq!(
                provider.acquisitions.load(Ordering::Relaxed) - before,
                usize::from(granted && !expired),
                "{hook}"
            );
            if hook == HOOK_RATELIMIT_LLM_INPUT {
                let violation = result
                    .violation
                    .expect("unavailable token check fails closed");
                assert_eq!(violation.code, CODE_CHECK_FAILED);
                assert_eq!(violation.proto_error_code, Some(503));
            } else {
                assert!(
                    result.continue_processing,
                    "an accounting failure allows the completion"
                );
                assert!(
                    ctx.get_local(CONTEXT_KEY).is_none(),
                    "a failed report consumes its context"
                );
            }
        }
    }
}

#[cfg(feature = "experimental-ratelimit-redis")]
#[tokio::test(start_paused = true)]
async fn stalled_token_reports_are_bounded_in_either_outage_mode() {
    use std::time::Duration;

    use praxis_policy_core::context::PluginContext;

    let factory = RateLimitFactory::with_redis_provider(Arc::new(StalledProvider));
    for mode in ["deny", "allow"] {
        let mut config = plugin_config(
            &[HOOK_RATELIMIT_LLM_INPUT, HOOK_RATELIMIT_LLM_OUTPUT],
            serde_json::json!({
                "namespace": "stalled-report", "storage": "redis", "unit": "tokens",
                "on_store_error": mode,
                "missing_usage_charge": 1, "limits": [{"max": 2, "seconds": 60}]
            }),
        );
        config
            .capabilities
            .insert("check_persistent_ratelimit".to_owned());
        let instance = factory.create(&config).expect("Redis policy loads");
        let (_, handler) = instance
            .handlers
            .iter()
            .find(|(hook, _)| *hook == HOOK_RATELIMIT_LLM_OUTPUT)
            .expect("output handler");
        let mut ctx = PluginContext::new();
        ctx.set_local(CONTEXT_KEY, serde_json::json!({}));
        let ext = Extensions {
            check_persistent_ratelimit: true,
            ..Default::default()
        };
        let payload = MessagePayload {
            message: Message::text(Role::Assistant, ""),
        };
        let started = tokio::time::Instant::now();

        let result = tokio::time::timeout(
            Duration::from_secs(2),
            handler.invoke(&payload, &ext, &mut ctx),
        )
        .await
        .expect("the report is bounded")
        .expect("the handler returns a decision");
        let result = praxis_policy_core::executor::extract_erased(result).expect("typed result");

        assert_eq!(started.elapsed(), Duration::from_secs(1));
        assert!(result.continue_processing && result.violation.is_none());
        assert!(
            ctx.get_local(CONTEXT_KEY).is_none(),
            "the report consumes its context once"
        );
    }
}

#[cfg(feature = "experimental-ratelimit-redis")]
#[tokio::test]
async fn fail_open_token_checks_preserve_the_context_for_one_output_report() {
    use std::sync::atomic::Ordering;

    let provider = Arc::new(Unavailable::default());
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(
        KIND,
        Box::new(RateLimitFactory::with_redis_provider(provider.clone())),
    );
    let policy = TOKEN_POLICY
        .replace(
            "capabilities: [read_subject]",
            "capabilities: [read_subject, check_persistent_ratelimit]",
        )
        .replace(
            "unit: tokens",
            "unit: tokens\n      storage: redis\n      on_store_error: allow",
        );
    engine.load_config_yaml(&policy).expect("policy loads");
    engine.initialize().await.expect("initialization is local");

    let check = token_check(&engine, "alice", None).await;
    assert!(check.allowed && check.violation.is_none());
    assert_eq!(
        stored_context(&check.table),
        Some(&serde_json::json!({"subject_id":"alice"}))
    );
    assert_eq!(provider.acquisitions.load(Ordering::Relaxed), 1);

    let report = token_report(&engine, "alice", Some(12), Some(check.table)).await;
    assert!(report.allowed && report.violation.is_none());
    assert_eq!(provider.acquisitions.load(Ordering::Relaxed), 2);
    assert!(stored_context(&report.table).is_none());
    let duplicate = token_report(&engine, "alice", Some(12), Some(report.table)).await;
    assert!(duplicate.allowed);
    assert_eq!(provider.acquisitions.load(Ordering::Relaxed), 2);
}

struct TokenStep {
    allowed: bool,
    violation: Option<PluginViolation>,
    table: PluginContextTable,
}

async fn token_check(
    manager: &PolicyEngine,
    subject: &str,
    table: Option<PluginContextTable>,
) -> TokenStep {
    token_check_for(manager, subject, "gpt-4o", table).await
}

async fn token_check_for(
    manager: &PolicyEngine,
    subject: &str,
    model: &str,
    table: Option<PluginContextTable>,
) -> TokenStep {
    token_dispatch(
        manager,
        HOOK_RATELIMIT_LLM_INPUT,
        llm_request(subject, model),
        table,
    )
    .await
}

async fn token_report(
    manager: &PolicyEngine,
    subject: &str,
    tokens: Option<u32>,
    table: Option<PluginContextTable>,
) -> TokenStep {
    token_report_for(manager, subject, "gpt-4o", tokens, table).await
}

async fn token_report_for(
    manager: &PolicyEngine,
    subject: &str,
    model: &str,
    tokens: Option<u32>,
    table: Option<PluginContextTable>,
) -> TokenStep {
    token_report_usage_for(
        manager,
        subject,
        model,
        tokens.map(|total_tokens| TokenUsage {
            total_tokens,
            ..Default::default()
        }),
        table,
    )
    .await
}

async fn token_report_usage_for(
    manager: &PolicyEngine,
    subject: &str,
    model: &str,
    tokens: Option<TokenUsage>,
    table: Option<PluginContextTable>,
) -> TokenStep {
    let mut extensions = llm_request(subject, model);
    extensions.completion = Some(Arc::new(CompletionExtension {
        tokens,
        ..Default::default()
    }));
    token_dispatch(manager, HOOK_RATELIMIT_LLM_OUTPUT, extensions, table).await
}

async fn token_dispatch(
    manager: &PolicyEngine,
    hook: &str,
    extensions: Extensions,
    table: Option<PluginContextTable>,
) -> TokenStep {
    let (result, _background) = manager
        .invoke_named::<CmfHook>(
            hook,
            MessagePayload {
                message: Message::text(Role::User, ""),
            },
            extensions,
            table,
        )
        .await;
    TokenStep {
        allowed: result.continue_processing,
        violation: result.violation,
        table: result.context_table,
    }
}

/// One full request: check, then report `tokens`. Returns whether the check allowed it.
async fn spend(manager: &PolicyEngine, subject: &str, tokens: Option<u32>) -> bool {
    let check = token_check(manager, subject, None).await;
    if check.allowed {
        token_report(manager, subject, tokens, Some(check.table)).await;
    }
    check.allowed
}

fn stored_context(table: &PluginContextTable) -> Option<&serde_json::Value> {
    table
        .local_states
        .values()
        .find_map(|state| state.get(CONTEXT_KEY))
}

#[tokio::test]
async fn an_exhausted_token_budget_denies_the_check_with_a_429() {
    let manager = engine_with(TOKEN_POLICY).await;
    assert!(
        spend(&manager, "alice", Some(100)).await,
        "the first request is within budget"
    );

    let check = token_check(&manager, "alice", None).await;

    assert!(!check.allowed, "a spent budget denies the next check");
    let violation = check.violation.expect("the denial carries a violation");
    assert_eq!(
        violation.code, CODE_EXCEEDED,
        "the denial is a rate-limit denial"
    );
    assert_eq!(violation.proto_error_code, Some(429), "the denial is a 429");
    let retry_after = violation
        .details
        .get(DETAIL_RETRY_AFTER_SECONDS)
        .and_then(serde_json::Value::as_u64);
    assert!(
        retry_after.is_some_and(|seconds| (1..=60).contains(&seconds)),
        "the denial tells the client when to retry: {retry_after:?}"
    );
    let headers = &violation.details[DETAIL_HTTP_HEADERS];
    assert_eq!(
        headers["X-RateLimit-Limit"],
        serde_json::json!("100, 100;w=60"),
        "the limit header is the draft-03 quota policy: {headers}"
    );
    assert_eq!(
        headers["X-RateLimit-Remaining"],
        serde_json::json!("0"),
        "nothing remains on denial: {headers}"
    );
    assert!(
        headers["X-RateLimit-Reset"]
            .as_str()
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|reset| reset <= 60),
        "the reset is whole seconds within the window: {headers}"
    );
    assert!(
        stored_context(&check.table).is_none(),
        "a denied check leaves no context behind"
    );
}

#[tokio::test]
async fn the_report_charges_the_actual_total_tokens() {
    let manager = engine_with(TOKEN_POLICY).await;

    assert!(
        spend(&manager, "alice", Some(60)).await,
        "60 tokens from an empty budget must be admitted"
    );
    assert!(
        spend(&manager, "alice", Some(39)).await,
        "99 of 100 tokens spent leaves the check open"
    );
    assert!(
        spend(&manager, "alice", Some(1)).await,
        "the check passes while one token remains"
    );
    assert!(
        !token_check(&manager, "alice", None).await.allowed,
        "60 + 39 + 1 tokens exhaust the budget exactly"
    );
    assert!(
        token_check(&manager, "bob", None).await.allowed,
        "another subject has its own counter"
    );
}

#[tokio::test]
async fn weighted_output_tokens_exhaust_a_budget_faster() {
    let policy = TOKEN_POLICY.replace(
        "missing_usage_charge: 10",
        "missing_usage_charge: 10\n      token_weights:\n        output: \"2\"",
    );
    let manager = engine_with(&policy).await;
    let check = token_check(&manager, "alice", None).await;
    assert!(check.allowed, "an empty budget admits the request");

    let report = token_report_usage_for(
        &manager,
        "alice",
        "gpt-4o",
        Some(TokenUsage {
            input_tokens: 20,
            output_tokens: 40,
            total_tokens: 60,
            ..Default::default()
        }),
        Some(check.table),
    )
    .await;
    assert!(
        report.allowed,
        "the already generated response is always allowed"
    );
    assert!(
        !token_check(&manager, "alice", None).await.allowed,
        "20 input plus 40 output at weight two charges 100 budget units, not 60"
    );
}

#[test]
fn token_weight_config_accepts_integer_and_quoted_decimal_values() {
    let policy = TOKEN_POLICY.replace(
        "missing_usage_charge: 10",
        "missing_usage_charge: 10\n      token_weights:\n        input: 1\n        output: \"1.5\"",
    );
    let manager = Arc::new(PolicyEngine::default());
    manager.register_factory(KIND, Box::new(RateLimitFactory));
    manager
        .load_config_yaml(&policy)
        .expect("integer and quoted decimal token weights load exactly");

    let float_policy = TOKEN_POLICY.replace(
        "missing_usage_charge: 10",
        "missing_usage_charge: 10\n      token_weights:\n        output: 1.5",
    );
    assert!(
        load_error(&float_policy).contains("must be quoted"),
        "an unquoted decimal must explain how to preserve its exact value"
    );
}

#[test]
fn token_weight_config_rejects_a_charge_outside_limitadors_counter_range() {
    let policy = TOKEN_POLICY.replace(
        "missing_usage_charge: 10",
        "missing_usage_charge: 10\n      token_weights:\n        output: \"18446744073709551615\"",
    );
    let error = load_error(&policy);
    assert!(
        error.contains("token_weights") && error.contains("signed 64-bit"),
        "a weight that can produce an unsupported counter delta must fail policy loading: {error}"
    );
}

#[tokio::test]
async fn the_check_hands_its_context_to_the_report() {
    let manager = engine_with(TOKEN_POLICY).await;

    let check = token_check(&manager, "alice", None).await;
    assert!(
        check.allowed,
        "allowed check must save its resolved context"
    );
    assert_eq!(
        stored_context(&check.table),
        Some(&serde_json::json!({"subject_id": "alice"})),
        "the allowed check stores the resolved counter keys"
    );

    let report_extensions = Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some(ENTITY_LLM.to_owned()),
            entity_name: Some("gpt-4o".to_owned()),
            ..Default::default()
        })),
        llm: Some(Arc::new(LLMExtension {
            model_id: Some("other-model".to_owned()),
            ..Default::default()
        })),
        completion: Some(Arc::new(CompletionExtension {
            tokens: Some(TokenUsage {
                total_tokens: 100,
                ..Default::default()
            }),
            ..Default::default()
        })),
        ..Default::default()
    };
    let report = token_dispatch(
        &manager,
        HOOK_RATELIMIT_LLM_OUTPUT,
        report_extensions,
        Some(check.table),
    )
    .await;

    assert!(report.allowed, "the report always allows");
    assert!(
        stored_context(&report.table).is_none(),
        "the report consumes the context"
    );
    assert!(
        !token_check(&manager, "alice", None).await.allowed,
        "the tokens landed on the counter the check resolved"
    );
}

#[tokio::test]
async fn missing_or_zero_usage_charges_the_fallback_and_warns() {
    for (label, tokens) in [("absent", None), ("zero", Some(0))] {
        let manager = engine_with(TOKEN_POLICY).await;

        start_capture();
        for _ in 0..9 {
            assert!(
                spend(&manager, "alice", tokens).await,
                "{label}: 10 per request, 9 requests stay within 100"
            );
        }
        let warnings = finish_capture(tracing::Level::WARN);

        assert!(
            spend(&manager, "alice", tokens).await,
            "{label}: the tenth request still passes the check at 90 of 100"
        );
        assert!(
            !token_check(&manager, "alice", None).await.allowed,
            "{label}: ten fallback charges of 10 exhaust the budget"
        );
        assert!(
            warnings
                .iter()
                .any(|event| event.contains("missing_usage_charge")),
            "{label}: the fallback is logged: {warnings:?}"
        );
        assert_eq!(
            warnings
                .iter()
                .filter(|event| event.contains("missing_usage_charge"))
                .count(),
            1,
            "{label}: the warning is logged once per interval"
        );
    }
}

#[tokio::test]
async fn maximal_fallback_reports_keep_the_same_window_exhausted() {
    let policy = TOKEN_POLICY.replace(
        "missing_usage_charge: 10",
        &format!("missing_usage_charge: {}", u32::MAX),
    );
    for tokens in [None, Some(0)] {
        let manager = engine_with(&policy).await;
        let first = token_check(&manager, "alice", None).await;
        let second = token_check(&manager, "alice", None).await;
        assert!(first.allowed, "an empty budget admits the first request");
        assert!(
            second.allowed,
            "an in-flight request has not yet charged the budget"
        );

        for check in [first, second] {
            let report = token_report(&manager, "alice", tokens, Some(check.table)).await;
            assert!(report.allowed, "the already generated response must settle");
            let denied = token_check(&manager, "alice", None).await;
            assert!(
                !denied.allowed,
                "every maximal fallback report keeps the same-window budget exhausted"
            );
            assert_eq!(
                denied
                    .violation
                    .expect("the denial carries a violation")
                    .code,
                CODE_EXCEEDED,
                "the exhausted counter must deny without an accounting failure"
            );
        }
        assert!(
            token_check(&manager, "bob", None).await.allowed,
            "settling Alice's requests must leave Bob's counter untouched"
        );
    }
}

#[test]
fn oversized_fallback_charges_fail_base_and_override_policy_loading() {
    for charge in [u64::from(u32::MAX) + 1, 9_223_372_036_854_775_809, u64::MAX] {
        for policy in [
            TOKEN_POLICY.replace(
                "missing_usage_charge: 10",
                &format!("missing_usage_charge: {charge}"),
            ),
            TOKEN_POLICY.replace(
                "rate_limits: [token-limit]",
                &format!(
                    "rate_limits:
      steps:
        - name: token-limit
          config:
            missing_usage_charge: {charge}"
                ),
            ),
        ] {
            let error = load_error(&policy);
            assert!(
                error.contains("token-limit") && error.contains("u32"),
                "oversized fallback {charge} must fail the plugin's configuration load: {error}"
            );
        }
    }
}

#[tokio::test]
async fn a_report_without_a_check_context_is_an_accounting_error_and_charges_nothing() {
    let manager = engine_with(TOKEN_POLICY).await;

    start_capture();
    let report = token_report(&manager, "alice", Some(100), None).await;
    let errors = finish_capture(tracing::Level::ERROR);

    assert!(
        report.allowed,
        "the model already ran, so the report allows"
    );
    assert!(
        errors
            .iter()
            .any(|event| event.contains("ratelimit accounting error")),
        "the lost charge is logged: {errors:?}"
    );
    assert!(
        token_check(&manager, "alice", None).await.allowed,
        "the counter is unchanged"
    );
}

#[tokio::test]
async fn a_duplicate_report_does_not_charge_twice() {
    let manager = engine_with(TOKEN_POLICY).await;
    let check = token_check(&manager, "alice", None).await;
    let first = token_report(&manager, "alice", Some(60), Some(check.table)).await;

    start_capture();
    let second = token_report(&manager, "alice", Some(60), Some(first.table)).await;
    let errors = finish_capture(tracing::Level::ERROR);

    assert!(second.allowed, "the duplicate is allowed");
    assert!(
        errors
            .iter()
            .any(|event| event.contains("ratelimit accounting error")),
        "the duplicate is logged as an accounting error: {errors:?}"
    );
    assert!(
        spend(&manager, "alice", Some(40)).await,
        "60 tokens were charged once, so the check passes"
    );
    assert!(
        !token_check(&manager, "alice", None).await.allowed,
        "60 + 40 exhaust the budget, so the duplicate added nothing"
    );
}

#[tokio::test]
async fn a_request_the_model_never_served_is_not_charged() {
    let manager = engine_with(TOKEN_POLICY).await;

    for _ in 0..5 {
        let check = token_check(&manager, "alice", None).await;
        assert!(
            check.allowed,
            "an upstream failure after the check never reports"
        );
    }

    assert!(
        token_check(&manager, "alice", None).await.allowed,
        "no report was dispatched, so the counter is unchanged"
    );
}

#[tokio::test]
async fn a_report_dispatched_after_generation_charges_whatever_ended_the_response() {
    // A response-policy deny, a stream end, and a cancel all reach the plugin as
    // the same dispatch: the host sends the report once the response phase ran.
    for label in ["response-policy deny", "stream end", "cancel"] {
        let manager = engine_with(TOKEN_POLICY).await;
        let check = token_check(&manager, "alice", None).await;

        let report = token_report(&manager, "alice", Some(100), Some(check.table)).await;

        assert!(report.allowed, "{label}: the report allows");
        assert!(
            !token_check(&manager, "alice", None).await.allowed,
            "{label}: the generated tokens are charged"
        );
    }
}

#[tokio::test]
async fn a_token_check_without_a_subject_denies_as_no_identity() {
    let manager = engine_with(TOKEN_POLICY).await;
    let mut extensions = llm_request("alice", "gpt-4o");
    extensions.security = None;

    let check = token_dispatch(&manager, HOOK_RATELIMIT_LLM_INPUT, extensions, None).await;

    assert!(!check.allowed, "a limit keyed on the subject needs one");
    let violation = check.violation.expect("the denial carries a violation");
    assert_eq!(
        violation.code, CODE_NO_IDENTITY,
        "the denial names the missing identity"
    );
    assert_eq!(violation.proto_error_code, Some(401), "the denial is a 401");
    assert!(
        stored_context(&check.table).is_none(),
        "a denied check leaves no context behind"
    );
    assert!(
        token_check(&manager, "alice", None).await.allowed,
        "the denial charged nothing"
    );
}

#[tokio::test]
async fn report_uses_stored_bindings_to_evaluate_macro_counter_keys() {
    let policy = r#"
plugins:
  - name: token-limit
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input, ratelimit.llm_output]
    capabilities: [read_subject]
    config:
      namespace: llm-token-context
      unit: tokens
      missing_usage_charge: 10
      bindings: { model: llm.model.id, subject_id: subject.id }
      limits:
        - max: 100
          seconds: 60
          conditions: ["model == 'gpt-4o'"]
          variables: ["['alice', 'bob'].filter(id, id == subject_id).map(id, id)[0]"]
        - max: 100
          seconds: 60
          conditions: ["model == 'mini'"]
          variables: [subject_id]
routes:
  - llm: "*"
    rate_limits: [token-limit]
"#;
    let manager = engine_with(policy).await;

    let check = token_check_for(&manager, "alice", "gpt-4o", None).await;
    assert!(
        check.allowed,
        "gpt-4o must match and the macro key must resolve"
    );
    let stored = stored_context(&check.table).cloned().unwrap_or_default();
    assert_eq!(
        stored.get("model").and_then(serde_json::Value::as_str),
        Some("gpt-4o"),
        "the condition-only value is stored: {stored}"
    );
    assert_eq!(
        stored.get("subject_id").and_then(serde_json::Value::as_str),
        Some("alice"),
        "the report needs the free variable used by the macro: {stored}"
    );

    let report_extensions = Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some(ENTITY_LLM.to_owned()),
            entity_name: Some("gpt-4o".to_owned()),
            ..Default::default()
        })),
        llm: Some(Arc::new(LLMExtension {
            model_id: Some("other-model".to_owned()),
            ..Default::default()
        })),
        completion: Some(Arc::new(CompletionExtension {
            tokens: Some(TokenUsage {
                total_tokens: 100,
                ..Default::default()
            }),
            ..Default::default()
        })),
        ..Default::default()
    };
    token_dispatch(
        &manager,
        HOOK_RATELIMIT_LLM_OUTPUT,
        report_extensions,
        Some(check.table),
    )
    .await;

    assert!(
        !token_check_for(&manager, "alice", "gpt-4o", None)
            .await
            .allowed,
        "the report charged the gpt-4o limit through the macro counter key"
    );
    assert!(
        token_check_for(&manager, "alice", "mini", None)
            .await
            .allowed,
        "the mini limit does not apply to the gpt-4o charge"
    );
    assert!(
        token_check_for(&manager, "bob", "gpt-4o", None)
            .await
            .allowed,
        "the macro key partitions the counter by subject"
    );
}

#[test]
fn invalid_token_accounting_configs_fail_to_load() {
    let both = ["ratelimit.llm_input", "ratelimit.llm_output"];
    let tokens = |extra: serde_json::Value| {
        let mut config = serde_json::json!({
            "namespace": "t",
            "unit": "tokens",
            "missing_usage_charge": 10,
            "limits": [{"max": 100, "seconds": 60}],
        });
        config
            .as_object_mut()
            .expect("an object")
            .extend(extra.as_object().expect("an object").clone());
        config
    };
    for (label, hooks, config, expected) in [
        (
            "output alone",
            &["ratelimit.llm_output"][..],
            tokens(serde_json::json!({})),
            "`ratelimit.llm_output` requires `ratelimit.llm_input` and `unit: tokens`",
        ),
        (
            "output alone without tokens",
            &["ratelimit.llm_output"][..],
            minimal_config(),
            "`ratelimit.llm_output` requires `ratelimit.llm_input` and `unit: tokens`",
        ),
        (
            "a cmf hook beside the LLM hooks",
            &[
                "ratelimit.llm_input",
                "ratelimit.llm_output",
                "cmf.llm_output",
            ][..],
            tokens(serde_json::json!({})),
            "is not served by this kind",
        ),
        (
            "both hooks without a unit",
            &both[..],
            minimal_config(),
            "both LLM hooks require `unit: tokens`",
        ),
        (
            "tokens with one hook",
            &["ratelimit.llm_input"][..],
            tokens(serde_json::json!({})),
            "`unit: tokens` requires both",
        ),
        (
            "tokens without a fallback",
            &both[..],
            tokens(serde_json::json!({"missing_usage_charge": null})),
            "`missing_usage_charge` is required when `unit: tokens`",
        ),
        (
            "requests with a fallback",
            &["ratelimit.llm_input"][..],
            {
                let mut config = minimal_config();
                config["missing_usage_charge"] = serde_json::json!(10);
                config
            },
            "`missing_usage_charge` requires `unit: tokens`",
        ),
        (
            "a legacy alias resolved after the response",
            &both[..],
            tokens(serde_json::json!({
                "bindings": {"used": "completion.tokens.total"},
                "limits": [{"max": 100, "seconds": 60, "variables": ["used"]}],
            })),
            "completion.tokens.total",
        ),
        (
            "a binding resolved after the response",
            &both[..],
            tokens(serde_json::json!({
                "bindings": {"used": "llm.output.tokens"},
                "limits": [{"max": 100, "seconds": 60, "variables": ["used"]}],
            })),
            "llm.output.tokens",
        ),
    ] {
        let error = construction_error(&plugin_config(hooks, config));
        assert!(error.contains(expected), "{label}: {error}");
    }
}

#[test]
fn request_counting_refuses_a_binding_the_response_sets() {
    for hook in [
        "ratelimit.pre_identity",
        "ratelimit.post_identity",
        "ratelimit.llm_input",
    ] {
        for attribute in ["llm.output.tokens.total", "completion.model"] {
            let config = serde_json::json!({
                "namespace": "t",
                "bindings": {"used": attribute},
                "limits": [{"max": 100, "seconds": 60, "variables": ["used"]}],
            });
            let error = construction_error(&plugin_config(&[hook], config));
            assert!(
                error.contains(attribute)
                    && error.contains("only present after the model responds"),
                "{hook} must refuse `{attribute}` at load: {error}"
            );
        }
    }
}

#[test]
fn a_step_override_cannot_change_the_unit_the_hooks_declare() {
    let error = load_error(
        r#"
plugins:
  - name: token-limit
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input, ratelimit.llm_output]
    capabilities: [read_subject]
    config:
      namespace: llm-tokens
      unit: tokens
      missing_usage_charge: 10
      bindings: { subject_id: subject.id }
      limits:
        - { max: 100, seconds: 60, variables: [subject_id] }
routes:
  - llm: "*"
    rate_limits:
      steps:
        - name: token-limit
          config:
            unit: requests
"#,
    );
    assert!(
        error.contains("token-limit") && error.contains("both LLM hooks require `unit: tokens`"),
        "an override that drops the unit must fail the load: {error}"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

#[cfg(feature = "experimental-ratelimit-redis")]
struct StalledProvider;

#[cfg(feature = "experimental-ratelimit-redis")]
#[async_trait::async_trait]
impl limitador::storage::redis::AsyncRedisConnectionProvider for StalledProvider {
    async fn acquire(
        &self,
    ) -> Result<limitador::storage::redis::AsyncRedisConnection<'_>, limitador::storage::StorageErr>
    {
        std::future::pending().await
    }
}

#[cfg(feature = "experimental-ratelimit-redis")]
#[derive(Default)]
struct Unavailable {
    acquisitions: std::sync::atomic::AtomicUsize,
    permanent: bool,
}

#[cfg(feature = "experimental-ratelimit-redis")]
#[async_trait::async_trait]
impl limitador::storage::redis::AsyncRedisConnectionProvider for Unavailable {
    async fn acquire(
        &self,
    ) -> Result<limitador::storage::redis::AsyncRedisConnection<'_>, limitador::storage::StorageErr>
    {
        self.acquisitions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Err(limitador::storage::StorageErr::with_source(
            "offline",
            std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
            !self.permanent,
        ))
    }
}

async fn engine_with(policy: &str) -> Arc<PolicyEngine> {
    let manager = Arc::new(PolicyEngine::default());
    manager.register_factory(KIND, Box::new(RateLimitFactory));
    manager
        .load_config_yaml(policy)
        .expect("rate-limit config loads");
    manager
        .initialize()
        .await
        .expect("rate limiter initializes");
    manager
}

#[cfg(any(feature = "fips", feature = "experimental-ratelimit-redis"))]
async fn direct_violation(
    handler: &dyn praxis_policy_core::registry::AnyHookHandler,
    extensions: Extensions,
) -> PluginViolation {
    let result = handler
        .invoke(&HttpPayload, &extensions, &mut Default::default())
        .await
        .expect("handler returns a result");
    let result = praxis_policy_core::executor::extract_erased(result).expect("handler result");
    assert!(!result.continue_processing, "the handler halts processing");
    result.violation.expect("handler denies")
}

async fn engine() -> Arc<PolicyEngine> {
    engine_with(POLICY).await
}

async fn engine_with_apl(policy: &str) -> Arc<PolicyEngine> {
    let manager = Arc::new(PolicyEngine::default());
    register_apl(
        &manager,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: Arc::new(MemorySessionStore::new()),
            pdps: Vec::new(),
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: None,
        },
    );
    manager.register_factory(KIND, Box::new(RateLimitFactory));
    manager
        .load_config_yaml(policy)
        .expect("rate-limit config loads");
    manager
        .initialize()
        .await
        .expect("rate limiter initializes");
    manager
}

fn load_error(policy: &str) -> String {
    let manager = Arc::new(PolicyEngine::default());
    manager.register_factory(KIND, Box::new(RateLimitFactory));
    manager
        .load_config_yaml(policy)
        .expect_err("the config must fail to load")
        .to_string()
}

fn load_error_with_apl(policy: &str) -> String {
    let manager = Arc::new(PolicyEngine::default());
    register_apl(
        &manager,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: Arc::new(MemorySessionStore::new()),
            pdps: Vec::new(),
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: None,
        },
    );
    manager.register_factory(KIND, Box::new(RateLimitFactory));
    manager
        .load_config_yaml(policy)
        .expect_err("the config must fail to load")
        .to_string()
}

fn construction_error(config: &PluginConfig) -> String {
    RateLimitFactory
        .create(config)
        .err()
        .expect("the config must fail at construction")
        .to_string()
}

fn plugin_config(hooks: &[&str], config: serde_json::Value) -> PluginConfig {
    PluginConfig {
        name: "app-ratelimit".to_owned(),
        kind: KIND.to_owned(),
        hooks: hooks.iter().map(|hook| (*hook).to_owned()).collect(),
        config: Some(config),
        ..Default::default()
    }
}

fn minimal_config() -> serde_json::Value {
    serde_json::json!({
        "namespace": "toystore",
        "limits": [{"max": 1, "seconds": 60}],
    })
}

fn request_with_plan(
    subject_id: Option<&str>,
    method: Option<&str>,
    plan: Option<&str>,
) -> Extensions {
    request_with_plan_at_path(subject_id, method, plan, "/toys")
}

fn request_with_plan_at_path(
    subject_id: Option<&str>,
    method: Option<&str>,
    plan: Option<&str>,
    path: &str,
) -> Extensions {
    Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some(ENTITY_HTTP.to_owned()),
            entity_name: Some(ENTITY_NAME_GLOBAL.to_owned()),
            ..Default::default()
        })),
        http: Some(Arc::new(HttpExtension {
            method: method.map(str::to_owned),
            path: Some(path.to_owned()),
            ..Default::default()
        })),
        security: Some(Arc::new(SecurityExtension {
            subject: subject_id.map(|id| SubjectExtension {
                id: Some(id.to_owned()),
                claims: plan.map_or_else(HashMap::new, |value| {
                    HashMap::from([("plan".to_owned(), serde_json::json!(value))])
                }),
                ..Default::default()
            }),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn request(subject_id: Option<&str>, method: Option<&str>) -> Extensions {
    request_with_plan(subject_id, method, None)
}

fn request_at_path(subject_id: &str, method: &str, path: &str) -> Extensions {
    request_with_plan_at_path(Some(subject_id), Some(method), None, path)
}

fn gateway_request(user: &str, path: &str) -> Extensions {
    let mut extensions = request_with_plan_at_path(None, Some("GET"), None, path);
    Arc::make_mut(extensions.http.as_mut().expect("HTTP request fixture"))
        .request_headers
        .insert("x-demo-user".to_owned(), user.to_owned());
    extensions
}

fn edge_request(client_address: Option<&str>) -> Extensions {
    let mut extensions = request_with_plan_at_path(None, Some("GET"), None, "/toys");
    if let Some(address) = client_address {
        Arc::make_mut(extensions.http.as_mut().expect("HTTP request fixture"))
            .set_client_address(address);
    }
    extensions
}

async fn verdict_at(manager: &PolicyEngine, hook: &str, extensions: Extensions) -> Verdict {
    let (result, _background) = manager
        .invoke_named::<HttpHook>(hook, HttpPayload, extensions, None)
        .await;
    (
        result.continue_processing,
        result.violation.map(|v| (v.code, v.proto_error_code)),
    )
}

async fn violation_at(
    manager: &PolicyEngine,
    hook: &str,
    extensions: Extensions,
) -> Option<PluginViolation> {
    let (result, _background) = manager
        .invoke_named::<HttpHook>(hook, HttpPayload, extensions, None)
        .await;
    result.violation
}

async fn verdict_request(manager: &PolicyEngine, extensions: Extensions) -> Verdict {
    verdict_at(manager, HOOK_RATELIMIT_POST_IDENTITY, extensions).await
}

async fn pre_identity_verdict(manager: &PolicyEngine, extensions: Extensions) -> Verdict {
    verdict_at(manager, HOOK_RATELIMIT_PRE_IDENTITY, extensions).await
}

async fn verdict(
    manager: &PolicyEngine,
    subject_id: Option<&str>,
    method: Option<&str>,
) -> Verdict {
    verdict_request(manager, request(subject_id, method)).await
}

thread_local! {
    static EVENTS: RefCell<Option<Vec<(tracing::Level, String)>>> = const { RefCell::new(None) };
}

/// Installed once for the whole binary, because callsite interest is cached
/// process-wide; the thread-local sink keeps each test's events its own.
struct EventCapture;

struct Render(String);

impl tracing::field::Visit for Render {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!(" {}={value:?}", field.name()));
    }
}

impl tracing::Subscriber for EventCapture {
    fn register_callsite(&self, _: &tracing::Metadata<'_>) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::always()
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::TRACE)
    }

    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut render = Render(String::new());
        event.record(&mut render);
        EVENTS.with_borrow_mut(|sink| {
            if let Some(events) = sink.as_mut() {
                events.push((*event.metadata().level(), render.0));
            }
        });
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Start collecting this thread's events, dropping any left from before.
fn start_capture() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        tracing::subscriber::set_global_default(EventCapture)
            .expect("no other subscriber is installed in this test binary");
    });
    EVENTS.with_borrow_mut(|sink| *sink = Some(Vec::new()));
}

/// Stop collecting and return the events at `level` since capture began.
fn finish_capture(level: tracing::Level) -> Vec<String> {
    EVENTS
        .with_borrow_mut(Option::take)
        .unwrap_or_default()
        .into_iter()
        .filter(|(event_level, _)| *event_level == level)
        .map(|(_, event)| event)
        .collect()
}

fn warnings_while<T>(body: impl FnOnce() -> T) -> (T, Vec<String>) {
    start_capture();
    let value = body();
    (value, finish_capture(tracing::Level::WARN))
}

fn llm_request(subject_id: &str, model: &str) -> Extensions {
    Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some(ENTITY_LLM.to_owned()),
            entity_name: Some(model.to_owned()),
            ..Default::default()
        })),
        llm: Some(Arc::new(LLMExtension {
            model_id: Some(model.to_owned()),
            ..Default::default()
        })),
        security: Some(Arc::new(SecurityExtension {
            subject: Some(SubjectExtension {
                id: Some(subject_id.to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        })),
        ..Default::default()
    }
}

async fn llm_verdict(manager: &PolicyEngine, subject_id: &str, model: &str) -> Verdict {
    let (result, _background) = manager
        .invoke_named::<CmfHook>(
            HOOK_RATELIMIT_LLM_INPUT,
            MessagePayload {
                message: Message::text(Role::User, ""),
            },
            llm_request(subject_id, model),
            None,
        )
        .await;
    (
        result.continue_processing,
        result.violation.map(|v| (v.code, v.proto_error_code)),
    )
}
