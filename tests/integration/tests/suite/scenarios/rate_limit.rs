// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Rate limits at both rate-limit hooks, driven through the reference host:
//! the edge limit runs before identity, the per-user limit after it, and
//! each counts once per call.

use praxis_policy::praxis_policy_apl_cmf::constants::{DETAIL_HTTP_HEADERS, DETAIL_HTTP_STATUS};
use praxis_policy_builtins::plugins::ratelimit::{CODE_EXCEEDED, CODE_MISSING_ATTRIBUTE};
use praxis_policy_test_utils::fixtures::{
    self, DIRECTORY_LIMIT, EDGE_LIMIT, USER_LIMIT, rate_limit_with,
};
use praxis_policy_test_utils::host::{Call, Outcome, RefHost, Stage};
use praxis_policy_test_utils::idp::{self, Persona};
use serde_json::json;

use super::{planted, upstream_calls};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// A tool no route names, so only the global limits apply to it.
const UNROUTED_TOOL: &str = "search_repos";

/// The tool whose route adds its own limiter.
const ROUTED_TOOL: &str = "get_directory";

const ALICE_ADDRESS: &str = "203.0.113.7";

const BOB_ADDRESS: &str = "198.51.100.4";

const OTHER_ADDRESS: &str = "192.0.2.10";

/// The alarm the engine raises when identity runs without the pre-identity
/// stage.
const STAGE_SKIPPED_ALARM: &str = "rate_limit_stage_skipped";

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn a_per_user_limit_allows_its_limit_and_then_denies_with_429() {
    let host = start(&fixtures::rate_limit()).await;
    for number in 1..=USER_LIMIT {
        let out = host.call(call(Persona::Alice, ALICE_ADDRESS)).await;
        assert!(
            out.allowed() && out.violation.is_none(),
            "Alice's call #{number} is within her limit and carries no rate-limit headers: \
             {:?}",
            out.violation
        );
    }
    let call = call(Persona::Alice, ALICE_ADDRESS);
    let planted = planted(&call);
    let out = host.call(call).await;
    assert_exceeded(&out, Stage::PostIdentityRateLimit);
    assert_eq!(
        out.detail("limit"),
        Some(&json!(USER_LIMIT)),
        "the 429 reports the per-user limit"
    );
    // The engine's side of the contract only: the host renders these.
    let headers = out
        .detail(DETAIL_HTTP_HEADERS)
        .and_then(serde_json::Value::as_object)
        .expect("the 429 carries headers for the host to render");
    assert_eq!(
        headers.get("X-RateLimit-Limit"),
        Some(&json!(format!("{USER_LIMIT}, {USER_LIMIT};w=60"))),
        "the limit is the per-user quota policy"
    );
    assert_eq!(
        headers.get("X-RateLimit-Remaining"),
        Some(&json!("0")),
        "nothing remains on denial"
    );
    let reset: u64 = headers
        .get("X-RateLimit-Reset")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.parse().ok())
        .expect("the reset is whole seconds");
    let retry_after = out
        .detail("retry_after_seconds")
        .and_then(serde_json::Value::as_u64)
        .expect("Retry-After's source is kept");
    assert!(
        reset <= retry_after && retry_after <= 60,
        "the reset is the counter's expiry, at most the rounded-up retry: {reset} vs \
         {retry_after}"
    );
    assert_eq!(headers.len(), 3, "only the rate-limit headers: {headers:?}");
    assert_eq!(
        upstream_calls(&host),
        usize::try_from(USER_LIMIT).expect("fits usize"),
        "the upstream saw exactly the calls within the limit"
    );
    out.assert_no_leaks(&planted);
}

#[tokio::test]
async fn one_subject_exhausting_its_limit_leaves_another_untouched() {
    let host = start(&fixtures::rate_limit()).await;
    for _ in 0..USER_LIMIT {
        host.call(call(Persona::Alice, ALICE_ADDRESS)).await;
    }
    assert_exceeded(
        &host.call(call(Persona::Alice, ALICE_ADDRESS)).await,
        Stage::PostIdentityRateLimit,
    );
    for number in 1..=USER_LIMIT {
        let out = host.call(call(Persona::Bob, BOB_ADDRESS)).await;
        assert!(
            out.allowed(),
            "Bob's call #{number} counts on his own counter: {:?}",
            out.violation
        );
    }
}

#[tokio::test]
async fn the_edge_limit_runs_before_identity() {
    let host = start(&fixtures::rate_limit()).await;
    for number in 1..=EDGE_LIMIT {
        let out = host.call(invalid_token(ALICE_ADDRESS)).await;
        assert_eq!(
            out.denied_at,
            Some(Stage::Identity),
            "invalid call #{number} is within the edge limit, so identity rejects it: {:?}",
            out.violation
        );
        assert!(
            out.violation_code().is_some_and(|c| c.starts_with("auth.")),
            "identity rejects invalid call #{number}: {:?}",
            out.violation
        );
    }
    let call = invalid_token(ALICE_ADDRESS);
    let planted = planted(&call);
    let out = host.call(call).await;
    assert_exceeded(&out, Stage::PreIdentityRateLimit);
    assert_eq!(
        out.detail(DETAIL_HTTP_HEADERS)
            .and_then(|headers| headers.get("X-RateLimit-Limit")),
        Some(&json!(format!("{EDGE_LIMIT}, {EDGE_LIMIT};w=60"))),
        "a pre-identity 429 carries the edge limit's headers"
    );
    assert_eq!(
        upstream_calls(&host),
        0,
        "no call with an invalid token reached the upstream"
    );
    out.assert_no_leaks(&planted);
}

#[tokio::test]
async fn a_tool_call_resolving_identity_twice_counts_once_per_stage() {
    let host = start(&rate_limit_with(USER_LIMIT, USER_LIMIT)).await;
    for number in 1..=USER_LIMIT {
        let out = host.call(call(Persona::Alice, ALICE_ADDRESS)).await;
        assert!(
            out.allowed(),
            "call #{number} spends one unit of each limit, not one per identity call: {:?}",
            out.violation
        );
    }
    assert_exceeded(
        &host.call(call(Persona::Alice, ALICE_ADDRESS)).await,
        Stage::PreIdentityRateLimit,
    );
    assert_exceeded(
        &host.call(call(Persona::Alice, OTHER_ADDRESS)).await,
        Stage::PostIdentityRateLimit,
    );
}

#[tokio::test]
async fn a_missing_client_address_denies_before_the_upstream() {
    let host = start(&fixtures::rate_limit()).await;
    let call = Call::new(Persona::Alice, UNROUTED_TOOL);
    let planted = planted(&call);
    let out = host.call(call).await;
    assert_eq!(
        out.denied_at,
        Some(Stage::PreIdentityRateLimit),
        "a limiter bound to the client address fails closed without one: {:?}",
        out.violation
    );
    assert_eq!(
        out.violation_code(),
        Some(CODE_MISSING_ATTRIBUTE),
        "the deny names the missing attribute class"
    );
    assert_eq!(
        out.detail(DETAIL_HTTP_STATUS),
        Some(&json!(400)),
        "a request lacking what the limit needs is a bad request"
    );
    assert_eq!(upstream_calls(&host), 0, "the upstream was never reached");
    out.assert_no_leaks(&planted);
}

#[tokio::test]
async fn a_tool_route_stacks_its_limit_on_the_global_list() {
    let host = start(&fixtures::rate_limit()).await;
    for number in 1..=DIRECTORY_LIMIT {
        let out = host
            .call(Call::new(Persona::Alice, ROUTED_TOOL).client_address(ALICE_ADDRESS))
            .await;
        assert!(
            out.allowed(),
            "directory call #{number} is within the route limit: {:?}",
            out.violation
        );
    }
    let out = host
        .call(Call::new(Persona::Alice, ROUTED_TOOL).client_address(ALICE_ADDRESS))
        .await;
    assert_exceeded(&out, Stage::PostIdentityRateLimit);
    assert_eq!(
        out.detail("limit"),
        Some(&json!(DIRECTORY_LIMIT)),
        "the route's own limiter denied"
    );
    let out = host.call(call(Persona::Alice, ALICE_ADDRESS)).await;
    assert!(
        out.allowed(),
        "an unrouted tool runs on the global limits alone: {:?}",
        out.violation
    );
    assert_eq!(
        upstream_calls(&host),
        usize::try_from(DIRECTORY_LIMIT + 1).expect("fits usize"),
        "only the allowed calls reached the upstream"
    );
}

#[tokio::test]
async fn a_conforming_host_raises_no_stage_alarm() {
    let host = start(&fixtures::rate_limit()).await;
    for persona in [Persona::Alice, Persona::Bob] {
        let out = host.call(call(persona, ALICE_ADDRESS)).await;
        assert!(out.allowed(), "{persona:?} is allowed: {:?}", out.violation);
        let alarms: Vec<String> = out
            .events
            .logs()
            .into_iter()
            .filter(|line| line.contains(STAGE_SKIPPED_ALARM))
            .collect();
        assert!(
            alarms.is_empty(),
            "the host ran the pre-identity stage on the table identity saw: {alarms:?}"
        );
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

async fn start(yaml: &str) -> RefHost {
    RefHost::builder()
        .start(yaml)
        .await
        .expect("the rate-limit fixture starts")
}

fn call(persona: Persona, address: &str) -> Call {
    Call::new(persona, UNROUTED_TOOL).client_address(address)
}

/// A call whose user token is signed by a key the realm does not publish.
fn invalid_token(address: &str) -> Call {
    let header = json!({ "alg": "RS256", "typ": "JWT", "kid": "not-the-realm-key" });
    let forged = idp::forge(&header, &Persona::Alice.claims(), idp::Signer::Foreign);
    call(Persona::Alice, address).header("x-user-token", &forged)
}

fn assert_exceeded(out: &Outcome, stage: Stage) {
    assert_eq!(
        out.denied_at,
        Some(stage),
        "the call stops at {stage:?}: {:?}",
        out.violation
    );
    assert_eq!(
        out.violation_code(),
        Some(CODE_EXCEEDED),
        "the deny is the rate limit's"
    );
    assert_eq!(
        out.proto_error_code(),
        Some(429),
        "the deny carries 429 for the wire"
    );
    assert_eq!(
        out.detail(DETAIL_HTTP_STATUS),
        Some(&json!(429)),
        "the details carry the HTTP status"
    );
    assert!(
        out.upstream.is_none(),
        "a rate-limited call never reaches the upstream"
    );
}

#[cfg(feature = "experimental-ratelimit-redis")]
pub(super) mod redis_counters {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use limitador::storage::StorageErr;
    use limitador::storage::redis::{AsyncRedisConnection, AsyncRedisConnectionProvider};
    use praxis_policy::{RATELIMIT_KIND, RateLimitFactory};
    use praxis_policy_core::cmf::constants::{ENTITY_HTTP, ENTITY_LLM, ENTITY_NAME_GLOBAL};
    use praxis_policy_core::cmf::{CmfHook, Message, MessagePayload, Role};
    use praxis_policy_core::context::PluginContextTable;
    use praxis_policy_core::engine::PolicyEngine;
    use praxis_policy_core::executor::PipelineResult;
    use praxis_policy_core::extensions::{
        CompletionExtension, Extensions, MetaExtension, TokenUsage,
    };
    use praxis_policy_core::http_hook::{HttpHook, HttpPayload};
    use praxis_policy_core::ratelimit_hook::{
        HOOK_RATELIMIT_LLM_INPUT, HOOK_RATELIMIT_LLM_OUTPUT, HOOK_RATELIMIT_PRE_IDENTITY,
    };
    use redis::aio::{ConnectionLike, ConnectionManager};
    use redis::{Cmd, ErrorKind, Pipeline, RedisError, RedisFuture, Value};

    pub(crate) async fn shares_counters_across_engines_and_policy_reload(url: String) {
        tokio::time::timeout(Duration::from_secs(60), async {
            let namespace = praxis_policy_test_utils::live::valkey_test_prefix();
            let guide = include_str!("../../../../../docs/content/guides/rate-limiting.md");
            let (_, section) = guide
                .split_once("### Redis-backed counters")
                .expect("Redis guide section");
            let (_, block) = section
                .split_once("```yaml\n")
                .expect("Redis policy example");
            let (example, _) = block.split_once("\n```").expect("closed YAML block");
            let yaml = example.replace("shared-edge-requests", &namespace);
            assert_ne!(yaml, example, "each run must use its own Redis namespace");
            let client = redis::Client::open(url).expect("valid test endpoint");
            let a = load_engine(
                &yaml,
                Arc::new(client.get_connection_manager().await.expect("provider A")),
            )
            .await;
            let provider_b = Arc::new(client.get_connection_manager().await.expect("provider B"));
            let b = load_engine(&yaml, provider_b).await;

            assert_eq!(
                check(&a).await,
                (true, None),
                "the fresh namespace must admit its first request"
            );
            let exceeded = (false, Some(("ratelimit.exceeded".to_owned(), Some(429))));
            assert_eq!(
                check(&b).await,
                exceeded,
                "engine B must observe the counter charged by engine A"
            );
            b.unregister("edge").expect("engine B has the edge limiter");
            b.load_config_yaml(&yaml)
                .expect("rate-limit policy reloads");
            assert_eq!(
                check(&b).await,
                exceeded,
                "reloading the policy must preserve the exhausted counter"
            );
        })
        .await
        .expect("scenario must finish within the counter window");
    }

    pub(crate) async fn shares_reported_token_usage_across_engines(url: String) {
        let namespace = praxis_policy_test_utils::live::valkey_test_prefix();
        let yaml = format!(
            "plugins:
  - name: tokens
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input, ratelimit.llm_output]
    capabilities: [check_persistent_ratelimit]
    config:
      namespace: '{namespace}'
      storage: redis
      unit: tokens
      missing_usage_charge: 1
      limits: [{{max: 3, seconds: 600}}]
routes:
  - llm: '*'
    rate_limits: [tokens]"
        );
        let client = redis::Client::open(url).expect("valid test endpoint");
        let a = load_engine(
            &yaml,
            Arc::new(client.get_connection_manager().await.expect("provider A")),
        )
        .await;
        let b = load_engine(
            &yaml,
            Arc::new(client.get_connection_manager().await.expect("provider B")),
        )
        .await;

        let first = token_hook(&a, HOOK_RATELIMIT_LLM_INPUT, None, None).await;
        assert!(
            first.continue_processing,
            "the fresh budget admits the first input"
        );
        let report = token_hook(
            &a,
            HOOK_RATELIMIT_LLM_OUTPUT,
            Some(first.context_table),
            Some(2),
        )
        .await;
        assert!(
            report.continue_processing,
            "reporting usage allows the completion"
        );

        let second = token_hook(&b, HOOK_RATELIMIT_LLM_INPUT, None, None).await;
        assert!(
            second.continue_processing,
            "the first check and two-token report leave one token"
        );
        let report = token_hook(
            &b,
            HOOK_RATELIMIT_LLM_OUTPUT,
            Some(second.context_table),
            None,
        )
        .await;
        assert!(
            report.continue_processing,
            "reporting usage allows the completion"
        );
        let denied = token_hook(&a, HOOK_RATELIMIT_LLM_INPUT, None, None).await;
        let violation = denied
            .violation
            .expect("the fallback charge on B exhausts the shared budget");
        assert_eq!(
            violation.code, "ratelimit.exceeded",
            "engine A observes the shared budget exhaustion"
        );
        assert_eq!(
            violation.proto_error_code,
            Some(429),
            "token budget exhaustion returns HTTP 429"
        );
    }

    pub(crate) async fn shares_weighted_token_usage_across_engines(url: String) {
        let namespace = praxis_policy_test_utils::live::valkey_test_prefix();
        let yaml = format!(
            "plugins:
  - name: tokens
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input, ratelimit.llm_output]
    capabilities: [check_persistent_ratelimit]
    config:
      namespace: '{namespace}'
      storage: redis
      unit: tokens
      missing_usage_charge: 1
      token_weights:
        output: \"2\"
      limits: [{{max: 99, seconds: 600}}]
routes:
  - llm: '*'
    rate_limits: [tokens]"
        );
        let client = redis::Client::open(url).expect("valid test endpoint");
        let a = load_engine(
            &yaml,
            Arc::new(client.get_connection_manager().await.expect("provider A")),
        )
        .await;
        let b = load_engine(
            &yaml,
            Arc::new(client.get_connection_manager().await.expect("provider B")),
        )
        .await;

        let first = token_hook(&a, HOOK_RATELIMIT_LLM_INPUT, None, None).await;
        assert!(
            first.continue_processing,
            "the fresh budget admits the first input"
        );
        let report = token_usage_hook(
            &a,
            HOOK_RATELIMIT_LLM_OUTPUT,
            Some(first.context_table),
            Some(TokenUsage {
                input_tokens: 20,
                output_tokens: 40,
                total_tokens: 60,
                ..Default::default()
            }),
        )
        .await;
        assert!(
            report.continue_processing,
            "reporting a 100-unit weighted charge allows the completed response"
        );

        let denied = token_hook(&b, HOOK_RATELIMIT_LLM_INPUT, None, None).await;
        let violation = denied
            .violation
            .expect("engine B observes the weighted charge through Redis");
        assert_eq!(
            violation.code, "ratelimit.exceeded",
            "20 input tokens plus 40 output tokens at weight two exceed the 99-unit budget"
        );
        assert_eq!(
            violation.proto_error_code,
            Some(429),
            "weighted token budget exhaustion returns HTTP 429"
        );
    }

    pub(crate) async fn keeps_request_and_token_counters_apart(url: String) {
        let namespace = praxis_policy_test_utils::live::valkey_test_prefix();
        let yaml = format!(
            "plugins:
  - name: requests
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input]
    capabilities: [check_persistent_ratelimit]
    config:
      namespace: '{namespace}'
      storage: redis
      limits: [{{max: 1, seconds: 600}}]
  - name: tokens
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input, ratelimit.llm_output]
    capabilities: [check_persistent_ratelimit]
    config:
      namespace: '{namespace}'
      storage: redis
      unit: tokens
      missing_usage_charge: 1
      limits: [{{max: 1, seconds: 600}}]
routes:
  - llm: '*'
    rate_limits: [requests, tokens]"
        );
        let client = redis::Client::open(url).expect("valid test endpoint");
        let engine = load_engine(
            &yaml,
            Arc::new(client.get_connection_manager().await.expect("provider")),
        )
        .await;

        let first = token_hook(&engine, HOOK_RATELIMIT_LLM_INPUT, None, None).await;
        assert!(
            first.continue_processing,
            "the request charge must not use up the token budget with equal rules: {:?}",
            first.violation
        );
        let second = token_hook(&engine, HOOK_RATELIMIT_LLM_INPUT, None, None).await;
        let violation = second
            .violation
            .expect("the second request exceeds the request budget");
        assert_eq!(
            violation.plugin_name.as_deref(),
            Some("requests"),
            "the request limiter, not the token limiter, denies"
        );
    }

    pub(crate) async fn fail_open_tokens_are_charged_after_store_recovery(url: String) {
        let namespace = praxis_policy_test_utils::live::valkey_test_prefix();
        let yaml = format!(
            "plugins:
  - name: tokens
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input, ratelimit.llm_output]
    capabilities: [check_persistent_ratelimit]
    config:
      namespace: '{namespace}'
      storage: redis
      on_store_error: allow
      unit: tokens
      missing_usage_charge: 1
      limits: [{{max: 3, seconds: 600}}]
routes:
  - llm: '*'
    rate_limits: [tokens]"
        );
        let client = redis::Client::open(url).expect("valid test endpoint");
        let connection = client
            .get_connection_manager()
            .await
            .expect("live Valkey provider");
        let provider = Arc::new(FailFirstAcquire {
            connection,
            failed_acquisitions: AtomicUsize::new(0),
        });
        let engine = load_engine(&yaml, provider.clone()).await;

        assert_eq!(
            provider.failed_acquisitions.load(Ordering::Relaxed),
            0,
            "policy setup did not consume the injected failure"
        );
        let first = token_hook(&engine, HOOK_RATELIMIT_LLM_INPUT, None, None).await;
        assert_eq!(
            provider.failed_acquisitions.load(Ordering::Relaxed),
            1,
            "the first input check reached the failing store"
        );
        assert!(
            first.continue_processing,
            "the transient error admits the input"
        );

        let report = token_hook(
            &engine,
            HOOK_RATELIMIT_LLM_OUTPUT,
            Some(first.context_table),
            Some(2),
        )
        .await;
        assert!(
            report.continue_processing,
            "the model response completes after recovery"
        );
        let duplicate = token_hook(
            &engine,
            HOOK_RATELIMIT_LLM_OUTPUT,
            Some(report.context_table),
            Some(2),
        )
        .await;
        assert!(
            duplicate.continue_processing,
            "a duplicate report does not deny the response"
        );

        let second = token_hook(&engine, HOOK_RATELIMIT_LLM_INPUT, None, None).await;
        assert!(
            second.continue_processing,
            "the duplicate report cannot consume the last token"
        );
        let last = token_hook(
            &engine,
            HOOK_RATELIMIT_LLM_OUTPUT,
            Some(second.context_table),
            Some(1),
        )
        .await;
        assert!(
            last.continue_processing,
            "charging the final token preserves the completion"
        );

        let denied = token_hook(&engine, HOOK_RATELIMIT_LLM_INPUT, None, None).await;
        let violation = denied
            .violation
            .expect("the recovered store observed all three tokens");
        assert_eq!(
            violation.code, "ratelimit.exceeded",
            "the recovered store confirms exhaustion"
        );
        assert_eq!(
            violation.proto_error_code,
            Some(429),
            "an exhausted token budget returns 429"
        );
    }

    pub(crate) async fn the_fail_open_guide_example_enforces_a_confirmed_limit(url: String) {
        let namespace = praxis_policy_test_utils::live::valkey_test_prefix();
        let guide = include_str!("../../../../../docs/content/guides/rate-limiting.md");
        let (_, section) = guide
            .split_once("#### Counter-store outages")
            .expect("outage guide");
        let (_, yaml) = section.split_once("```yaml\n").expect("example starts");
        let (example, _) = yaml.split_once("\n```").expect("example ends");
        let yaml = example.replace("available-edge-requests", &namespace);
        assert_ne!(yaml, example, "each run needs an isolated counter");
        let client = redis::Client::open(url).expect("valid test endpoint");
        let provider = Arc::new(
            client
                .get_connection_manager()
                .await
                .expect("live Valkey provider"),
        );
        let engine = load_engine(&yaml, provider).await;

        assert_eq!(
            check(&engine).await,
            (true, None),
            "the first call spends the quota"
        );
        assert_eq!(
            check(&engine).await,
            (false, Some(("ratelimit.exceeded".to_owned(), Some(429)))),
            "a healthy store still enforces the quota in fail-open mode",
        );
    }

    #[tokio::test]
    async fn only_outage_replies_follow_the_store_failure_policy() -> Result<(), RedisError> {
        for (reply, mode, allowed) in [
            (
                &b"-LOADING Redis is loading the dataset in memory\r\n"[..],
                "allow",
                true,
            ),
            (
                &b"-LOADING Redis is loading the dataset in memory\r\n"[..],
                "deny",
                false,
            ),
            (&b"-MOVED 1 127.0.0.1:6380\r\n"[..], "allow", false),
            (&b"-ASK 1 127.0.0.1:6380\r\n"[..], "allow", false),
            (&b"-CLUSTERDOWN The cluster is down\r\n"[..], "allow", true),
            (
                &b"-MASTERDOWN Primary is unavailable\r\n"[..],
                "allow",
                true,
            ),
            (
                &b"-MASTERDOWN Primary is unavailable\r\n"[..],
                "deny",
                false,
            ),
            (
                &b"-TRYAGAIN A temporary cluster failure\r\n"[..],
                "allow",
                true,
            ),
            (
                &b"-NOPERM No permissions to run this command\r\n"[..],
                "allow",
                false,
            ),
        ] {
            let provider = Arc::new(RedisErrorReply::new(reply)?);
            let engine = load_engine(&outage_policy(mode, "redis-guard"), provider.clone()).await;
            let expected = if allowed {
                (true, None)
            } else {
                (
                    false,
                    Some(("ratelimit.check_failed".to_owned(), Some(503))),
                )
            };
            assert_eq!(
                check(&engine).await,
                expected,
                "Redis command error with mode {mode}"
            );
            assert_eq!(
                provider.commands.load(Ordering::Relaxed),
                1,
                "the counter check reached the Redis command"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_unavailable_redis_cluster_connection_follows_the_store_failure_policy() {
        for (mode, expected) in [
            ("allow", (true, None)),
            (
                "deny",
                (
                    false,
                    Some(("ratelimit.check_failed".to_owned(), Some(503))),
                ),
            ),
        ] {
            let provider = Arc::new(RedisErrorReply {
                commands: AtomicUsize::new(0),
                error: (ErrorKind::ClusterConnectionNotFound, "No connections found").into(),
            });
            let engine = load_engine(&outage_policy(mode, "redis-guard"), provider.clone()).await;

            assert_eq!(
                check(&engine).await,
                expected,
                "cluster outage in {mode} mode"
            );
            assert_eq!(
                provider.commands.load(Ordering::Relaxed),
                1,
                "the counter check reached the cluster client"
            );
        }
    }

    #[tokio::test]
    async fn an_unreachable_redis_host_follows_the_store_failure_policy() {
        use std::io::ErrorKind::{
            ConnectionRefused, HostUnreachable, NetworkDown, NetworkUnreachable, NotFound,
            PermissionDenied,
        };

        let denied = || {
            (
                false,
                Some(("ratelimit.check_failed".to_owned(), Some(503))),
            )
        };
        for (kind, mode, expected) in [
            (HostUnreachable, "allow", (true, None)),
            (NetworkDown, "allow", (true, None)),
            (NetworkUnreachable, "allow", (true, None)),
            (HostUnreachable, "deny", denied()),
            (NetworkDown, "deny", denied()),
            (NetworkUnreachable, "deny", denied()),
            (ConnectionRefused, "allow", (true, None)),
            (NotFound, "allow", denied()),
            (PermissionDenied, "allow", denied()),
        ] {
            let provider = Arc::new(RedisConnectError {
                acquisitions: AtomicUsize::new(0),
                kind,
            });
            let engine = load_engine(&outage_policy(mode, "redis-guard"), provider.clone()).await;
            assert_eq!(
                check(&engine).await,
                expected,
                "connect error {kind:?} with mode {mode}"
            );
            assert_eq!(
                provider.acquisitions.load(Ordering::Relaxed),
                1,
                "the limiter tried to acquire a Redis connection"
            );
        }
    }

    #[tokio::test]
    async fn a_later_limiter_still_enforces_its_budget_after_redis_fails_open()
    -> Result<(), RedisError> {
        let provider = Arc::new(RedisErrorReply::new(
            b"-LOADING Redis is loading the dataset in memory\r\n",
        )?);
        let engine = load_engine(
            &outage_policy("allow", "redis-guard, local-guard"),
            provider.clone(),
        )
        .await;

        assert_eq!(
            check(&engine).await,
            (true, None),
            "the first call spends the local allowance"
        );
        assert_eq!(
            check(&engine).await,
            (false, Some(("ratelimit.exceeded".to_owned(), Some(429)))),
            "the next call is denied by the exhausted local limiter even as Redis keeps failing",
        );
        assert_eq!(
            provider.commands.load(Ordering::Relaxed),
            2,
            "both checks reached Redis"
        );
        Ok(())
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    fn outage_policy(mode: &str, sequence: &str) -> String {
        format!(
            "plugins:
  - name: redis-guard
    kind: ratelimit/limitador
    hooks: [ratelimit.pre_identity]
    capabilities: [check_persistent_ratelimit]
    config:
      namespace: redis-guard
      storage: redis
      on_store_error: {mode}
      limits: [{{max: 1, seconds: 600}}]
  - name: local-guard
    kind: ratelimit/limitador
    hooks: [ratelimit.pre_identity]
    config:
      namespace: local-guard
      limits: [{{max: 1, seconds: 600}}]
global:
  rate_limits: [{sequence}]"
        )
    }

    struct RedisConnectError {
        acquisitions: AtomicUsize,
        kind: std::io::ErrorKind,
    }

    #[async_trait::async_trait]
    impl AsyncRedisConnectionProvider for RedisConnectError {
        async fn acquire(&self) -> Result<AsyncRedisConnection<'_>, StorageErr> {
            self.acquisitions.fetch_add(1, Ordering::Relaxed);
            Err(StorageErr::from(RedisError::from(std::io::Error::from(
                self.kind,
            ))))
        }
    }

    struct RedisErrorReply {
        commands: AtomicUsize,
        error: RedisError,
    }

    impl RedisErrorReply {
        fn new(reply: &[u8]) -> Result<Self, RedisError> {
            let error = redis::parse_redis_value(reply)?
                .extract_error()
                .expect_err("the fixture is a Redis error reply");
            Ok(Self {
                commands: AtomicUsize::new(0),
                error,
            })
        }

        fn reply<T: Send + 'static>(&self) -> RedisFuture<'_, T> {
            self.commands.fetch_add(1, Ordering::Relaxed);
            Box::pin(std::future::ready(Err(self.error.clone())))
        }
    }

    impl ConnectionLike for &RedisErrorReply {
        fn req_packed_command<'a>(&'a mut self, _: &'a Cmd) -> RedisFuture<'a, Value> {
            self.reply()
        }

        fn req_packed_commands<'a>(
            &'a mut self,
            _: &'a Pipeline,
            _: usize,
            _: usize,
        ) -> RedisFuture<'a, Vec<Value>> {
            self.reply()
        }

        fn get_db(&self) -> i64 {
            0
        }
    }

    #[async_trait::async_trait]
    impl AsyncRedisConnectionProvider for RedisErrorReply {
        async fn acquire(&self) -> Result<AsyncRedisConnection<'_>, StorageErr> {
            Ok(AsyncRedisConnection::new(self))
        }
    }

    struct FailFirstAcquire {
        connection: ConnectionManager,
        failed_acquisitions: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl AsyncRedisConnectionProvider for FailFirstAcquire {
        async fn acquire(&self) -> Result<AsyncRedisConnection<'_>, StorageErr> {
            if self
                .failed_acquisitions
                .compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Err(StorageErr::with_source(
                    "unavailable",
                    std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
                    true,
                ));
            }

            self.connection.acquire().await
        }
    }

    async fn load_engine(
        yaml: &str,
        provider: Arc<impl AsyncRedisConnectionProvider + 'static>,
    ) -> Arc<PolicyEngine> {
        let engine = Arc::new(PolicyEngine::default());
        engine.register_factory(
            RATELIMIT_KIND,
            Box::new(RateLimitFactory::with_redis_provider(provider)),
        );
        engine
            .load_config_yaml(yaml)
            .expect("rate-limit policy loads");
        engine.initialize().await.expect("rate limiter initializes");
        engine
    }

    async fn token_hook(
        engine: &PolicyEngine,
        hook: &str,
        table: Option<PluginContextTable>,
        total: Option<u32>,
    ) -> PipelineResult {
        token_usage_hook(
            engine,
            hook,
            table,
            total.map(|total_tokens| TokenUsage {
                total_tokens,
                ..Default::default()
            }),
        )
        .await
    }

    async fn token_usage_hook(
        engine: &PolicyEngine,
        hook: &str,
        table: Option<PluginContextTable>,
        tokens: Option<TokenUsage>,
    ) -> PipelineResult {
        let extensions = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some(ENTITY_LLM.to_owned()),
                entity_name: Some("test-model".to_owned()),
                ..Default::default()
            })),
            completion: tokens.map(|tokens| {
                Arc::new(CompletionExtension {
                    tokens: Some(tokens),
                    ..Default::default()
                })
            }),
            ..Default::default()
        };
        engine
            .invoke_named::<CmfHook>(
                hook,
                MessagePayload {
                    message: Message::text(Role::User, ""),
                },
                extensions,
                table,
            )
            .await
            .0
    }

    async fn check(engine: &PolicyEngine) -> (bool, Option<(String, Option<i64>)>) {
        let extensions = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some(ENTITY_HTTP.to_owned()),
                entity_name: Some(ENTITY_NAME_GLOBAL.to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let (result, _) = engine
            .invoke_named::<HttpHook>(HOOK_RATELIMIT_PRE_IDENTITY, HttpPayload, extensions, None)
            .await;
        (
            result.continue_processing,
            result.violation.map(|v| (v.code, v.proto_error_code)),
        )
    }
}
