// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The issuer's introspection endpoint fails, stalls, or recovers while a
//! route is covered by `oauth/introspection` under `global.revocation`.
//!
//! An unknown revocation status is never a pass: every failure denies
//! `auth.revocation_unavailable` before the upstream. A failed lookup is not
//! cached, so the first call after recovery asks the issuer again.
//!
//! Plugin-level mapping: `each_failed_lookup_denies_as_unavailable_with_no_detail`
//! in `crates/builtins/src/plugins/oauth_introspection/checker.rs`, and
//! `an_answer_is_reused_and_a_failure_is_not` in its `cache.rs`.

use std::time::{Duration, Instant};

use praxis_policy_core::http::HttpTransportError;
use praxis_policy_core::http_testing::FakeTransport;
use praxis_policy_core::revocation::REVOCATION_UNAVAILABLE_CODE;
use praxis_policy_test_utils::fixtures::{self, CLIENT_SECRET, INTROSPECTION_TIMEOUT_MS};
use praxis_policy_test_utils::host::{Call, RefHost, Stage};
use praxis_policy_test_utils::idp::{INTROSPECTION_URL, Introspection, Persona};
use praxis_policy_test_utils::secrets::Planted;
use serde_json::json;

use super::{Fault, assert_fail_closed};

/// How long the slow issuer takes to answer. Well past the checker's
/// `timeout_ms`, and under the five-second JWKS fetch at boot, which the
/// same latency also slows.
const STALL_FOR: Duration = Duration::from_secs(2);

/// A cache window the recovery row stays well inside.
const CACHE_TTL_SECONDS: u64 = 60;

fn the_failures() -> [(&'static str, Fault); 5] {
    [
        ("connect", Fault::Connect),
        ("timeout", Fault::Timeout),
        ("500", Fault::Status(500, "")),
        ("401", Fault::Status(401, r#"{"error":"invalid_client"}"#)),
        ("no active", Fault::malformed(r#"{"scope":"openid"}"#)),
    ]
}

/// One permitted call, built once so every attempt carries the same tokens.
fn directory_call() -> (Call, Planted) {
    let call = Call::new(Persona::Bob, "get_directory")
        .args(json!({ "department": "hr" }))
        .session("introspection-session");
    let mut planted = call.planted();
    planted.plant("client secret", CLIENT_SECRET);
    (call, planted)
}

/// Each way the endpoint fails denies as unavailable at the tool hook, and
/// the tool is never called.
///
/// Builtin: `each_failed_lookup_denies_as_unavailable_with_no_detail`.
#[tokio::test]
async fn a_failing_issuer_denies_as_unavailable_before_the_tool() {
    for (row, fault) in the_failures() {
        let host = RefHost::builder()
            .transport(fault.at(INTROSPECTION_URL))
            .start(&fixtures::revocation(0))
            .await
            .unwrap_or_else(|e| panic!("{row}: start: {e}"));
        let (call, planted) = directory_call();

        let out = host.call(call).await;

        assert_fail_closed(
            &host,
            &out,
            Stage::Request,
            REVOCATION_UNAVAILABLE_CODE,
            &planted,
            row,
        );
        assert!(
            host.transport().call_count_for(INTROSPECTION_URL) > 0,
            "{row}: the checker asked the issuer"
        );
    }
}

/// An issuer that accepts the request and never answers in time is cut off
/// by the checker's `timeout_ms`, which the host transport's request deadline
/// enforces, not by the issuer finishing or the 30-second plugin timeout.
///
/// Builtin: the `HttpTransportError::Timeout` row of
/// `each_failed_lookup_denies_as_unavailable_with_no_detail`, which proves
/// only the mapping of a timeout the transport reports at once.
#[tokio::test]
async fn a_slow_issuer_denies_as_unavailable_within_the_checker_timeout() {
    let host = RefHost::builder()
        .transport(Introspection::new().install(FakeTransport::new().with_latency(STALL_FOR)))
        .start(&fixtures::revocation(0))
        .await
        .expect("the fixture starts, slowly");
    let (call, planted) = directory_call();

    let started = Instant::now();
    let out = host.call(call).await;
    let elapsed = started.elapsed();

    assert_fail_closed(
        &host,
        &out,
        Stage::Request,
        REVOCATION_UNAVAILABLE_CODE,
        &planted,
        "stall",
    );
    assert!(
        host.transport().call_count_for(INTROSPECTION_URL) > 0,
        "the request reached the issuer and was abandoned"
    );
    assert!(
        elapsed >= Duration::from_millis(INTROSPECTION_TIMEOUT_MS),
        "denied before the timeout could fire: {elapsed:?}"
    );
    assert!(
        elapsed < STALL_FOR,
        "denied once the issuer answered, not at the timeout: {elapsed:?}"
    );
}

/// With a cache window open, a failed lookup is not stored: once the issuer
/// is back, the same token is introspected again and the call goes through.
/// A third call inside the window is answered from the cache, which shows
/// the window was open all along.
///
/// Builtin: `an_answer_is_reused_and_a_failure_is_not`.
#[tokio::test]
async fn a_recovered_issuer_is_asked_again_because_failures_are_not_cached() {
    let issuer = Introspection::new();
    let host = RefHost::builder()
        .transport(issuer.install(FakeTransport::new()))
        .start(&fixtures::revocation(CACHE_TTL_SECONDS))
        .await
        .expect("start");
    let (call, planted) = directory_call();
    let asked = || host.transport().call_count_for(INTROSPECTION_URL);

    issuer.fail(HttpTransportError::Connect("refused".to_owned()));
    let during = host.call(call.clone()).await;

    assert_fail_closed(
        &host,
        &during,
        Stage::Request,
        REVOCATION_UNAVAILABLE_CODE,
        &planted,
        "outage",
    );
    let asked_during = asked();
    assert!(asked_during > 0, "the checker tried the issuer");

    issuer.restore();
    let after = host.call(call.clone()).await;

    assert!(after.allowed(), "{:?}", after.violation);
    assert!(
        asked() > asked_during,
        "the failure was not cached, so the issuer was asked again"
    );
    assert_eq!(
        host.upstream().requests().len(),
        1,
        "the recovered call reached the tool"
    );
    after.assert_no_leaks(&planted);

    let asked_after = asked();
    let cached = host.call(call).await;

    assert!(cached.allowed(), "{:?}", cached.violation);
    assert_eq!(
        asked(),
        asked_after,
        "inside the window the active answer is reused"
    );
    assert_eq!(
        host.upstream().requests().len(),
        2,
        "both calls reached the tool"
    );
}
