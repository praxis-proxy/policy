// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! An agent's credential is withdrawn at the issuer mid-session, and the next
//! call with the same credential is refused before it reaches the tool.
//!
//! A disabled Keycloak client's token still verifies offline, and only
//! introspection reports it inactive. Here `oauth/introspection` runs under
//! `global.revocation`. The route delegates nothing, so no token exchange can
//! refuse the call in the checker's place.

use praxis_policy_core::http_testing::FakeTransport;
use praxis_policy_core::revocation::{REVOKED_CODE, REVOKED_REASON};
use praxis_policy_test_utils::fixtures;
use praxis_policy_test_utils::host::{Call, RefHost, Stage};
use praxis_policy_test_utils::idp::{INTROSPECTION_URL, Introspection, Persona};
use serde_json::json;

use super::{planted, upstream_calls};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn an_agent_revoked_at_the_issuer_is_refused_on_its_next_call() {
    let issuer = Introspection::new();
    let host = RefHost::builder()
        .transport(issuer.install(FakeTransport::new()))
        .start(&fixtures::revocation(0))
        .await
        .expect("the revocation fixture starts");
    let call = Call::new(Persona::Bob, "get_directory")
        .args(json!({ "department": "hr" }))
        .session("revocation-session");
    let planted = planted(&call);

    let permitted = host.call(call.clone()).await;

    assert!(permitted.allowed(), "{:?}", permitted.violation);
    assert!(
        permitted.upstream.is_some(),
        "the first call reaches the tool"
    );
    assert_eq!(upstream_calls(&host), 1, "one call reached the tool");
    let asked_before = host.transport().call_count_for(INTROSPECTION_URL);
    assert!(
        asked_before > 0,
        "the checker asked the issuer about the permitted call"
    );
    permitted.assert_no_leaks(&planted);

    issuer.revoke(Persona::HrCopilot);
    let refused = host.call(call).await;

    assert_eq!(
        refused.denied_at,
        Some(Stage::Request),
        "refused at the tool hook, before the upstream: {:?}",
        refused.violation
    );
    let violation = refused.violation.as_ref().expect("a denial");
    assert_eq!(violation.code, REVOKED_CODE, "{violation:?}");
    assert_eq!(violation.reason, REVOKED_REASON, "a fixed reason");
    assert!(
        violation.details.is_empty(),
        "nothing about the issuer reaches the caller: {:?}",
        violation.details
    );
    assert!(refused.upstream.is_none(), "the tool was not called");
    assert_eq!(
        upstream_calls(&host),
        1,
        "the tool received exactly one call across both"
    );
    assert!(
        host.transport().call_count_for(INTROSPECTION_URL) > asked_before,
        "with cache_ttl_seconds 0 the issuer was asked again"
    );
    refused.assert_no_leaks(&planted);
}
