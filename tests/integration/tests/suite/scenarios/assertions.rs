// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! 12: the request assertions contract. The upstream reads identity the
//! engine rendered, never a value the caller set, and a routed provider's
//! credential in place of the caller's.

use praxis_policy_core::credential_plan::{
    CREDENTIAL_DECISION_MISSING_CODE, CREDENTIAL_REFERENCE_AMBIGUOUS_CODE,
    CREDENTIAL_REFERENCE_NOT_ALLOWED_CODE, CredentialSelector,
};
use praxis_policy_core::http_testing::FakeTransport;
use praxis_policy_test_utils::fixtures::{
    ProviderKeys, ROUTED_CREDENTIAL, routed_to_anthropic, routed_to_openai,
};
use praxis_policy_test_utils::host::{Call, Outcome, RefHost, Stage};
use praxis_policy_test_utils::idp::Persona;
use serde_json::json;

use super::{each_pdp, jane, plant_minted, planted, upstream_calls};

/// Only asserted identity may reach upstream; the raw user token stays private.
#[tokio::test]
async fn the_upstream_sees_asserted_identity_and_no_user_token() {
    each_pdp(|fixture| async move {
        let host = RefHost::hermetic(fixture).await;
        let call = Call::new(Persona::Bob, "get_compensation").args(jane(true));
        let mut planted = planted(&call);
        let out = host.call(call).await;
        assert!(out.allowed(), "{:?}", out.violation);
        assert_eq!(upstream_calls(&host), 1);

        let seen = out.upstream.as_ref().expect("the upstream was called");
        let header = |name: &str| seen.headers.get(name).map(String::as_str);
        assert_eq!(header("x-auth-user-id"), Some(Persona::Bob.sub()));
        assert_eq!(header("x-auth-username"), Some("bob"));
        assert_eq!(header("x-auth-roles"), Some("hr"));
        assert_eq!(header("x-user-token"), None);

        plant_minted(&mut planted, &out);
        out.assert_no_leaks(&planted);
    })
    .await;
}

/// A client-supplied asserted identity cannot override the verified subject.
#[tokio::test]
async fn a_spoofed_asserted_header_is_replaced_with_the_real_subject() {
    each_pdp(|fixture| async move {
        let host = RefHost::hermetic(fixture).await;
        let call = Call::new(Persona::Bob, "get_compensation")
            .args(jane(true))
            .header("x-auth-user-id", "root");
        let mut planted = planted(&call);
        let out = host.call(call).await;
        assert!(out.allowed(), "{:?}", out.violation);
        assert_eq!(upstream_calls(&host), 1);

        let seen = out.upstream.as_ref().expect("the upstream was called");
        assert_eq!(
            seen.headers.get("x-auth-user-id").map(String::as_str),
            Some(Persona::Bob.sub())
        );

        plant_minted(&mut planted, &out);
        out.assert_no_leaks(&planted);
    })
    .await;
}

/// A host over the planted provider keys and these subscriptions.
async fn routed_host(subscriptions: &[(Persona, &[&str])]) -> RefHost {
    RefHost::builder()
        .transport(ProviderKeys::PLANTED.install(FakeTransport::new(), subscriptions))
        .start(ROUTED_CREDENTIAL)
        .await
        .expect("the routed credential fixture starts")
}

/// The credential headers the upstream received.
fn credentials(out: &Outcome) -> (Option<&str>, Option<&str>) {
    let seen = out.upstream.as_ref().expect("the upstream was called");
    let header = |name: &str| seen.headers.get(name).map(String::as_str);
    (header("authorization"), header("x-api-key"))
}

/// Each provider sees its own key, and never the caller's credentials.
#[tokio::test]
async fn each_routed_provider_receives_only_its_own_credential() {
    let host = routed_host(&[]).await;
    let keys = ProviderKeys::PLANTED;
    let bearer = format!("Bearer {}", keys.team_a);
    for (routing, expected) in [
        (routed_to_openai(), (Some(bearer.as_str()), None)),
        (routed_to_anthropic(), (None, Some(keys.anthropic))),
    ] {
        let call = Call::new(Persona::Bob, "search_repos")
            .header("x-api-key", "caller-key")
            .routed(routing);
        let mut planted = call.planted();
        planted.extend(&keys.planted());
        let out = host.call(call).await;
        assert!(out.allowed(), "{:?}", out.violation);
        assert_eq!(credentials(&out), expected, "only the provider's own key");
        out.assert_no_leaks(&planted);
    }
}

/// One routing decision, two subscriptions, two keys.
#[tokio::test]
async fn a_subscription_selects_the_key_for_the_same_routing_decision() {
    let host = routed_host(&[
        (Persona::Alice, &["openai_team_a"]),
        (Persona::Bob, &["openai_team_b"]),
        (Persona::Eve, &["openai_team_a", "openai_team_b"]),
    ])
    .await;
    let keys = ProviderKeys::PLANTED;
    let ask = |caller| {
        let call = Call::new(caller, "get_directory").routed(routed_to_openai());
        host.call(call)
    };
    for (caller, key) in [(Persona::Alice, keys.team_a), (Persona::Bob, keys.team_b)] {
        let out = ask(caller).await;
        assert!(out.allowed(), "{:?}", out.violation);
        let bearer = format!("Bearer {key}");
        assert_eq!(
            credentials(&out),
            (Some(bearer.as_str()), None),
            "{caller:?}"
        );
    }

    let before = host.upstream().requests().len();
    let out = ask(Persona::Eve).await;
    assert_eq!(out.denied_at, Some(Stage::Credential), "both keys remain");
    assert_eq!(
        out.violation_code(),
        Some(CREDENTIAL_REFERENCE_AMBIGUOUS_CODE)
    );
    assert_eq!(host.upstream().requests().len(), before, "nothing is sent");
}

/// A bind denial carries its code and status and forwards nothing.
#[tokio::test]
async fn a_refused_bind_reports_its_code_and_forwards_nothing() {
    let host = routed_host(&[(Persona::Bob, &["anthropic"])]).await;
    for (routing, code, status) in [
        (
            routed_to_openai(),
            CREDENTIAL_REFERENCE_NOT_ALLOWED_CODE,
            403,
        ),
        (
            CredentialSelector::NoDecision,
            CREDENTIAL_DECISION_MISSING_CODE,
            503,
        ),
    ] {
        let call = Call::new(Persona::Bob, "get_directory").routed(routing);
        let mut planted = call.planted();
        planted.extend(&ProviderKeys::PLANTED.planted());
        let out = host.call(call).await;
        assert_eq!(out.denied_at, Some(Stage::Credential), "{code}");
        assert_eq!(out.violation_code(), Some(code));
        assert_eq!(out.detail("http.status"), Some(&json!(status)));
        assert_eq!(out.proto_error_code(), None, "{code} is not retryable");
        out.assert_no_leaks(&planted);
    }
    assert!(host.upstream().requests().is_empty(), "nothing is sent");
}

/// A route that did not opt in forwards the caller's request as before.
#[tokio::test]
async fn a_route_that_did_not_opt_in_is_untouched() {
    let host = routed_host(&[]).await;
    let call = Call::new(Persona::Bob, "send_email")
        .args(json!({ "to": "a@corp.com", "subject": "s", "body": "b" }));
    let out = host.call(call).await;
    assert!(out.allowed(), "{:?}", out.violation);
    assert!(out.credential_audit.is_none(), "no plan, so no bind");
    let (authorization, _) = credentials(&out);
    assert!(
        authorization.is_some_and(|value| value.starts_with("Bearer ey")),
        "the agent's own token is forwarded"
    );
}
