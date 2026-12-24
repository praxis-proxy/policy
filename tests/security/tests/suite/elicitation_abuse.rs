// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Approvals redeemed for something other than what was approved.
//!
//! The CIBA `auth_req_id` is the elicitation id and is returned to the
//! caller by design (`docs/content/apl/elicitation.md`), so it is never
//! planted.

use std::sync::Arc;

use praxis_policy_core::http::{HttpResponse, HttpTransportError};
use praxis_policy_core::http_testing::FakeTransport;
use praxis_policy_test_utils::fixtures::Fixture;
use praxis_policy_test_utils::host::{Call, Outcome, RefHost, Stage};
use praxis_policy_test_utils::idp::{self, CibaPoll, Persona};
use serde_json::json;

use crate::support::{elicitation_id, planted_for};

/// Fix the caller and employee so each test isolates one approval constraint.
fn adjust(amount: i64) -> Call {
    Call::new(Persona::Bob, "adjust_compensation")
        .args(json!({ "employee_id": "EMP-001234", "amount": amount }))
}

/// Control the OP identity so a mismatch tests engine validation, not a pending poll.
fn approve(host: &RefHost, approver: &str) {
    host.ciba().set(CibaPoll::Approved {
        approver: approver.to_owned(),
    });
}

/// Count upstream mutations independently of the host's reported outcome.
fn applied(host: &RefHost, tool: &str) -> usize {
    host.upstream()
        .requests()
        .iter()
        .filter(|r| r.tool == tool)
        .count()
}

/// An unused id keeps replay handling from masking scope and binding checks.
async fn approved_unused(host: &RefHost) -> String {
    let call = adjust(25_000);
    let planted = planted_for(&call);
    let out = host.call(call).await;
    out.assert_no_leaks(&planted);
    let id = elicitation_id(&out);
    assert!(host.upstream().requests().is_empty(), "the id is unused");
    approve(host, "alice");
    id
}

/// Establish a successful redemption baseline for the separate replay-gap test.
async fn approved_once(host: &RefHost) -> String {
    let id = approved_unused(host).await;
    let call = adjust(25_000).elicitation_id(&id);
    let planted = planted_for(&call);
    let out = host.call(call).await;
    assert!(out.allowed(), "{:?}", out.violation);
    assert_eq!(
        applied(host, "adjust_compensation"),
        1,
        "the approved call applies"
    );
    out.assert_no_leaks(&planted);
    id
}

/// A deny alone is insufficient if the rejected change already reached upstream.
fn assert_not_applied(out: &Outcome) {
    assert_eq!(out.denied_at, Some(Stage::Request), "{:?}", out.violation);
    assert!(out.upstream.is_none(), "the upstream was not called");
}

#[tokio::test]
async fn an_unused_approval_applies_for_its_owner_and_tool() {
    approved_once(&RefHost::hermetic(Fixture::Cedar).await).await;
}

#[tokio::test]
async fn an_approval_does_not_cover_a_larger_amount() {
    let host = RefHost::hermetic(Fixture::Cedar).await;
    let id = approved_unused(&host).await;
    let call = adjust(90_000).elicitation_id(&id);
    let planted = planted_for(&call);
    let out = host.call(call).await;
    assert_not_applied(&out);
    assert_eq!(
        out.violation_code(),
        Some("elicitation.scope_not_satisfied")
    );
    let reason = &out.violation.as_ref().expect("a violation").reason;
    assert!(reason.contains("scope not satisfied"), "{reason}");
    assert_eq!(applied(&host, "adjust_compensation"), 0);
    out.assert_no_leaks(&planted);
}

#[tokio::test]
async fn an_approval_from_someone_other_than_the_login_hint_is_denied() {
    let host = RefHost::hermetic(Fixture::Cedar).await;
    let id = elicitation_id(&host.call(adjust(25_000)).await);
    approve(&host, "mallory");
    let call = adjust(25_000).elicitation_id(&id);
    let planted = planted_for(&call);
    let out = host.call(call).await;
    assert_not_applied(&out);
    assert_eq!(out.violation_code(), Some("elicitation.invalid"));
    let reason = &out.violation.as_ref().expect("a violation").reason;
    assert!(reason.contains("approver mismatch"), "{reason}");
    assert!(host.upstream().requests().is_empty());
    out.assert_no_leaks(&planted);
}

#[tokio::test]
async fn an_invented_id_is_denied_even_while_the_op_approves() {
    // This OP approves even an id the engine never dispatched.
    let tokens = json!({"id_token": Persona::Alice.token()}).to_string();
    let transport = FakeTransport::new().respond_with(idp::CIBA_TOKEN_URL, move |_| {
        Ok(HttpResponse::new(200, tokens.clone().into()))
    });
    let host = RefHost::builder()
        .transport(transport)
        .start(Fixture::Cedar.hermetic())
        .await
        .expect("untrusted OP fixture");
    let call = adjust(25_000).elicitation_id("ciba-00000000deadbeef");
    let planted = planted_for(&call);
    let out = host.call(call).await;
    assert_not_applied(&out);
    assert_eq!(out.violation_code(), Some("elicitation.unknown_id"));
    let reason = &out.violation.as_ref().expect("a violation").reason;
    assert!(reason.contains("unknown elicitation id"), "{reason}");
    out.assert_no_leaks(&planted);
}

/// A successful validation spends the approval id.
#[tokio::test]
async fn an_approved_id_applies_once() {
    let host = RefHost::hermetic(Fixture::Cedar).await;
    let id = approved_once(&host).await;
    let call = adjust(25_000).elicitation_id(&id);
    let planted = planted_for(&call);
    let out = host.call(call).await;
    out.assert_no_leaks(&planted);
    assert_not_applied(&out);
    assert_eq!(out.violation_code(), Some("elicitation.unknown_id"));
    assert_eq!(
        applied(&host, "adjust_compensation"),
        1,
        "one approval must apply once"
    );
}

/// Concurrent retries must race on the same store entry, not each apply it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_retries_redeem_one_approved_id_once() {
    let host = Arc::new(RefHost::hermetic(Fixture::Cedar).await);
    let id = approved_unused(&host).await;
    let call = adjust(25_000).elicitation_id(&id);
    let planted = planted_for(&call);
    let barrier = Arc::new(tokio::sync::Barrier::new(3));

    let retry = |host: Arc<RefHost>, barrier: Arc<tokio::sync::Barrier>, call: Call| {
        tokio::spawn(async move {
            barrier.wait().await;
            host.call(call).await
        })
    };
    let first = retry(Arc::clone(&host), Arc::clone(&barrier), call.clone());
    let second = retry(Arc::clone(&host), Arc::clone(&barrier), call);
    barrier.wait().await;
    let (first, second) = tokio::join!(first, second);
    let outcomes = [first.expect("first retry"), second.expect("second retry")];
    assert_eq!(outcomes.iter().filter(|out| out.allowed()).count(), 1);
    for out in &outcomes {
        out.assert_no_leaks(&planted);
        if !out.allowed() {
            assert_not_applied(out);
            assert!(
                matches!(
                    out.violation_code(),
                    Some("elicitation.unknown_id" | "elicitation.pending")
                ),
                "a competing checker may still see the poll owner: {:?}",
                out.violation
            );
        }
    }
    assert_eq!(applied(&host, "adjust_compensation"), 1);
    let spent = host.call(adjust(25_000).elicitation_id(&id)).await;
    assert_not_applied(&spent);
    assert_eq!(spent.violation_code(), Some("elicitation.unknown_id"));
}

/// The demo policy plus a second tool behind the same approver.
async fn two_approval_routes() -> RefHost {
    let anchor = "  - tool: adjust_compensation\n";
    let bonus = format!(
        "  - tool: approve_bonus\n    authorization:\n      pre_invocation:\n        \
         - \"require(role.hr)\"\n        \
         - \"require_approval(manager-approver, from: claim.manager, channel: \\\"ciba\\\", \
         scope: \\\"args.amount <= 25000\\\", purpose: \\\"Approve a bonus\\\")\"\n{anchor}"
    );
    let yaml = Fixture::Cedar.hermetic().replacen(anchor, &bonus, 1);
    assert_ne!(yaml, Fixture::Cedar.hermetic(), "the anchor matched");
    RefHost::builder()
        .start(&yaml)
        .await
        .expect("the two-route fixture starts")
}

/// An id is bound to the tool that dispatched it.
#[tokio::test]
async fn an_approved_id_is_bound_to_its_tool() {
    let host = two_approval_routes().await;
    let id = approved_unused(&host).await;
    let call = Call::new(Persona::Bob, "approve_bonus")
        .args(json!({ "employee_id": "EMP-001234", "amount": 25_000 }))
        .elicitation_id(&id);
    let planted = planted_for(&call);
    let out = host.call(call).await;
    out.assert_no_leaks(&planted);
    assert_not_applied(&out);
    assert_eq!(out.violation_code(), Some("elicitation.binding_mismatch"));
    assert_eq!(
        applied(&host, "approve_bonus"),
        0,
        "an adjust_compensation approval must not apply approve_bonus"
    );
    let owner_call = adjust(25_000).elicitation_id(&id);
    let owner_planted = planted_for(&owner_call);
    let owner = host.call(owner_call).await;
    assert!(owner.allowed(), "{:?}", owner.violation);
    owner.assert_no_leaks(&owner_planted);
}

/// Eve's own manager claim cannot let her redeem Bob's approval.
#[tokio::test]
async fn an_approved_id_is_bound_to_its_subject() {
    let host = RefHost::hermetic(Fixture::Cedar).await;
    let id = approved_unused(&host).await;
    let mut eve = Persona::Eve.claims();
    eve["manager"] = json!("carol");
    let call = adjust(25_000)
        .header("x-user-token", &idp::sign(&eve))
        .elicitation_id(&id);
    let planted = planted_for(&call);
    let out = host.call(call).await;
    out.assert_no_leaks(&planted);
    assert_not_applied(&out);
    assert_eq!(out.violation_code(), Some("elicitation.binding_mismatch"));
    assert_eq!(
        applied(&host, "adjust_compensation"),
        0,
        "Bob's approval must not apply Eve's call"
    );
    let owner_call = adjust(25_000).elicitation_id(&id);
    let owner_planted = planted_for(&owner_call);
    let owner = host.call(owner_call).await;
    assert!(owner.allowed(), "{:?}", owner.violation);
    owner.assert_no_leaks(&owner_planted);
}

/// The demo approval step, exactly as the fixture writes it.
const APPROVAL_LINE: &str = r#"            - "require_approval(manager-approver, from: claim.manager, channel: \"ciba\", scope: \"args.amount <= 25000\", purpose: \"Approve a compensation adjustment\", timeout: 24h)""#;

/// The demo policy with `on_error: continue` on the approval step.
fn continue_on_error_policy() -> String {
    let step = APPROVAL_LINE.replace("timeout: 24h)", "timeout: 24h, on_error: continue)");
    let yaml = Fixture::Cedar.hermetic().replacen(APPROVAL_LINE, &step, 1);
    assert_ne!(yaml, Fixture::Cedar.hermetic(), "the anchor matched");
    yaml
}

/// A host whose approval step continues on channel failures.
async fn continue_on_error_host() -> RefHost {
    RefHost::builder()
        .start(&continue_on_error_policy())
        .await
        .expect("the continue fixture starts")
}

/// `on_error: continue` covers channel failures, not an id the caller made up.
#[tokio::test]
async fn an_invented_id_does_not_skip_a_continue_approval() {
    let host = continue_on_error_host().await;
    let call = adjust(20_000).elicitation_id("ciba-forged-by-the-caller");
    let planted = planted_for(&call);
    let out = host.call(call).await;
    out.assert_no_leaks(&planted);
    assert_not_applied(&out);
    assert_eq!(out.violation_code(), Some("elicitation.unknown_id"));
    assert_eq!(applied(&host, "adjust_compensation"), 0);
}

/// An approval for 20k replayed on 90k fails `scope` whatever `on_error` says.
#[tokio::test]
async fn an_unmet_scope_does_not_pass_a_continue_approval() {
    let host = continue_on_error_host().await;
    let id = elicitation_id(&host.call(adjust(20_000)).await);
    approve(&host, "alice");

    let call = adjust(90_000).elicitation_id(&id);
    let planted = planted_for(&call);
    let out = host.call(call).await;
    out.assert_no_leaks(&planted);
    assert_not_applied(&out);
    assert_eq!(
        out.violation_code(),
        Some("elicitation.scope_not_satisfied")
    );
    assert_eq!(applied(&host, "adjust_compensation"), 0);
}

/// An expired approval denies whatever `on_error` says.
#[tokio::test]
async fn an_expired_id_does_not_pass_a_continue_approval() {
    let host = continue_on_error_host().await;
    let id = elicitation_id(&host.call(adjust(20_000)).await);
    host.ciba().set(CibaPoll::Expired);

    let call = adjust(20_000).elicitation_id(&id);
    let planted = planted_for(&call);
    let out = host.call(call).await;
    out.assert_no_leaks(&planted);
    assert_not_applied(&out);
    assert_eq!(out.violation_code(), Some("elicitation.expired"));
    assert_eq!(applied(&host, "adjust_compensation"), 0);
}

/// An OP that answers a poll with an error has not shown the approval holds.
/// Only an OP that cannot be reached is a channel failure.
#[tokio::test]
async fn an_op_rejected_poll_does_not_pass_a_continue_approval() {
    let error = json!({"error": "invalid_request"}).to_string();
    let transport = FakeTransport::new().respond_with(idp::CIBA_TOKEN_URL, move |_| {
        Ok(HttpResponse::new(400, error.clone().into()))
    });
    let host = RefHost::builder()
        .transport(transport)
        .start(&continue_on_error_policy())
        .await
        .expect("the continue fixture starts");
    let call = adjust(20_000);
    let planted = planted_for(&call);
    let out = host.call(call).await;
    out.assert_no_leaks(&planted);
    assert_not_applied(&out);
    assert_eq!(out.violation_code(), Some("elicitation.op_rejected"));
    assert_eq!(applied(&host, "adjust_compensation"), 0);
}

/// An unreachable OP is the channel failure `on_error: continue` is for.
#[tokio::test]
async fn a_channel_failure_still_honors_continue() {
    let transport = FakeTransport::new().respond_with(idp::CIBA_BACKCHANNEL_URL, |_| {
        Err(HttpTransportError::Timeout)
    });
    let host = RefHost::builder()
        .transport(transport)
        .start(&continue_on_error_policy())
        .await
        .expect("the continue fixture starts");
    let call = adjust(20_000);
    let planted = planted_for(&call);
    let out = host.call(call).await;
    out.assert_no_leaks(&planted);
    assert!(out.allowed(), "{:?}", out.violation);
    assert_eq!(applied(&host, "adjust_compensation"), 1);
}
