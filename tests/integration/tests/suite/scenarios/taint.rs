// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! 08 and 09: session taint. Reading compensation labels the session
//! `secret`, and a later email in it is refused. The label is keyed by
//! subject and session id together. One host per scenario, so the session
//! store persists across its calls. The bodies take the host, so live mode
//! runs them against Valkey.

use praxis_policy_test_utils::fixtures::Fixture;
use praxis_policy_test_utils::host::{Call, RefHost, Stage};
use praxis_policy_test_utils::idp::{self, Persona};
use serde_json::json;

use super::{clean_email, each_pdp, jane, plant_minted, planted, upstream_calls};

/// 08: a clean email, then a tainting read, then an email in the tainted
/// session.
#[tokio::test]
async fn an_email_from_a_tainted_session_is_denied() {
    each_pdp(|fixture| async move { tainted_session(RefHost::hermetic(fixture).await).await })
        .await;
}

/// 09: Eve taints a session id, and Bob under the same id is unaffected.
#[tokio::test]
async fn taint_does_not_cross_principals_sharing_a_session_id() {
    each_pdp(|fixture| async move { shared_session_id(RefHost::hermetic(fixture).await).await })
        .await;
}

#[tokio::test]
async fn a_new_login_sid_starts_a_clean_session_when_the_claim_map_reads_sid() {
    each_pdp(|fixture| async move {
        let host = RefHost::builder()
            .start(&with_sid_session(fixture))
            .await
            .unwrap_or_else(|e| panic!("{} fixture fails to start: {e}", fixture.name()));
        login_sessions(host, true).await;
    })
    .await;
}

#[tokio::test]
async fn without_a_sid_mapping_a_new_login_sid_shares_the_tainted_session() {
    each_pdp(
        |fixture| async move { login_sessions(RefHost::hermetic(fixture).await, false).await },
    )
    .await;
}

/// The body of 08.
pub(super) async fn tainted_session(host: RefHost) {
    let call = Call::new(Persona::Bob, "send_email")
        .args(clean_email())
        .session("clean-1");
    let mut secrets = planted(&call);
    let s1 = host.call(call).await;
    assert!(s1.allowed(), "S1: {:?}", s1.violation);
    assert_eq!(upstream_calls(&host), 1, "S1");
    s1.assert_no_leaks(&secrets);

    let call = Call::new(Persona::Bob, "get_compensation")
        .args(jane(true))
        .session("taint-1");
    secrets.extend(&planted(&call));
    let s2 = host.call(call).await;
    assert!(s2.allowed(), "S2: {:?}", s2.violation);
    assert_eq!(upstream_calls(&host), 2, "S2");
    plant_minted(&mut secrets, &s2);
    s2.assert_no_leaks(&secrets);

    let call = Call::new(Persona::Bob, "send_email")
        .args(clean_email())
        .session("taint-1");
    secrets.extend(&planted(&call));
    let s3 = host.call(call).await;
    assert_eq!(s3.denied_at, Some(Stage::Request), "S3");
    assert_eq!(s3.violation_code(), Some("session_tainted_secret"), "S3");
    assert_eq!(s3.proto_error_code(), None, "S3: a plain -32001 deny");
    assert_eq!(upstream_calls(&host), 2, "S3 reaches no upstream");
    s3.assert_no_leaks(&secrets);
}

/// The body of 09.
pub(super) async fn shared_session_id(host: RefHost) {
    let call = Call::new(Persona::Bob, "send_email")
        .args(clean_email())
        .session("baseline-1");
    let mut secrets = planted(&call);
    let s1 = host.call(call).await;
    assert!(s1.allowed(), "S1: {:?}", s1.violation);
    s1.assert_no_leaks(&secrets);

    let call = Call::new(Persona::Eve, "get_compensation")
        .args(jane(true))
        .session("shared-1");
    secrets.extend(&planted(&call));
    let s2 = host.call(call).await;
    assert!(s2.allowed(), "S2: {:?}", s2.violation);
    plant_minted(&mut secrets, &s2);
    s2.assert_no_leaks(&secrets);

    let before = upstream_calls(&host);
    let call = Call::new(Persona::Bob, "send_email")
        .args(clean_email())
        .session("shared-1");
    secrets.extend(&planted(&call));
    let s3 = host.call(call).await;
    assert!(s3.allowed(), "S3: {:?}", s3.violation);
    assert_eq!(upstream_calls(&host), before + 1, "S3 is delivered");
    assert_eq!(s3.record().expect("a record")["status"], "sent", "S3");
    s3.assert_no_leaks(&secrets);
}

/// Bob taints the session of login `login-1`, then sends email from that login
/// and from a new login `login-2`. No `X-Session-Id` is sent, so the session
/// comes from the token. `split` says whether the new login escapes the taint.
async fn login_sessions(host: RefHost, split: bool) {
    let call = bob_login("get_compensation", "login-1").args(jane(true));
    let mut secrets = planted(&call);
    let s1 = host.call(call).await;
    assert!(s1.allowed(), "S1: {:?}", s1.violation);
    plant_minted(&mut secrets, &s1);
    s1.assert_no_leaks(&secrets);

    let call = bob_login("send_email", "login-1").args(clean_email());
    secrets.extend(&planted(&call));
    let s2 = host.call(call).await;
    assert_eq!(
        s2.violation_code(),
        Some("session_tainted_secret"),
        "S2: the login that read secret data stays tainted"
    );
    s2.assert_no_leaks(&secrets);

    let before = upstream_calls(&host);
    let call = bob_login("send_email", "login-2").args(clean_email());
    secrets.extend(&planted(&call));
    let s3 = host.call(call).await;
    s3.assert_no_leaks(&secrets);
    if split {
        assert!(
            s3.allowed(),
            "S3: a new sid is a new session: {:?}",
            s3.violation
        );
        assert_eq!(upstream_calls(&host), before + 1, "S3 is delivered");
    } else {
        assert_eq!(
            s3.violation_code(),
            Some("session_tainted_secret"),
            "S3: without the sid mapping both logins share the identity session"
        );
    }
}

#[tokio::test]
async fn each_login_gets_its_own_session_in_the_audit_trail() {
    each_pdp(|fixture| async move {
        let path = std::env::temp_dir().join(format!(
            "ppe-ocsf-{}-{}.ndjson",
            std::process::id(),
            fixture.name()
        ));
        let _ = std::fs::remove_file(&path);
        let host = RefHost::builder()
            .start(&with_ocsf_sink(&with_sid_session(fixture), &path))
            .await
            .unwrap_or_else(|e| panic!("{} fixture fails to start: {e}", fixture.name()));

        let mut read = 0;
        let mut sessions = |label: &str| {
            let all = std::fs::read_to_string(&path).unwrap_or_default();
            let lines: Vec<&str> = all.lines().collect();
            let fresh = lines.get(read..).unwrap_or_default().to_vec();
            read = lines.len();
            let ids: std::collections::BTreeSet<String> = fresh
                .iter()
                .filter_map(|line| {
                    let record: serde_json::Value = serde_json::from_str(line).ok()?;
                    let id = record.pointer("/ai_agent/instance_uid")?.as_str()?;
                    assert_eq!(
                        record["unmapped"].get("cmf.security.session.source"),
                        Some(&json!("token_claim")),
                        "{label}: the session came from the sid claim"
                    );
                    Some(id.to_owned())
                })
                .collect();
            assert_eq!(ids.len(), 1, "{label}: one session per call: {ids:?}");
            ids.into_iter().next().unwrap_or_default()
        };

        host.call(bob_login("get_compensation", "login-1").args(jane(false)))
            .await;
        let first = sessions("login-1");
        host.call(bob_login("send_email", "login-1").args(clean_email()))
            .await;
        assert_eq!(
            sessions("login-1 email"),
            first,
            "every call of one login carries its session"
        );
        host.call(bob_login("get_compensation", "login-1").args(jane(false)))
            .await;
        assert_eq!(sessions("login-1 again"), first, "one login, one session");
        host.call(bob_login("get_compensation", "login-2").args(jane(false)))
            .await;
        let second = sessions("login-2");
        assert_ne!(second, first, "a new login is a new session");
        let _ = std::fs::remove_file(&path);
    })
    .await;
}

#[tokio::test]
async fn an_unchanged_authenticated_allow_is_audited_allowed_with_its_session() {
    each_pdp(|fixture| async move {
        let path = std::env::temp_dir().join(format!(
            "ppe-ocsf-allowed-{}-{}.ndjson",
            std::process::id(),
            fixture.name()
        ));
        let _ = std::fs::remove_file(&path);
        let host = RefHost::builder()
            .start(&with_ocsf_sink(&with_sid_session(fixture), &path))
            .await
            .unwrap_or_else(|e| panic!("{} fixture fails to start: {e}", fixture.name()));

        let call = host
            .call(bob_login("send_email", "login-1").args(clean_email()))
            .await;
        assert!(
            call.allowed(),
            "a clean email is allowed: {:?}",
            call.violation
        );

        let all = std::fs::read_to_string(&path).unwrap_or_default();
        let record = all
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|record| {
                record
                    .pointer("/unmapped/aid.decision/steps/0/plugin")
                    .and_then(serde_json::Value::as_str)
                    == Some("apl::tool::send_email::pre")
            })
            .unwrap_or_else(|| panic!("{}: no record for the route step", fixture.name()));
        assert_eq!(
            record.pointer("/unmapped/aid.decision/steps/0/action"),
            Some(&json!("allowed")),
            "{}: the route step changed nothing",
            fixture.name()
        );
        assert_eq!(
            record["action_id"],
            json!(1),
            "{}: an unchanged allow is not reported as modified",
            fixture.name()
        );
        assert!(
            record
                .pointer("/ai_agent/instance_uid")
                .is_some_and(serde_json::Value::is_string),
            "{}: the session still reaches the audit record",
            fixture.name()
        );
        let _ = std::fs::remove_file(&path);
    })
    .await;
}

/// `yaml` with an OCSF audit sink that writes its records to `path`.
fn with_ocsf_sink(yaml: &str, path: &std::path::Path) -> String {
    let anchor = "\nglobal:\n";
    assert!(yaml.contains(anchor), "no global section");
    let sink = format!(
        "\n  - name: ocsf-audit\n    kind: audit/ocsf\n    mode: audit\n    \
         capabilities: [read_subject, read_agent, read_labels]\n    config:\n      \
         chain: false\n      exporters:\n        - {{ kind: file, path: {} }}\n",
        path.display()
    );
    yaml.replacen(anchor, &format!("{sink}{anchor}"), 1)
}

/// `tool` called by Bob with a user token from login `sid`.
fn bob_login(tool: &str, sid: &str) -> Call {
    let mut claims = Persona::Bob.claims();
    claims["sid"] = json!(sid);
    Call::with_tokens(tool, &idp::sign(&claims), &Persona::HrCopilot.token())
}

/// `fixture` with its `jwt-user` preset extended to read the session from
/// `sid`.
fn with_sid_session(fixture: Fixture) -> String {
    let anchor = "        name: X-User-Token\n";
    let yaml = fixture.hermetic();
    assert!(
        yaml.contains(anchor),
        "{}: no jwt-user credential",
        fixture.name()
    );
    yaml.replacen(
        anchor,
        &format!("{anchor}      claim_map:\n        subject:\n          session_id: sid\n"),
        1,
    )
}
