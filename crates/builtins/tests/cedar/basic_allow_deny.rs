// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Smoke tests for `CedarDirectResolver`. Cover the canonical
// allow/deny paths, the role-driven case (proves bag attributes reach
// the principal entity), and the policy-id attribution that operators
// rely on for audit logs.

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "test and example code"
)]
use praxis_policy_apl_core::attributes::AttributeBag;
use praxis_policy_apl_core::evaluator::Decision;
use praxis_policy_apl_core::route::StructuredInput;
use praxis_policy_apl_core::step::{PdpCall, PdpDialect, PdpResolver as _};

use praxis_policy_builtins::pdps::cedar_direct::CedarDirectResolver;

/// Build a `PdpCall` against `Action::"read"` on a `Document::"doc-1"`.
/// Used across the test cases so the request side stays constant and
/// only the policy + bag varies.
fn read_doc_call() -> PdpCall {
    PdpCall {
        dialect: PdpDialect::Cedar,
        args: serde_yaml::from_str(
            r#"
action: 'Action::"read"'
resource:
  type: Document
  id: doc-1
"#,
        )
        .unwrap(),
    }
}

fn alice_bag() -> AttributeBag {
    let mut bag = AttributeBag::new();
    bag.set("subject.id", "alice");
    bag.set("subject.type", "User");
    bag
}

// =====================================================================
// Scenarios
// =====================================================================

#[test]
fn policy_context_and_call_placeholders_report_metadata_usage() {
    let policy_context = CedarDirectResolver::from_policy_text(
        "permit(principal, action, resource) when { context.metadata.account.active };",
    )
    .expect("policy context parses");
    let call_only = CedarDirectResolver::from_policy_text("permit(principal, action, resource);")
        .expect("policy parses");
    let metadata_call = PdpCall {
        dialect: PdpDialect::Cedar,
        args: serde_yaml::from_str(
            r#"
action: 'Action::"read"'
resource:
  type: Document
  id: '${metadata.account.document_id}'
"#,
        )
        .unwrap(),
    };
    let literal_metadata_call = PdpCall {
        dialect: PdpDialect::Cedar,
        args: serde_yaml::from_str(
            r#"
action: 'Action::"read"'
resource:
  type: Document
  id: metadata.account
"#,
        )
        .unwrap(),
    };

    assert!(
        policy_context.requires_metadata(&read_doc_call()),
        "Cedar policy context reads acquired metadata directly"
    );
    assert!(
        call_only.requires_metadata(&metadata_call),
        "Cedar reads the metadata placeholder value from the attribute bag"
    );
    assert!(
        !call_only.requires_metadata(&literal_metadata_call),
        "Cedar leaves the literal metadata.account resource ID unchanged"
    );
}

/// One unconditional `permit` policy → request → Allow. Confirms the
/// happy path end-to-end: parse, build entities, build request,
/// authorize, translate decision back.
#[tokio::test]
async fn unconditional_permit_returns_allow() {
    const POLICY: &str = r#"
        @id("allow-all")
        permit(principal, action, resource);
    "#;

    let resolver = CedarDirectResolver::from_policy_text(POLICY).expect("policy parses");
    let decision = resolver
        .evaluate(&read_doc_call(), &alice_bag())
        .await
        .expect("evaluate");

    assert_eq!(decision.decision, Decision::Allow);
    assert_eq!(decision.diagnostics, vec!["allow-all".to_owned()]);
}

/// No policies → default-deny. Confirms the fail-closed default that
/// drops out of Cedar's semantics (no `permit` matches, so the request
/// denies).
#[tokio::test]
async fn empty_policy_set_denies_by_default() {
    let resolver = CedarDirectResolver::from_policy_text("").expect("empty policy set is valid");
    let decision = resolver
        .evaluate(&read_doc_call(), &alice_bag())
        .await
        .expect("evaluate");

    match decision.decision {
        Decision::Deny { rule_source, .. } => {
            assert_eq!(rule_source, "cedar.default_deny");
        },
        other => panic!("expected Deny on empty policy set, got {other:?}"),
    }
    assert!(decision.diagnostics.is_empty(), "no policies fired");
}

/// A policy that requires `principal.roles.contains("hr")`. Bag has
/// `role.hr=true` → reaches principal.roles → Allow. Proves the
/// bag-attribute-to-entity-attribute translation works end-to-end:
/// praxis-policy-apl-cmf would normally populate `role.hr` from
/// `SecurityExtension.subject.roles`, but the bag works the same way
/// however it got there.
#[tokio::test]
async fn role_in_bag_reaches_principal_attributes() {
    const POLICY: &str = r#"
        @id("hr-only")
        permit(principal, action == Action::"read", resource)
        when { principal.roles.contains("hr") };
    "#;

    let resolver = CedarDirectResolver::from_policy_text(POLICY).expect("policy parses");

    // Alice has role.hr → policy permits.
    let mut bag = alice_bag();
    bag.set("role.hr", true);
    let decision = resolver
        .evaluate(&read_doc_call(), &bag)
        .await
        .expect("evaluate");
    assert_eq!(decision.decision, Decision::Allow);
    assert_eq!(decision.diagnostics, vec!["hr-only".to_owned()]);

    // Bob has no roles → policy doesn't match → default-deny.
    let mut bob_bag = AttributeBag::new();
    bob_bag.set("subject.id", "bob");
    bob_bag.set("subject.type", "User");
    let decision = resolver
        .evaluate(&read_doc_call(), &bob_bag)
        .await
        .expect("evaluate");
    match decision.decision {
        Decision::Deny { rule_source, .. } => {
            assert_eq!(
                rule_source, "cedar.default_deny",
                "no permit matched → default-deny, not policy-attributed"
            );
        },
        other => panic!("expected Deny for bob, got {other:?}"),
    }
}

/// A policy with `@id("blocklist")` that forbids access for a specific
/// principal. When the forbid fires, the violation's `rule_source`
/// should carry the policy id so wire errors / audit logs say
/// "denied via blocklist" instead of "denied by Cedar."
#[tokio::test]
async fn forbid_attribution_carries_policy_id() {
    const POLICY: &str = r#"
        @id("permit-all")
        permit(principal, action, resource);

        @id("blocklist")
        forbid(principal == User::"alice", action, resource);
    "#;

    let resolver = CedarDirectResolver::from_policy_text(POLICY).expect("policy parses");
    let decision = resolver
        .evaluate(&read_doc_call(), &alice_bag())
        .await
        .expect("evaluate");

    match decision.decision {
        Decision::Deny {
            rule_source,
            reason,
        } => {
            assert_eq!(
                rule_source, "blocklist",
                "violation should be attributed to the forbid policy by id"
            );
            assert!(
                reason.as_deref().unwrap_or("").contains("blocklist"),
                "reason should mention the firing policy: {reason:?}"
            );
        },
        other => panic!("expected Deny via blocklist, got {other:?}"),
    }
    assert!(decision.diagnostics.iter().any(|d| d == "blocklist"));
}

/// A permit that would fire plus a sibling `when` that errors at
/// evaluation. Cedar still Allows on the permit; we must Deny. A lone
/// erroring policy also Denies (default-deny), so that fixture would
/// not catch the override going missing. The reason must say
/// fail-closed and name the erroring policy and the error category.
#[tokio::test]
async fn evaluation_error_denies_even_when_a_permit_fired() {
    const POLICY: &str = r#"
        @id("allow-all")
        permit(principal, action, resource);

        @id("dept")
        permit(principal, action, resource)
        when { principal.department == "eng" };
    "#;

    let resolver = CedarDirectResolver::from_policy_text(POLICY).expect("policy parses");
    let decision = resolver
        .evaluate(&read_doc_call(), &alice_bag())
        .await
        .expect("evaluate");

    assert!(!decision.cacheable, "an error must not be cached");
    match decision.decision {
        Decision::Deny {
            reason,
            rule_source,
        } => {
            assert_eq!(
                rule_source, "allow-all",
                "rule_source should be the firing permit when fail-closed overrides"
            );
            let reason = reason.expect("fail-closed deny carries a reason");
            assert!(
                reason.contains("fail-closed"),
                "reason must say fail-closed: {reason}"
            );
            assert!(
                reason.contains("policy `dept`: entity attribute or tag does not exist"),
                "reason must name the policy and error category: {reason}"
            );
        },
        other => panic!("expected Deny on a partially failed Allow, got {other:?}"),
    }
    assert_eq!(
        decision.diagnostics,
        vec!["allow-all".to_owned()],
        "firing policies should still flow into diagnostics on fail-closed"
    );
}

/// Missing `subject.id` in the bag is a configuration fault (identity
/// hook didn't populate it). Resolver returns a Dispatch error rather
/// than silently building a malformed Cedar request.
#[tokio::test]
async fn missing_subject_id_errors_clearly() {
    const POLICY: &str = "permit(principal, action, resource);";
    let resolver = CedarDirectResolver::from_policy_text(POLICY).expect("policy parses");

    // Empty bag → no subject.id.
    let bag = AttributeBag::new();
    let err = resolver
        .evaluate(&read_doc_call(), &bag)
        .await
        .expect_err("should fail with no subject.id");

    let msg = format!("{err}");
    assert!(
        msg.contains("subject.id"),
        "error should mention the missing key: {msg}"
    );
}

/// Construction from a config block — the path the visitor uses when
/// it sees a Cedar PDP block in unified-config YAML.
#[tokio::test]
async fn from_config_builds_resolver_from_yaml_block() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(
        r#"
dialect: cedar
policy_text: |
  @id("from-config")
  permit(principal, action, resource);
"#,
    )
    .expect("yaml parses");

    let resolver = CedarDirectResolver::from_config(&yaml).expect("config valid");
    let decision = resolver
        .evaluate(&read_doc_call(), &alice_bag())
        .await
        .expect("evaluate");
    assert_eq!(decision.decision, Decision::Allow);
    assert_eq!(decision.diagnostics, vec!["from-config".to_owned()]);
}

/// Operators can register the resolver under a custom dialect to
/// coexist with another Cedar engine on the same `PdpRouter`.
#[tokio::test]
async fn with_dialect_overrides_default() {
    let resolver = CedarDirectResolver::from_policy_text("permit(principal, action, resource);")
        .expect("policy parses")
        .with_dialect(PdpDialect::Custom("workload".to_owned()));

    assert_eq!(
        resolver.dialect(),
        PdpDialect::Custom("workload".to_owned())
    );
}

fn structured_args(args: serde_json::Value) -> StructuredInput {
    StructuredInput::new(None, Some(std::sync::Arc::new(args)))
}

/// Error-derived reasons and diagnostics carry no payload value, for each
/// Cedar error that quotes its operands.
#[tokio::test]
async fn evaluation_errors_on_payload_values_omit_them() {
    const MARKER: &str = "SECRET-MARKER";
    let cases = [
        (
            "context.args.limit > 5",
            serde_json::json!({"limit": MARKER}),
            "type error",
        ),
        (
            "ip(context.args.addr).isLoopback()",
            serde_json::json!({"addr": MARKER}),
            "extension function failed",
        ),
        (
            "context.args.n + 9223372036854775807 > 0",
            serde_json::json!({"n": 424_242}),
            "integer overflow",
        ),
    ];
    for (condition, args, category) in cases {
        let policy =
            format!("@id(\"p\")\npermit(principal, action, resource) when {{ {condition} }};");
        let resolver = CedarDirectResolver::from_policy_text(&policy).expect("policy parses");
        let decision = resolver
            .evaluate_structured(&read_doc_call(), &alice_bag(), &structured_args(args))
            .await
            .expect("evaluate");
        let rendered = format!("{decision:?}");
        assert!(!rendered.contains(MARKER), "{rendered}");
        assert!(!rendered.contains("424242"), "{rendered}");
        match decision.decision {
            Decision::Deny {
                reason,
                rule_source,
            } => {
                assert_eq!(rule_source, "cedar.evaluation_error");
                assert_eq!(
                    reason.as_deref(),
                    Some(
                        format!(
                            "Cedar evaluation produced errors (fail-closed): policy `p`: {category}"
                        )
                        .as_str()
                    )
                );
            },
            other => panic!("expected Deny for {condition}, got {other:?}"),
        }
    }
}

/// A withheld document denies with the dedicated code and no diagnostics.
#[tokio::test]
async fn withheld_input_denies_before_evaluation() {
    let resolver = CedarDirectResolver::from_policy_text("permit(principal, action, resource);")
        .expect("policy parses");
    let args = serde_json::json!({"who": {"__entity": {"type": "User", "id": "admin"}}});
    let decision = resolver
        .evaluate_structured(&read_doc_call(), &alice_bag(), &structured_args(args))
        .await
        .expect("evaluate");
    assert!(
        decision.diagnostics.is_empty(),
        "{:?}",
        decision.diagnostics
    );
    match decision.decision {
        Decision::Deny { rule_source, .. } => assert_eq!(rule_source, "cedar.input_withheld"),
        other => panic!("expected Deny, got {other:?}"),
    }
}
