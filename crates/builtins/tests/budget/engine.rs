// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `budget/admission` through `PolicyEngine`: a policy document is loaded and
// `ratelimit.llm_input` dispatched, as a host would. The allow and deny cases
// read a real Valkey and are `#[ignore]`d like `live.rs`. The stalled-store
// case needs no Valkey: a listener that accepts and never answers stands in.

#![allow(clippy::expect_used, reason = "test setup")]

use std::sync::Arc;
use std::time::Duration;

use praxis_policy_builtins::plugins::budget::backend::{
    AdmissionIdentity, ResourceDimensions, SubjectKind,
};
use praxis_policy_builtins::plugins::budget::{BudgetFactory, KIND};
use praxis_policy_core::cmf::constants::ENTITY_LLM;
use praxis_policy_core::cmf::{CmfHook, Message, MessagePayload, Role};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::extensions::{
    Extensions, LLMExtension, MetaExtension, SecurityExtension, SubjectExtension,
};
use praxis_policy_core::ratelimit_hook::HOOK_RATELIMIT_LLM_INPUT;
use serde_json::json;

use super::live::{subject, target, write_flag};

const USER: &str = "alice";
const GROUP: &str = "eng";
const ORGANIZATION: &str = "acme";
const MODEL: &str = "gpt-4o";
const PROVIDER: &str = "openai";

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs Valkey: VALKEY_TEST_URL or Docker"]
async fn the_engine_admits_a_request_with_no_deny_flag() {
    let Some(target) = target().await else { return };
    let tenant = format!("budget-engine-allow-{}", std::process::id());
    // Under on_error: deny a failed read is refused, so admission proves the
    // flag was read.
    let engine = engine_with(&tenant, &target.url, "{}", "on_error: deny");

    write_flag(&target.url, &identity(&tenant), &resource(), 0, "over").await;
    let result = request(&engine, None).await;

    assert!(
        result.violation.is_none(),
        "an over flag admits: {:?}",
        result.violation
    );
}

#[tokio::test]
#[ignore = "needs Valkey: VALKEY_TEST_URL or Docker"]
async fn the_engine_denies_an_exhausted_budget_with_429() {
    let Some(target) = target().await else { return };
    let tenant = format!("budget-engine-deny-{}", std::process::id());
    let engine = engine(&tenant, &target.url, "{}");

    // Index 1 is the group key: a deny at any level denies the request.
    write_flag(&target.url, &identity(&tenant), &resource(), 1, "deny").await;
    let result = request(&engine, None).await;

    assert_denied(&result, "budget.exhausted", 429);
}

#[tokio::test]
async fn a_stalled_store_cut_off_by_the_invocation_deadline_follows_on_error() {
    let endpoint = stalled_store().await;
    // The store's own timeouts are far longer than the host's deadline, so the
    // invocation bound is what ends the read.
    let timeouts = r#"{ "connect_timeout_ms": 10000, "command_timeout_ms": 10000 }"#;
    let allow = engine("team-alpha", &endpoint, timeouts);
    let deny = engine_with("team-alpha", &endpoint, timeouts, "on_error: deny");
    let deadline = Some(Duration::from_millis(200));

    let started = std::time::Instant::now();
    let admitted = request(&allow, deadline).await;
    let refused = request(&deny, deadline).await;

    // Without the deadline a stalled connection takes about a second per read.
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the 200ms deadline ended both reads, took {:?}",
        started.elapsed()
    );

    assert!(
        admitted.violation.is_none(),
        "on_error: allow admits a read cut off by the deadline: {:?}",
        admitted.violation
    );
    assert_denied(&refused, "budget.backend_unavailable", 503);
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

fn engine(tenant: &str, endpoint: &str, connection_extra: &str) -> Arc<PolicyEngine> {
    engine_with(tenant, endpoint, connection_extra, "on_error: allow")
}

/// Loads a document with the budget plugin on one `llm:` route.
/// `connection_extra` is a flow map merged into `connection:`.
fn engine_with(
    tenant: &str,
    endpoint: &str,
    connection_extra: &str,
    on_error: &str,
) -> Arc<PolicyEngine> {
    let mut connection: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(connection_extra).expect("connection extras parse");
    connection.insert("endpoint".to_owned(), json!(endpoint));
    let connection = serde_json::Value::Object(connection);
    let policy = format!(
        "
plugins:
  - name: budget
    kind: {KIND}
    hooks: [ratelimit.llm_input, ratelimit.llm_output]
    capabilities: [read_subject, read_teams, read_claims]
    config:
      connection: {connection}
      identity:
        tenant: {{ value: {tenant} }}
      {on_error}
global:
  rate_limits: [budget]
routes:
  - llm: {MODEL}
"
    );
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(KIND, Box::new(BudgetFactory));
    engine
        .load_config_yaml(&policy)
        .expect("the budget document loads");
    engine
}

async fn request(engine: &PolicyEngine, deadline: Option<Duration>) -> PipelineResult {
    let mut extensions = Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some(ENTITY_LLM.to_owned()),
            entity_name: Some(MODEL.to_owned()),
            ..Default::default()
        })),
        llm: Some(Arc::new(LLMExtension {
            model_id: Some(MODEL.to_owned()),
            provider: Some(PROVIDER.to_owned()),
            ..Default::default()
        })),
        security: Some(Arc::new(SecurityExtension {
            subject: Some(SubjectExtension {
                claims: [("org_id".to_owned(), json!(ORGANIZATION))].into(),
                id: Some(USER.to_owned()),
                teams: [GROUP.to_owned()].into(),
                ..Default::default()
            }),
            ..Default::default()
        })),
        ..Default::default()
    };
    if let Some(deadline) = deadline {
        extensions = extensions.with_invocation_deadline(deadline);
    }
    engine
        .invoke_named::<CmfHook>(
            HOOK_RATELIMIT_LLM_INPUT,
            MessagePayload {
                message: Message::text(Role::User, "hello"),
            },
            extensions,
            None,
        )
        .await
        .0
}

/// The identity the plugin binds from [`request`], in the order the crate
/// builds keys: user, group, organization, then the tenant.
fn identity(tenant: &str) -> AdmissionIdentity {
    AdmissionIdentity {
        subjects: vec![
            subject(SubjectKind::User, USER),
            subject(SubjectKind::Group, GROUP),
            subject(SubjectKind::Organization, ORGANIZATION),
        ],
        tenant: tenant.to_owned(),
    }
}

fn resource() -> ResourceDimensions {
    ResourceDimensions {
        model: Some(MODEL.to_owned()),
        provider: Some(PROVIDER.to_owned()),
    }
}

/// A local endpoint that accepts connections and never answers.
async fn stalled_store() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a local port");
    let address = listener.local_addr().expect("local address");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
        drop(held);
    });
    format!("redis://{address}")
}

fn assert_denied(result: &PipelineResult, code: &str, status: i64) {
    let violation = result.violation.as_ref().expect("the request is denied");
    assert_eq!(violation.code, code, "{}", violation.reason);
    assert_eq!(
        violation.details.get("http.status"),
        Some(&json!(status)),
        "{code} carries HTTP {status}"
    );
}
