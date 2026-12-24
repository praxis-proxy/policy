// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::HashMap;
use std::sync::Arc;

use praxis_policy_apl_runtime::{AplOptions, register_apl};
use praxis_policy_builtins::plugins::{
    identity_jwt::{self, JwtIdentityFactory},
    identity_kubernetes::{self, TokenReviewIdentityFactory},
};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::extensions::{HttpExtension, MetaExtension};
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::identity::{
    HOOK_IDENTITY_RESOLVE, IdentityHook, IdentityPayload, TokenSource,
};
use serde_json::json;

use crate::jwt_support::{TEST_AUDIENCE, keypair, mint_exact, now_unix};
use crate::support::{AUTHENTICATED, REVIEWER, TokenFile, api_server};

// The identity page's issuer examples run here rather than in
// `crates/ppe/tests/docs_examples/`, which loads the other guide examples,
// because they send tokens through both resolvers with this harness's
// scripted API server and JWT signing helpers. They run only with the `jwt`
// feature, and the CEL case only with `cel` too.

const EXTERNAL_ISSUER: &str = "https://idp.example.com";
const CLUSTER_SUBJECT: &str = "system:serviceaccount:team-a:agent-bot";

#[tokio::test]
async fn documented_issuer_condition_selects_the_verifier_for_one_bearer_header() {
    let reviewer_token = TokenFile::write(REVIEWER);
    let transport = api_server(200, AUTHENTICATED);
    let engine = Arc::new(PolicyEngine::default());
    engine.set_http_transport(transport.clone());
    engine.register_factory(identity_jwt::KIND, Box::new(JwtIdentityFactory));
    engine.register_factory(
        identity_kubernetes::KIND,
        Box::new(TokenReviewIdentityFactory),
    );
    register_apl(&engine, AplOptions::in_process());
    engine
        .load_config_yaml(&documented_policy(reviewer_token.path()))
        .expect("the documented policy loads with both resolvers");
    engine.initialize().await.expect("initialize");

    let now = now_unix();
    let external_token = mint_exact(json!({
        "iss": EXTERNAL_ISSUER, "sub": "alice", "aud": TEST_AUDIENCE, "exp": now + 300,
    }));
    let result = resolve(&engine, &external_token).await;
    assert_eq!(subject(&result), "alice");
    assert_eq!(transport.call_count(), 0, "the JWT verifier runs locally");

    let expired_token = mint_exact(json!({
        "iss": EXTERNAL_ISSUER, "sub": "alice", "aud": TEST_AUDIENCE, "exp": now - 300,
    }));
    let result = resolve(&engine, &expired_token).await;
    assert_eq!(
        result.violation.expect("the expired token is denied").code,
        "auth.token_expired"
    );
    assert_eq!(
        transport.call_count(),
        0,
        "the chosen verifier's denial is final"
    );

    let cluster_jwt = mint_exact(json!({
        "iss": "https://cluster.example", "sub": CLUSTER_SUBJECT, "exp": now + 300,
    }));
    for token in [cluster_jwt.as_str(), "opaque-cluster-credential"] {
        let result = resolve(&engine, token).await;
        assert_eq!(subject(&result), CLUSTER_SUBJECT);
        let review = transport
            .last_request()
            .expect("the API server reviews the token");
        let body: serde_json::Value = serde_json::from_slice(&review.body).expect("review JSON");
        assert_eq!(body["spec"]["token"], token);
    }
    assert_eq!(transport.call_count(), 2);
}

/// The CEL form guards the claimed issuer with `has()`, so an opaque bearer
/// token reaches the fallback resolver instead of failing the condition.
/// Without the guard, the same token is denied with `auth.condition_error`.
#[cfg(feature = "cel")]
#[tokio::test]
async fn documented_cel_issuer_condition_lets_an_opaque_token_reach_the_fallback() {
    let reviewer_token = TokenFile::write(REVIEWER);
    let transport = api_server(200, AUTHENTICATED);
    let engine = cel_engine(
        &transport,
        &documented_policy_with(
            "<!-- evaluate: bearer-jwt-issuer-cel -->",
            reviewer_token.path(),
        ),
    )
    .await;

    let now = now_unix();
    let external_token = mint_exact(json!({
        "iss": EXTERNAL_ISSUER, "sub": "alice", "aud": TEST_AUDIENCE, "exp": now + 300,
    }));
    assert_eq!(subject(&resolve(&engine, &external_token).await), "alice");
    assert_eq!(transport.call_count(), 0, "the JWT verifier runs locally");

    let result = resolve(&engine, "opaque-cluster-credential").await;
    assert_eq!(subject(&result), CLUSTER_SUBJECT);
    assert_eq!(transport.call_count(), 1, "the opaque token is reviewed");

    let result = resolve_headers(&engine, HashMap::new()).await;
    assert_eq!(
        result.violation.expect("no step matches").code,
        "auth.unrecognized_credential",
        "a request without `Authorization` matches no step rather than erroring"
    );

    let unguarded = documented_policy_with(
        "<!-- evaluate: bearer-jwt-issuer-cel -->",
        reviewer_token.path(),
    )
    .replace(
        "has(http.authorization) && has(http.authorization.unverified_jwt_issuer) && ",
        "",
    );
    let engine = cel_engine(&transport, &unguarded).await;
    let result = resolve(&engine, "opaque-cluster-credential").await;
    assert_eq!(
        result
            .violation
            .expect("an unguarded absent attribute denies")
            .code,
        "auth.condition_error"
    );
    assert_eq!(transport.call_count(), 1, "the fallback never runs");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// An engine with both resolvers, the CEL decision point and `policy` loaded.
#[cfg(feature = "cel")]
async fn cel_engine(
    transport: &Arc<praxis_policy_core::http_testing::FakeTransport>,
    policy: &str,
) -> Arc<PolicyEngine> {
    let engine = Arc::new(PolicyEngine::default());
    engine.set_http_transport(transport.clone());
    engine.register_factory(identity_jwt::KIND, Box::new(JwtIdentityFactory));
    engine.register_factory(
        identity_kubernetes::KIND,
        Box::new(TokenReviewIdentityFactory),
    );
    engine.register_pdp_factory(Arc::new(
        praxis_policy_builtins::pdps::cel::CelPdpFactory::new(),
    ));
    register_apl(&engine, AplOptions::in_process());
    let mut doc: serde_json::Value = serde_json::from_str(policy).expect("policy JSON");
    doc["global"] = json!({ "pdp": [{ "kind": "cel" }] });
    engine
        .load_config_yaml(&doc.to_string())
        .expect("the documented CEL policy loads");
    engine.initialize().await.expect("initialize");
    engine
}

fn documented_policy(reviewer_token_path: &str) -> String {
    documented_policy_with("<!-- evaluate: bearer-jwt-issuer -->", reviewer_token_path)
}

/// The policy around the guide's `authentication:` example after `marker`.
fn documented_policy_with(marker: &str, reviewer_token_path: &str) -> String {
    let guide = include_str!("../../../../docs/content/guides/identity-delegation.md");
    let (_, example) = guide
        .split_once(marker)
        .expect("the guide marks the bearer issuer example");
    let (_, block) = example
        .split_once("```yaml\n")
        .expect("the YAML fence opens");
    let (block, _) = block.split_once("```").expect("the YAML fence closes");
    let mut route: serde_json::Value = serde_yaml::from_str(block).expect("the route body is YAML");
    route["tool"] = json!("get_weather");

    json!({
        "engine_settings": { "dispatch": "policy" },
        "plugins": [{
            "name": "external-oidc",
            "kind": identity_jwt::KIND,
            "hooks": [HOOK_IDENTITY_RESOLVE],
            "config": { "trusted_issuers": [{
                "issuer": EXTERNAL_ISSUER,
                "audiences": [TEST_AUDIENCE],
                "algorithms": ["RS256"],
                "decoding_key": { "kind": "pem", "pem": keypair().public_pem },
            }] },
        }, {
            "name": "cluster-token",
            "kind": identity_kubernetes::KIND,
            "hooks": [HOOK_IDENTITY_RESOLVE],
            "capabilities": ["perform_http"],
            "config": crate::support::config(reviewer_token_path),
        }],
        "routes": [route],
    })
    .to_string()
}

async fn resolve(engine: &PolicyEngine, token: &str) -> PipelineResult {
    let headers = HashMap::from([("Authorization".to_owned(), format!("Bearer {token}"))]);
    resolve_headers(engine, headers).await
}

async fn resolve_headers(
    engine: &PolicyEngine,
    headers: HashMap<String, String>,
) -> PipelineResult {
    let payload = IdentityPayload::new("", TokenSource::Bearer).with_headers(headers.clone());
    let extensions = Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("tool".to_owned()),
            entity_name: Some("get_weather".to_owned()),
            ..Default::default()
        })),
        http: Some(Arc::new(HttpExtension {
            request_headers: headers,
            ..Default::default()
        })),
        ..Default::default()
    };
    engine
        .invoke_named::<IdentityHook>(HOOK_IDENTITY_RESOLVE, payload, extensions, None)
        .await
        .0
}

fn subject(result: &PipelineResult) -> String {
    assert!(result.continue_processing, "{:?}", result.violation);
    IdentityPayload::from_pipeline_result(result)
        .and_then(|identity| identity.subject?.id)
        .expect("the verifier supplies a subject")
}
