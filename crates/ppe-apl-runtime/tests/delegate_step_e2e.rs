// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// End-to-end test for `Step::Delegate` dispatch.
//
// Verifies the full flow:
//   * APL parser produces a `Step::Delegate` from policy YAML.
//   * praxis-policy-apl-runtime's `RouteDispatchPlan::build` resolves the plugin's
//     `token.delegate` entry into `plan.delegation_entries`.
//   * praxis-policy-apl-runtime's `DelegationPluginInvoker` constructs a
//     `DelegationPayload`, dispatches via
//     `invoke_entries::<TokenDelegateHook>(...)`, applies the
//     resulting payload to extensions, and surfaces granted_*
//     attributes for downstream rules.
//   * Downstream `require(delegation.granted.* ...)` predicates see
//     the populated bag attributes (IdP-as-PDP path).
//   * `on_error: deny` (the default) halts the route on plugin deny;
//     `on_error: continue` lets the pipeline keep going.

#![allow(
    missing_docs,
    clippy::field_reassign_with_default,
    trivial_casts,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "test and example code"
)]
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{Duration, Utc};

use praxis_policy_core::context::PluginContext;
use praxis_policy_core::delegation::{DelegationPayload, HOOK_TOKEN_DELEGATE, TokenDelegateHook};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::PluginViolation;
use praxis_policy_core::extensions::raw_credentials::{
    Credential, RawCredentialsExtension, RawDelegatedToken, RawInboundToken, TokenKind, TokenRole,
};
use praxis_policy_core::extensions::{DelegationExtension, DelegationHop};
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::plugin::{OnError, Plugin, PluginConfig, PluginMode};

use praxis_policy_apl_core::{
    AttributeBag, Decision, PdpCall, PdpDecision, PdpDialect, PdpError, PdpResolver, RoutePayload,
    evaluate_route, test_util::compile_test_policy,
};

use praxis_policy_apl_runtime::{
    CmfPluginInvoker, DelegationPluginInvoker, DispatchCache, MemorySessionStore, SessionStore,
};

// ---------------------------------------------------------------------
// Fake TokenDelegateHook plugin — records every call and produces a
// configurable response (grant scopes / deny).
// ---------------------------------------------------------------------

#[derive(Debug, Clone)]
struct DelegateCallRecord {
    plugin_name: String,
    target_name: String,
    target_audience: Option<String>,
    required_permissions: Vec<String>,
}

struct RecordingDelegate {
    cfg: PluginConfig,
    /// Shared ledger — tests assert on what the plugin saw.
    ledger: Arc<Mutex<Vec<DelegateCallRecord>>>,
    /// `Some` → mint a token with these scopes; `None` → deny with
    /// the supplied violation code.
    grant_scopes: Option<Vec<String>>,
    grant_audience: String,
    deny_code: Option<String>,
    /// Snapshot of what extensions the plugin observed when invoked.
    /// Used by capability-gating tests to verify the executor's
    /// per-entry filter narrowed the view to declared caps.
    observed_extensions: Arc<Mutex<Option<ExtensionsObservation>>>,
}

/// Compact summary of what a delegate plugin saw in `Extensions` —
/// just the slots cap-gating tests care about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ExtensionsObservation {
    saw_subject_id: Option<String>,
    saw_labels: Vec<String>,
    saw_inbound_token_for_user: bool,
    saw_delegation_chain_present: bool,
}

#[async_trait]
impl Plugin for RecordingDelegate {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<TokenDelegateHook> for RecordingDelegate {
    async fn handle(
        &self,
        payload: &DelegationPayload,
        ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<DelegationPayload> {
        self.ledger.lock().unwrap().push(DelegateCallRecord {
            plugin_name: self.cfg.name.clone(),
            target_name: payload.target_name().to_owned(),
            target_audience: payload.target_audience().map(str::to_owned),
            required_permissions: payload.required_permissions().to_vec(),
        });

        // Snapshot what this plugin sees in Extensions — the executor's
        // per-entry capability filter narrows the view BEFORE handing
        // it to the handler, so any slot we see proves the cap that
        // gates it was declared.
        *self.observed_extensions.lock().unwrap() = Some(ExtensionsObservation {
            saw_subject_id: ext
                .security
                .as_ref()
                .and_then(|s| s.subject.as_ref())
                .and_then(|s| s.id.clone()),
            saw_labels: ext
                .security
                .as_ref()
                .map(|s| s.labels.iter().cloned().collect())
                .unwrap_or_default(),
            saw_inbound_token_for_user: ext
                .raw_credentials
                .as_ref()
                .map(|rc| rc.inbound_tokens.contains_key(&TokenRole::User))
                .unwrap_or(false),
            saw_delegation_chain_present: ext.delegation.is_some(),
        });

        if let Some(code) = &self.deny_code {
            return PluginResult::deny(PluginViolation::new(
                code.clone(),
                format!("recording-delegate `{}` denied", self.cfg.name),
            ));
        }

        // Grant case — mint a fake token.
        let scopes = self.grant_scopes.clone().unwrap_or_default();
        let token = RawDelegatedToken::new(
            format!("fake.token.for.{}", self.cfg.name),
            "Authorization",
            self.grant_audience.clone(),
            scopes,
            Utc::now() + Duration::seconds(300),
        );
        let mut updated = payload.clone();
        updated.delegated_token = Some(token);
        PluginResult::modify_payload(updated)
    }
}

fn delegate_cfg(name: &str) -> PluginConfig {
    delegate_cfg_with_caps(name, &[])
}

/// Same as `delegate_cfg` but with declared capabilities. Capability
/// names map to praxis-policy-core's `filter_extensions` rules — e.g.
/// `read_subject`, `read_labels`, `read_inbound_credentials`,
/// `read_delegation`. Used by cap-gating tests.
fn delegate_cfg_with_caps(name: &str, caps: &[&str]) -> PluginConfig {
    PluginConfig {
        name: name.to_owned(),
        kind: "test".to_owned(),
        description: None,
        author: None,
        version: None,
        hooks: vec![HOOK_TOKEN_DELEGATE.to_owned()],
        mode: PluginMode::Sequential,
        priority: 10,
        on_error: OnError::Fail,
        capabilities: caps.iter().map(std::string::ToString::to_string).collect(),
        tags: Vec::new(),
        conditions: Vec::new(),
        config: None,
    }
}

// ---------------------------------------------------------------------
// Stub PDP — praxis-policy-apl-core's evaluator requires `&dyn PdpResolver`; no
// scenario here exercises a PDP step, so an always-allow stub is
// enough.
// ---------------------------------------------------------------------

struct AllowPdp;
#[async_trait]
impl PdpResolver for AllowPdp {
    fn dialect(&self) -> PdpDialect {
        PdpDialect::Cedar
    }
    async fn evaluate(
        &self,
        _call: &PdpCall,
        _bag: &AttributeBag,
    ) -> Result<PdpDecision, PdpError> {
        Ok(PdpDecision {
            cacheable: true,
            decision: Decision::Allow,
            diagnostics: vec![],
        })
    }
}

// ---------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------

/// Build request-level Extensions with a fake inbound bearer token so
/// `DelegationPluginInvoker` has something to put in the
/// `DelegationPayload`'s bearer slot.
fn ext_with_bearer(token: &str) -> Extensions {
    let mut raw = RawCredentialsExtension::default();
    raw.inbound_tokens.insert(
        TokenRole::User,
        RawInboundToken::new(
            token,
            Credential::Header {
                name: "Authorization".into(),
            },
            TokenKind::Jwt,
        ),
    );
    Extensions {
        raw_credentials: Some(Arc::new(raw)),
        ..Default::default()
    }
}

/// Build Extensions populated with a subject + label so cap-gating
/// tests can verify what a delegate plugin actually sees after the
/// executor's per-entry filter narrows the view to declared caps.
fn ext_with_subject_and_label(token: &str, subject_id: &str, label: &str) -> Extensions {
    use praxis_policy_core::extensions::{SecurityExtension, SubjectExtension};

    let mut raw = RawCredentialsExtension::default();
    raw.inbound_tokens.insert(
        TokenRole::User,
        RawInboundToken::new(
            token,
            Credential::Header {
                name: "Authorization".into(),
            },
            TokenKind::Jwt,
        ),
    );

    let mut sec = SecurityExtension::default();
    sec.subject = Some(SubjectExtension {
        id: Some(subject_id.to_owned()),
        ..Default::default()
    });
    sec.add_label(label);

    Extensions {
        raw_credentials: Some(Arc::new(raw)),
        security: Some(Arc::new(sec)),
        ..Default::default()
    }
}

/// Wire up a `PolicyEngine` with one or more `TokenDelegate` plugins,
/// run the route YAML through praxis-policy-apl-core's compile, and return the
/// pieces a test needs to invoke a route.
async fn build_setup(
    source: &str,
    yaml: &str,
    plugins: Vec<(String, Arc<RecordingDelegate>, PluginConfig)>,
) -> (
    Arc<PolicyEngine>,
    praxis_policy_apl_core::test_util::TestPolicy,
    Arc<DispatchCache>,
) {
    let mgr = Arc::new(PolicyEngine::default());
    for (_, plugin, cfg) in plugins {
        mgr.register_handler::<TokenDelegateHook, _>(plugin, cfg)
            .expect("register delegate plugin");
    }
    mgr.initialize().await.expect("initialize");
    let cfg = compile_test_policy(source, yaml).expect("compile route YAML");
    let cache = Arc::new(DispatchCache::new());
    (mgr, cfg, cache)
}

// ---------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------

/// Baseline: a route with one `delegate(...)` step. The plugin is
/// called with the args from the step, mints a token, and the
/// resulting `delegation.granted.*` bag attributes are visible to
/// downstream `require(...)` rules.
#[tokio::test]
async fn delegate_step_grants_visible_to_downstream_require() {
    let ledger: Arc<Mutex<Vec<DelegateCallRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let plugin = Arc::new(RecordingDelegate {
        cfg: delegate_cfg("workday-oauth"),
        ledger: Arc::clone(&ledger),
        grant_scopes: Some(vec!["read_compensation".to_owned()]),
        grant_audience: "workday-api".to_owned(),
        deny_code: None,
        observed_extensions: Arc::new(Mutex::new(None)),
    });

    // APL semantics: `allow` rules don't short-circuit — only `deny`
    // halts. So the assertion shape is "deny if NOT granted",
    // which falls through to the implicit allow at end-of-steps when
    // the delegate succeeded.
    let yaml = r#"
plugins:
  - name: workday-oauth
    kind: test
    hooks: [token.delegate]
route:
  authorization:
    pre_invocation:
      - "delegate(workday-oauth, target: workday-api, permissions: [read_compensation])"
      - "!delegation.granted: deny"
      - "!(delegation.granted.permissions contains 'read_compensation'): deny"
"#;
    let (mgr, cfg, cache) = build_setup(
        "get_compensation",
        yaml,
        vec![(
            "workday-oauth".to_owned(),
            Arc::clone(&plugin),
            delegate_cfg("workday-oauth"),
        )],
    )
    .await;

    let route = &Arc::new(cfg.route.clone());
    let registry = cfg.plugins.clone();
    let plan = cache.get_or_build(route, &registry, &mgr).await;

    let extensions = ext_with_bearer("eyJ.fake.user-jwt");
    let session_store: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::new());
    let invoker = Arc::new(
        CmfPluginInvoker::for_request(
            Arc::clone(&mgr),
            extensions,
            praxis_policy_core::cmf::MessagePayload {
                message: praxis_policy_core::cmf::Message::text(
                    praxis_policy_core::cmf::enums::Role::User,
                    "fetch compensation",
                ),
            },
            Arc::clone(&plan),
            Arc::clone(&session_store),
        )
        .await
        .expect("for_request"),
    );
    let delegations = Arc::new(DelegationPluginInvoker::new(
        Arc::clone(&mgr),
        invoker.extensions_arc(),
        invoker.plan_arc(),
    ));

    let mut bag = praxis_policy_apl_cmf::BagBuilder::new()
        .with_extensions(&invoker.current_extensions().await)
        .expect("selected SHA-256 backend is available")
        .with_route_key(&route.route_key)
        .build();
    let mut payload = RoutePayload::new(serde_json::Value::Null);
    let decision = evaluate_route(
        route,
        &mut bag,
        &mut payload,
        &(Arc::new(AllowPdp) as Arc<dyn praxis_policy_apl_core::PdpResolver>),
        &(invoker.clone() as Arc<dyn praxis_policy_apl_core::PluginInvoker>),
        &(delegations.clone() as Arc<dyn praxis_policy_apl_core::DelegationInvoker>),
        &(Arc::new(praxis_policy_apl_core::NoopElicitationInvoker)
            as Arc<dyn praxis_policy_apl_core::ElicitationInvoker>),
    )
    .await;

    // Inspect the bag directly — this proves the evaluator wrote
    // granted_* keys, giving us specific diagnostics if the route
    // fails for some other reason.
    assert!(
        matches!(
            bag.get("delegation.granted"),
            Some(praxis_policy_apl_core::attributes::AttributeValue::Bool(
                true
            ))
        ),
        "delegation.granted should be true; bag has: {:?}",
        bag.get("delegation.granted"),
    );
    let perms = bag
        .get_string_set("delegation.granted.permissions")
        .expect("granted.permissions present");
    assert!(perms.contains("read_compensation"));

    assert_eq!(
        decision.decision,
        Decision::Allow,
        "route should allow; got: {:?}",
        decision.decision,
    );

    // Plugin was called with the right args.
    let calls = ledger.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].plugin_name, "workday-oauth");
    assert_eq!(calls[0].target_name, "workday-api");
    assert_eq!(calls[0].target_audience, None);
    assert_eq!(calls[0].required_permissions, vec!["read_compensation"]);

    // Extensions now carry the minted token under raw_credentials.
    let final_ext = invoker.current_extensions().await;
    let raw = final_ext
        .raw_credentials
        .as_ref()
        .expect("raw_credentials present");
    assert_eq!(raw.delegated_tokens.len(), 1, "one minted token");
    assert!(!raw.delegation_unmet, "a minted token meets the delegation");
    let token = raw.delegated_tokens.values().next().unwrap();
    assert_eq!(token.audience, "workday-api");
    assert_eq!(token.scopes, vec!["read_compensation"]);
}

/// IdP-as-PDP: when the plugin denies (e.g. simulating `IdP` refusal),
/// the route halts with the plugin's violation code — `on_error: deny`
/// is the default and translates the delegate's deny into a route
/// deny.
#[tokio::test]
async fn delegate_step_default_on_error_denies_route() {
    let ledger: Arc<Mutex<Vec<DelegateCallRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let plugin = Arc::new(RecordingDelegate {
        cfg: delegate_cfg("workday-oauth"),
        ledger: Arc::clone(&ledger),
        grant_scopes: None,
        grant_audience: String::new(),
        deny_code: Some("delegation.idp_rejected".to_owned()),
        observed_extensions: Arc::new(Mutex::new(None)),
    });

    // Plugin denies. Default on_error: deny → route halts at the
    // delegate step itself with the plugin's violation code. No
    // downstream rule needed for the test.
    let yaml = r#"
plugins:
  - name: workday-oauth
    kind: test
    hooks: [token.delegate]
route:
  authorization:
    pre_invocation:
      - "delegate(workday-oauth, target: workday-api, permissions: [write_everything])"
"#;
    let (mgr, cfg, cache) = build_setup(
        "get_compensation",
        yaml,
        vec![(
            "workday-oauth".to_owned(),
            Arc::clone(&plugin),
            delegate_cfg("workday-oauth"),
        )],
    )
    .await;

    let route = &Arc::new(cfg.route.clone());
    let registry = cfg.plugins.clone();
    let plan = cache.get_or_build(route, &registry, &mgr).await;

    let extensions = ext_with_bearer("eyJ.fake.user-jwt");
    let session_store: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::new());
    let invoker = Arc::new(
        CmfPluginInvoker::for_request(
            Arc::clone(&mgr),
            extensions,
            praxis_policy_core::cmf::MessagePayload {
                message: praxis_policy_core::cmf::Message::text(
                    praxis_policy_core::cmf::enums::Role::User,
                    "fetch comp",
                ),
            },
            Arc::clone(&plan),
            Arc::clone(&session_store),
        )
        .await
        .expect("for_request"),
    );
    let delegations = Arc::new(DelegationPluginInvoker::new(
        Arc::clone(&mgr),
        invoker.extensions_arc(),
        invoker.plan_arc(),
    ));

    let mut bag = praxis_policy_apl_cmf::BagBuilder::new()
        .with_extensions(&invoker.current_extensions().await)
        .expect("selected SHA-256 backend is available")
        .with_route_key(&route.route_key)
        .build();
    let mut payload = RoutePayload::new(serde_json::Value::Null);
    let decision = evaluate_route(
        route,
        &mut bag,
        &mut payload,
        &(Arc::new(AllowPdp) as Arc<dyn praxis_policy_apl_core::PdpResolver>),
        &(invoker.clone() as Arc<dyn praxis_policy_apl_core::PluginInvoker>),
        &(delegations.clone() as Arc<dyn praxis_policy_apl_core::DelegationInvoker>),
        &(Arc::new(praxis_policy_apl_core::NoopElicitationInvoker)
            as Arc<dyn praxis_policy_apl_core::ElicitationInvoker>),
    )
    .await;

    match decision.decision {
        Decision::Deny { rule_source, .. } => {
            assert_eq!(
                rule_source, "delegation.idp_rejected",
                "rule_source should carry the plugin's violation code",
            );
        },
        d => panic!("expected Deny on plugin deny, got {d:?}"),
    }
    assert_eq!(
        ledger.lock().unwrap().len(),
        1,
        "delegate plugin was called once",
    );
}

/// `on_error: continue` — even on plugin deny, the route keeps
/// going. Downstream rules can branch on `delegation.granted` being
/// absent. Useful for "try delegation, fall back to a different
/// flow" patterns.
#[tokio::test]
async fn delegate_step_on_error_continue_lets_pipeline_proceed() {
    let ledger: Arc<Mutex<Vec<DelegateCallRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let plugin = Arc::new(RecordingDelegate {
        cfg: delegate_cfg("audit-receipt"),
        ledger: Arc::clone(&ledger),
        grant_scopes: None,
        grant_audience: String::new(),
        deny_code: Some("audit.unavailable".to_owned()),
        observed_extensions: Arc::new(Mutex::new(None)),
    });

    let yaml = r#"
plugins:
  - name: audit-receipt
    kind: test
    hooks: [token.delegate]
route:
  authorization:
    pre_invocation:
      - "delegate(audit-receipt, target: audit, on_error: continue)"
"#;
    let (mgr, cfg, cache) = build_setup(
        "any",
        yaml,
        vec![(
            "audit-receipt".to_owned(),
            Arc::clone(&plugin),
            delegate_cfg("audit-receipt"),
        )],
    )
    .await;

    let route = &Arc::new(cfg.route.clone());
    let registry = cfg.plugins.clone();
    let plan = cache.get_or_build(route, &registry, &mgr).await;

    let extensions = ext_with_bearer("eyJ.fake.user-jwt");
    let session_store: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::new());
    let invoker = Arc::new(
        CmfPluginInvoker::for_request(
            Arc::clone(&mgr),
            extensions,
            praxis_policy_core::cmf::MessagePayload {
                message: praxis_policy_core::cmf::Message::text(
                    praxis_policy_core::cmf::enums::Role::User,
                    "any",
                ),
            },
            Arc::clone(&plan),
            Arc::clone(&session_store),
        )
        .await
        .expect("for_request"),
    );
    let delegations = Arc::new(DelegationPluginInvoker::new(
        Arc::clone(&mgr),
        invoker.extensions_arc(),
        invoker.plan_arc(),
    ));

    let mut bag = praxis_policy_apl_cmf::BagBuilder::new()
        .with_extensions(&invoker.current_extensions().await)
        .expect("selected SHA-256 backend is available")
        .with_route_key(&route.route_key)
        .build();
    let mut payload = RoutePayload::new(serde_json::Value::Null);
    let decision = evaluate_route(
        route,
        &mut bag,
        &mut payload,
        &(Arc::new(AllowPdp) as Arc<dyn praxis_policy_apl_core::PdpResolver>),
        &(invoker.clone() as Arc<dyn praxis_policy_apl_core::PluginInvoker>),
        &(delegations.clone() as Arc<dyn praxis_policy_apl_core::DelegationInvoker>),
        &(Arc::new(praxis_policy_apl_core::NoopElicitationInvoker)
            as Arc<dyn praxis_policy_apl_core::ElicitationInvoker>),
    )
    .await;

    assert_eq!(
        decision.decision,
        Decision::Allow,
        "on_error: continue → route allows despite plugin deny",
    );
}

/// Most-recent-wins semantics for multiple `delegate(...)` calls in
/// one phase. Two delegates in a row both succeed; the
/// `delegation.granted.*` bag keys reflect the LAST one.
/// Extensions-side carries BOTH minted tokens (`raw_credentials.delegated_tokens`).
#[tokio::test]
async fn multiple_delegates_most_recent_wins_in_bag_extensions_accumulate() {
    let ledger: Arc<Mutex<Vec<DelegateCallRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let workday = Arc::new(RecordingDelegate {
        cfg: delegate_cfg("workday-oauth"),
        ledger: Arc::clone(&ledger),
        grant_scopes: Some(vec!["read_compensation".to_owned()]),
        grant_audience: "workday-api".to_owned(),
        deny_code: None,
        observed_extensions: Arc::new(Mutex::new(None)),
    });
    let payroll = Arc::new(RecordingDelegate {
        cfg: delegate_cfg("payroll-oauth"),
        ledger: Arc::clone(&ledger),
        grant_scopes: Some(vec!["read_salary".to_owned()]),
        grant_audience: "payroll-api".to_owned(),
        deny_code: None,
        observed_extensions: Arc::new(Mutex::new(None)),
    });

    // After both delegates run, the bag reflects payroll's grants
    // (most recent). The contains-check on 'read_salary' succeeds
    // (because payroll's grant is what's currently in
    // `delegation.granted.permissions`); a check for
    // 'read_compensation' would FAIL even though workday minted a
    // token with that permission, because the bag key is
    // overwritten. Extensions-side accumulation (both tokens
    // present) is verified separately below.
    let yaml = r#"
plugins:
  - name: workday-oauth
    kind: test
    hooks: [token.delegate]
  - name: payroll-oauth
    kind: test
    hooks: [token.delegate]
route:
  authorization:
    pre_invocation:
      - "delegate(workday-oauth, target: workday-api, permissions: [read_compensation])"
      - "delegate(payroll-oauth, target: payroll-api, permissions: [read_salary])"
      - "!(delegation.granted.permissions contains 'read_salary'): deny"
"#;
    let (mgr, cfg, cache) = build_setup(
        "fanout",
        yaml,
        vec![
            (
                "workday-oauth".to_owned(),
                Arc::clone(&workday),
                delegate_cfg("workday-oauth"),
            ),
            (
                "payroll-oauth".to_owned(),
                Arc::clone(&payroll),
                delegate_cfg("payroll-oauth"),
            ),
        ],
    )
    .await;

    let route = &Arc::new(cfg.route.clone());
    let registry = cfg.plugins.clone();
    let plan = cache.get_or_build(route, &registry, &mgr).await;

    let extensions = ext_with_bearer("eyJ.fake.user-jwt");
    let session_store: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::new());
    let invoker = Arc::new(
        CmfPluginInvoker::for_request(
            Arc::clone(&mgr),
            extensions,
            praxis_policy_core::cmf::MessagePayload {
                message: praxis_policy_core::cmf::Message::text(
                    praxis_policy_core::cmf::enums::Role::User,
                    "fanout",
                ),
            },
            Arc::clone(&plan),
            Arc::clone(&session_store),
        )
        .await
        .expect("for_request"),
    );
    let delegations = Arc::new(DelegationPluginInvoker::new(
        Arc::clone(&mgr),
        invoker.extensions_arc(),
        invoker.plan_arc(),
    ));

    let mut bag = praxis_policy_apl_cmf::BagBuilder::new()
        .with_extensions(&invoker.current_extensions().await)
        .expect("selected SHA-256 backend is available")
        .with_route_key(&route.route_key)
        .build();
    let mut payload = RoutePayload::new(serde_json::Value::Null);
    let decision = evaluate_route(
        route,
        &mut bag,
        &mut payload,
        &(Arc::new(AllowPdp) as Arc<dyn praxis_policy_apl_core::PdpResolver>),
        &(invoker.clone() as Arc<dyn praxis_policy_apl_core::PluginInvoker>),
        &(delegations.clone() as Arc<dyn praxis_policy_apl_core::DelegationInvoker>),
        &(Arc::new(praxis_policy_apl_core::NoopElicitationInvoker)
            as Arc<dyn praxis_policy_apl_core::ElicitationInvoker>),
    )
    .await;

    assert_eq!(decision.decision, Decision::Allow);

    // Both plugins fired, in order.
    let calls = ledger.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].plugin_name, "workday-oauth");
    assert_eq!(calls[1].plugin_name, "payroll-oauth");

    // Extensions accumulate — BOTH minted tokens are stashed.
    let final_ext = invoker.current_extensions().await;
    let raw = final_ext.raw_credentials.as_ref().unwrap();
    assert_eq!(raw.delegated_tokens.len(), 2);
    let auds: std::collections::HashSet<&str> = raw
        .delegated_tokens
        .values()
        .map(|t| t.audience.as_str())
        .collect();
    assert!(auds.contains("workday-api"));
    assert!(auds.contains("payroll-api"));
}

// ---------------------------------------------------------------------
// Capability gating on the delegate() step path.
//
// The executor calls `filter_extensions(&ext, &caps)` per entry before
// each handler runs (executor.rs:440 in praxis-policy-core). These tests pin
// that behavior end-to-end for the `Step::Delegate` dispatch path —
// proves that what an operator declares as `capabilities:` on a
// `token.delegate` plugin is enforced exactly the same way it is for
// CMF plugins.
// ---------------------------------------------------------------------

/// Delegate plugin declaring `read_subject` AND `read_inbound_credentials`
/// (the inbound-credentials cap is needed because the bearer token
/// arrives via `raw_credentials` and the invoker passes Extensions
/// through unmodified beyond the per-entry filter). Plugin sees the
/// subject, sees the inbound bearer token, but NOT the security label
/// (no `read_labels` cap).
#[tokio::test]
async fn delegate_with_read_subject_sees_subject_but_not_labels() {
    let ledger: Arc<Mutex<Vec<DelegateCallRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let observed: Arc<Mutex<Option<ExtensionsObservation>>> = Arc::new(Mutex::new(None));

    let plugin_cfg = delegate_cfg_with_caps(
        "scoped-delegate",
        &["read_subject", "read_inbound_credentials"],
    );
    let plugin = Arc::new(RecordingDelegate {
        cfg: plugin_cfg.clone(),
        ledger: Arc::clone(&ledger),
        grant_scopes: Some(vec!["read_compensation".to_owned()]),
        grant_audience: "workday-api".to_owned(),
        deny_code: None,
        observed_extensions: Arc::clone(&observed),
    });

    let yaml = r#"
plugins:
  - name: scoped-delegate
    kind: test
    hooks: [token.delegate]
route:
  authorization:
    pre_invocation:
      - "delegate(scoped-delegate, target: workday-api, permissions: [read_compensation])"
"#;
    let (mgr, cfg, cache) = build_setup(
        "get_compensation",
        yaml,
        vec![(
            "scoped-delegate".to_owned(),
            Arc::clone(&plugin),
            plugin_cfg,
        )],
    )
    .await;

    let route = &Arc::new(cfg.route.clone());
    let registry = cfg.plugins.clone();
    let plan = cache.get_or_build(route, &registry, &mgr).await;

    // Extensions with BOTH subject (id=alice) AND a label (pii) —
    // proves the cap filter is selective.
    let extensions = ext_with_subject_and_label("eyJ.fake.jwt", "alice", "pii");
    let session_store: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::new());
    let invoker = Arc::new(
        CmfPluginInvoker::for_request(
            Arc::clone(&mgr),
            extensions,
            praxis_policy_core::cmf::MessagePayload {
                message: praxis_policy_core::cmf::Message::text(
                    praxis_policy_core::cmf::enums::Role::User,
                    "fetch compensation",
                ),
            },
            Arc::clone(&plan),
            Arc::clone(&session_store),
        )
        .await
        .expect("for_request"),
    );
    let delegations = Arc::new(DelegationPluginInvoker::new(
        Arc::clone(&mgr),
        invoker.extensions_arc(),
        invoker.plan_arc(),
    ));

    let mut bag = praxis_policy_apl_cmf::BagBuilder::new()
        .with_extensions(&invoker.current_extensions().await)
        .expect("selected SHA-256 backend is available")
        .with_route_key(&route.route_key)
        .build();
    let mut payload = RoutePayload::new(serde_json::Value::Null);
    let _ = evaluate_route(
        route,
        &mut bag,
        &mut payload,
        &(Arc::new(AllowPdp) as Arc<dyn praxis_policy_apl_core::PdpResolver>),
        &(invoker.clone() as Arc<dyn praxis_policy_apl_core::PluginInvoker>),
        &(delegations.clone() as Arc<dyn praxis_policy_apl_core::DelegationInvoker>),
        &(Arc::new(praxis_policy_apl_core::NoopElicitationInvoker)
            as Arc<dyn praxis_policy_apl_core::ElicitationInvoker>),
    )
    .await;

    let obs = observed
        .lock()
        .unwrap()
        .clone()
        .expect("plugin should have run and recorded its view");

    assert_eq!(
        obs.saw_subject_id.as_deref(),
        Some("alice"),
        "read_subject cap should expose subject.id",
    );
    assert!(
        obs.saw_inbound_token_for_user,
        "read_inbound_credentials cap should expose the inbound user token",
    );
    assert!(
        obs.saw_labels.is_empty(),
        "without read_labels, the label should NOT leak — saw: {:?}",
        obs.saw_labels,
    );
}

/// Delegate plugin declaring NO capabilities. Should see NOTHING in
/// security or `raw_credentials` — the executor strips both slots
/// because no relevant cap is held. Verifies the negative case:
/// failure to declare a cap actually does hide the slot.
#[tokio::test]
async fn delegate_without_caps_sees_stripped_extensions() {
    let ledger: Arc<Mutex<Vec<DelegateCallRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let observed: Arc<Mutex<Option<ExtensionsObservation>>> = Arc::new(Mutex::new(None));

    // Empty caps array — plugin opts into nothing.
    let plugin_cfg = delegate_cfg_with_caps("capless-delegate", &[]);
    let plugin = Arc::new(RecordingDelegate {
        cfg: plugin_cfg.clone(),
        ledger: Arc::clone(&ledger),
        grant_scopes: Some(vec!["read_compensation".to_owned()]),
        grant_audience: "workday-api".to_owned(),
        deny_code: None,
        observed_extensions: Arc::clone(&observed),
    });

    let yaml = r#"
plugins:
  - name: capless-delegate
    kind: test
    hooks: [token.delegate]
route:
  authorization:
    pre_invocation:
      - "delegate(capless-delegate, target: workday-api)"
"#;
    let (mgr, cfg, cache) = build_setup(
        "any",
        yaml,
        vec![(
            "capless-delegate".to_owned(),
            Arc::clone(&plugin),
            plugin_cfg,
        )],
    )
    .await;

    let route = &Arc::new(cfg.route.clone());
    let registry = cfg.plugins.clone();
    let plan = cache.get_or_build(route, &registry, &mgr).await;

    let extensions = ext_with_subject_and_label("eyJ.fake.jwt", "alice", "pii");
    let session_store: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::new());
    let invoker = Arc::new(
        CmfPluginInvoker::for_request(
            Arc::clone(&mgr),
            extensions,
            praxis_policy_core::cmf::MessagePayload {
                message: praxis_policy_core::cmf::Message::text(
                    praxis_policy_core::cmf::enums::Role::User,
                    "any",
                ),
            },
            Arc::clone(&plan),
            Arc::clone(&session_store),
        )
        .await
        .expect("for_request"),
    );
    let delegations = Arc::new(DelegationPluginInvoker::new(
        Arc::clone(&mgr),
        invoker.extensions_arc(),
        invoker.plan_arc(),
    ));

    let mut bag = praxis_policy_apl_cmf::BagBuilder::new()
        .with_extensions(&invoker.current_extensions().await)
        .expect("selected SHA-256 backend is available")
        .with_route_key(&route.route_key)
        .build();
    let mut payload = RoutePayload::new(serde_json::Value::Null);
    let _ = evaluate_route(
        route,
        &mut bag,
        &mut payload,
        &(Arc::new(AllowPdp) as Arc<dyn praxis_policy_apl_core::PdpResolver>),
        &(invoker.clone() as Arc<dyn praxis_policy_apl_core::PluginInvoker>),
        &(delegations.clone() as Arc<dyn praxis_policy_apl_core::DelegationInvoker>),
        &(Arc::new(praxis_policy_apl_core::NoopElicitationInvoker)
            as Arc<dyn praxis_policy_apl_core::ElicitationInvoker>),
    )
    .await;

    let obs = observed
        .lock()
        .unwrap()
        .clone()
        .expect("plugin should have run");

    // Load-bearing negative assertions — no cap → no slot.
    assert!(
        obs.saw_subject_id.is_none(),
        "without read_subject, subject must be hidden — saw: {:?}",
        obs.saw_subject_id,
    );
    assert!(
        obs.saw_labels.is_empty(),
        "without read_labels, labels must be hidden",
    );
    assert!(
        !obs.saw_inbound_token_for_user,
        "without read_inbound_credentials, inbound token must be hidden",
    );
}

// ---------------------------------------------------------------------
// Failed delegations: no grant facts without a credential
// ---------------------------------------------------------------------

/// A delegator whose handler panics, which the executor contains.
struct PanickingDelegate {
    cfg: PluginConfig,
}

#[async_trait]
impl Plugin for PanickingDelegate {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<TokenDelegateHook> for PanickingDelegate {
    async fn handle(
        &self,
        _payload: &DelegationPayload,
        _ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<DelegationPayload> {
        panic!("simulated delegator failure");
    }
}

/// Register a delegator whose handler panics under `on_error: ignore`,
/// so the executor steps over the failure and returns the payload unchanged.
async fn ignoring_failing_delegate(name: &str) -> Arc<PolicyEngine> {
    let mut cfg = delegate_cfg(name);
    cfg.on_error = OnError::Ignore;
    let plugin = Arc::new(PanickingDelegate { cfg: cfg.clone() });
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_handler::<TokenDelegateHook, _>(plugin, cfg)
        .expect("register delegate plugin");
    mgr.initialize().await.expect("initialize");
    mgr
}

/// Evaluate the policy's route for a request carrying a user bearer token.
/// Returns the decision, the bag after evaluation, and the request's
/// extensions as the host would receive them.
async fn run_route(
    mgr: &Arc<PolicyEngine>,
    cfg: &praxis_policy_apl_core::test_util::TestPolicy,
) -> (Decision, AttributeBag, Extensions) {
    let cache = DispatchCache::new();
    let route = &Arc::new(cfg.route.clone());
    let plan = cache.get_or_build(route, &cfg.plugins, mgr).await;
    let session_store: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::new());
    let invoker = Arc::new(
        CmfPluginInvoker::for_request(
            Arc::clone(mgr),
            ext_with_bearer("eyJ.fake.user-jwt"),
            praxis_policy_core::cmf::MessagePayload {
                message: praxis_policy_core::cmf::Message::text(
                    praxis_policy_core::cmf::enums::Role::User,
                    "any",
                ),
            },
            Arc::clone(&plan),
            session_store,
        )
        .await
        .expect("for_request"),
    );
    let delegations = Arc::new(DelegationPluginInvoker::new(
        Arc::clone(mgr),
        invoker.extensions_arc(),
        invoker.plan_arc(),
    ));
    let mut bag = praxis_policy_apl_cmf::BagBuilder::new()
        .with_extensions(&invoker.current_extensions().await)
        .expect("selected SHA-256 backend is available")
        .with_route_key(&route.route_key)
        .build();
    let mut payload = RoutePayload::new(serde_json::Value::Null);
    let decision = evaluate_route(
        route,
        &mut bag,
        &mut payload,
        &(Arc::new(AllowPdp) as Arc<dyn praxis_policy_apl_core::PdpResolver>),
        &(invoker.clone() as Arc<dyn praxis_policy_apl_core::PluginInvoker>),
        &(delegations as Arc<dyn praxis_policy_apl_core::DelegationInvoker>),
        &(Arc::new(praxis_policy_apl_core::NoopElicitationInvoker)
            as Arc<dyn praxis_policy_apl_core::ElicitationInvoker>),
    )
    .await;
    (decision.decision, bag, invoker.current_extensions().await)
}

fn minted_tokens(ext: &Extensions) -> usize {
    ext.raw_credentials
        .as_ref()
        .map_or(0, |raw| raw.delegated_tokens.len())
}

/// Whether the host is told a delegation ran and minted nothing.
fn delegation_unmet(ext: &Extensions) -> bool {
    ext.raw_credentials
        .as_ref()
        .is_some_and(|raw| raw.delegation_unmet)
}

/// A delegator failure stepped over by plugin-level `on_error: ignore`
/// mints nothing, so the step fails under its default `on_error: deny`.
#[tokio::test]
async fn ignored_delegator_failure_denies_the_step() {
    let mgr = ignoring_failing_delegate("workday-oauth").await;
    let yaml = r#"
plugins:
  - name: workday-oauth
    kind: test
    hooks: [token.delegate]
route:
  authorization:
    pre_invocation:
      - "delegate(workday-oauth, target: workday)"
      - "require(delegation.granted)"
"#;
    let cfg = compile_test_policy("any", yaml).expect("compile route YAML");
    let (decision, bag, ext) = run_route(&mgr, &cfg).await;

    assert_eq!(minted_tokens(&ext), 0, "no token was minted");
    assert!(
        delegation_unmet(&ext),
        "the host must learn delegation failed"
    );
    assert!(!bag.contains("delegation.granted"), "nothing was granted");
    assert!(
        matches!(decision, Decision::Deny { .. }),
        "a delegation that minted nothing must deny, got {decision:?}"
    );
}

/// A delegator that mints a token and returns `update` as the request's
/// delegation.
struct ChainDelegate {
    cfg: PluginConfig,
    update: DelegationExtension,
}

#[async_trait]
impl Plugin for ChainDelegate {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<TokenDelegateHook> for ChainDelegate {
    async fn handle(
        &self,
        payload: &DelegationPayload,
        _ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<DelegationPayload> {
        let mut updated = payload.clone();
        updated.delegated_token = Some(RawDelegatedToken::new(
            "fake.token",
            "Authorization",
            "api",
            Vec::new(),
            Utc::now() + Duration::seconds(300),
        ));
        updated.delegation_update = Some(self.update.clone());
        PluginResult::modify_payload(updated)
    }
}

/// The first delegator starts the chain. The second one adds a hop and claims
/// another origin, and what each claims for depth and the flag is wrong.
#[tokio::test]
async fn a_delegate_step_can_only_extend_the_chain() {
    let mgr = Arc::new(PolicyEngine::default());
    let steps: [(&str, &[&str], &str); 3] = [
        ("first", &["alice"], "alice"),
        ("second", &["alice", "bot"], "mallory"),
        ("third", &["mallory"], "mallory"),
    ];
    for (name, hops, origin) in steps {
        let cfg = delegate_cfg(name);
        let update = DelegationExtension {
            chain: hops
                .iter()
                .map(|hop| DelegationHop {
                    subject_id: (*hop).to_owned(),
                    ..Default::default()
                })
                .collect(),
            depth: 9,
            origin_subject_id: Some(origin.to_owned()),
            ..Default::default()
        };
        let plugin = Arc::new(ChainDelegate {
            cfg: cfg.clone(),
            update,
        });
        mgr.register_handler::<TokenDelegateHook, _>(plugin, cfg)
            .expect("register delegate plugin");
    }
    mgr.initialize().await.expect("initialize");
    let yaml = r#"
plugins:
  - { name: first, kind: test, hooks: [token.delegate] }
  - { name: second, kind: test, hooks: [token.delegate] }
  - { name: third, kind: test, hooks: [token.delegate] }
route:
  authorization:
    pre_invocation:
      - "delegate(first, target: api)"
      - "delegate(second, target: api)"
      - "delegate(third, target: api)"
"#;
    let cfg = compile_test_policy("any", yaml).expect("compile route YAML");
    let (decision, _bag, ext) = run_route(&mgr, &cfg).await;

    assert_eq!(decision, Decision::Allow);
    let delegation = ext.delegation.expect("the chain was started");
    let hops: Vec<_> = delegation
        .chain
        .iter()
        .map(|hop| &*hop.subject_id)
        .collect();
    assert_eq!(hops, ["alice", "bot"]);
    assert_eq!(delegation.depth, 2);
    assert!(delegation.delegated);
    assert_eq!(delegation.origin_subject_id.as_deref(), Some("alice"));
}

/// A policy that skipped the load-time check can name a delegator that the
/// engine does not have.
#[tokio::test]
async fn a_step_whose_delegator_is_not_registered_denies() {
    let mgr = ignoring_failing_delegate("another-delegator").await;
    let yaml = r#"
plugins:
  - name: workday-oauth
    kind: test
    hooks: [token.delegate]
route:
  authorization:
    pre_invocation:
      - "delegate(workday-oauth, target: workday)"
"#;
    let cfg = compile_test_policy("any", yaml).expect("compile route YAML");
    let (decision, bag, ext) = run_route(&mgr, &cfg).await;

    assert!(
        matches!(decision, Decision::Deny { .. }),
        "a delegation that nobody could make must deny, got {decision:?}"
    );
    assert_eq!(minted_tokens(&ext), 0, "no token was minted");
    assert!(!bag.contains("delegation.granted"), "nothing was granted");
}

/// A misspelled step key fails the step before the delegator is called, even
/// for a policy that skipped the load-time check.
#[tokio::test]
async fn an_unknown_step_key_fails_closed_without_calling_the_delegator() {
    let ledger: Arc<Mutex<Vec<DelegateCallRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let plugin = Arc::new(RecordingDelegate {
        cfg: delegate_cfg("workday-oauth"),
        ledger: Arc::clone(&ledger),
        grant_scopes: Some(vec!["read_compensation".to_owned()]),
        grant_audience: "workday-api".to_owned(),
        deny_code: None,
        observed_extensions: Arc::new(Mutex::new(None)),
    });
    let yaml = r#"
plugins:
  - name: workday-oauth
    kind: test
    hooks: [token.delegate]
route:
  authorization:
    pre_invocation:
      - "delegate(workday-oauth, target: workday-api, permission: [read_compensation], on_error: continue)"
"#;
    let (mgr, cfg, _cache) = build_setup(
        "any",
        yaml,
        vec![(
            "workday-oauth".to_owned(),
            Arc::clone(&plugin),
            delegate_cfg("workday-oauth"),
        )],
    )
    .await;
    let (_decision, bag, ext) = run_route(&mgr, &cfg).await;

    assert!(
        ledger.lock().unwrap().is_empty(),
        "the delegator must not run"
    );
    assert_eq!(minted_tokens(&ext), 0);
    assert!(
        delegation_unmet(&ext),
        "the host must learn delegation failed"
    );
    assert!(!bag.contains("delegation.granted"));
}

/// Under step-level `on_error: continue`, an ignored delegator failure lets
/// the route go on without `delegation.granted`.
#[tokio::test]
async fn ignored_delegator_failure_under_continue_grants_nothing() {
    let mgr = ignoring_failing_delegate("workday-oauth").await;
    let yaml = r#"
plugins:
  - name: workday-oauth
    kind: test
    hooks: [token.delegate]
route:
  authorization:
    pre_invocation:
      - "delegate(workday-oauth, target: workday, on_error: continue)"
"#;
    let cfg = compile_test_policy("any", yaml).expect("compile route YAML");
    let (decision, bag, ext) = run_route(&mgr, &cfg).await;

    assert_eq!(decision, Decision::Allow, "continue lets the route proceed");
    assert_eq!(minted_tokens(&ext), 0, "no token was minted");
    assert!(
        delegation_unmet(&ext),
        "the host must not forward the caller's credential in place of the missing one"
    );
    assert!(!bag.contains("delegation.granted"), "nothing was granted");
}

/// A failed delegation clears the grant facts an earlier one in the same
/// phase left in the bag.
#[tokio::test]
async fn failed_delegation_clears_earlier_grant_facts() {
    let ledger: Arc<Mutex<Vec<DelegateCallRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let workday = Arc::new(RecordingDelegate {
        cfg: delegate_cfg("workday-oauth"),
        ledger: Arc::clone(&ledger),
        grant_scopes: Some(vec!["read_compensation".to_owned()]),
        grant_audience: "workday-api".to_owned(),
        deny_code: None,
        observed_extensions: Arc::new(Mutex::new(None)),
    });
    let payroll = Arc::new(RecordingDelegate {
        cfg: delegate_cfg("payroll-oauth"),
        ledger: Arc::clone(&ledger),
        grant_scopes: None,
        grant_audience: String::new(),
        deny_code: Some("idp.refused".to_owned()),
        observed_extensions: Arc::new(Mutex::new(None)),
    });
    let yaml = r#"
plugins:
  - name: workday-oauth
    kind: test
    hooks: [token.delegate]
  - name: payroll-oauth
    kind: test
    hooks: [token.delegate]
route:
  authorization:
    pre_invocation:
      - "delegate(workday-oauth, target: workday-api, permissions: [read_compensation])"
      - "delegate(payroll-oauth, target: payroll-api, on_error: continue)"
      - "require(delegation.granted)"
"#;
    let (mgr, cfg, _cache) = build_setup(
        "fanout",
        yaml,
        vec![
            (
                "workday-oauth".to_owned(),
                workday,
                delegate_cfg("workday-oauth"),
            ),
            (
                "payroll-oauth".to_owned(),
                payroll,
                delegate_cfg("payroll-oauth"),
            ),
        ],
    )
    .await;
    let (decision, bag, ext) = run_route(&mgr, &cfg).await;

    assert_eq!(ledger.lock().unwrap().len(), 2, "both delegators ran");
    assert_eq!(minted_tokens(&ext), 1, "the first delegation's token stays");
    assert!(
        delegation_unmet(&ext),
        "the second delegation minted nothing"
    );
    for key in [
        "delegation.granted",
        "delegation.granted.permissions",
        "delegation.granted.audience",
        "delegation.granted.expires_at",
    ] {
        assert!(
            !bag.contains(key),
            "`{key}` must not outlive the failed delegation"
        );
    }
    assert!(
        matches!(decision, Decision::Deny { .. }),
        "the latest delegation failed, got {decision:?}"
    );
}
