// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `when: { cel: "..." }` in `authentication:`, end to end: the condition is
// checked when the config loads and chooses a resolver per request, through the
// `cel` decision point the document declares.
//
// The resolvers are scripted. Each fills `subject` with its own name, so the
// subject a request resolves to names the resolver that ran.

use std::sync::Arc;

use async_trait::async_trait;

use praxis_policy_apl_runtime::{AplOptions, register_apl};
use praxis_policy_builtins::pdps::cel::CelPdpFactory;
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::PluginError;
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::extensions::{HttpExtension, MetaExtension, SubjectExtension};
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::identity::{
    HOOK_IDENTITY_RESOLVE, IdentityHook, IdentityPayload, TokenSource,
};
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use praxis_policy_core::registry::AnyHookHandler;

struct NamedSubject(PluginConfig);

#[async_trait]
impl Plugin for NamedSubject {
    fn config(&self) -> &PluginConfig {
        &self.0
    }
}

impl HookHandler<IdentityHook> for NamedSubject {
    async fn handle(
        &self,
        payload: &IdentityPayload,
        _ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<IdentityPayload> {
        let mut updated = payload.clone();
        updated.subject = Some(SubjectExtension {
            id: Some(self.0.name.clone()),
            ..Default::default()
        });
        PluginResult::modify_payload(updated)
    }
}

struct NamedSubjectFactory;

impl PluginFactory for NamedSubjectFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(NamedSubject(config.clone()));
        let handler: Arc<dyn AnyHookHandler> = Arc::new(
            TypedHandlerAdapter::<IdentityHook, _>::new(Arc::clone(&plugin)),
        );
        Ok(PluginInstance {
            plugin,
            handlers: vec![(HOOK_IDENTITY_RESOLVE, handler)],
        })
    }
}

const CEL_PDP: &str = "global:\n  pdp:\n    - kind: cel\n";

/// A route on `get_weather` running `api-key` when `when` holds and `jwt`
/// otherwise. `when` is the YAML value of the first branch's `when:`.
fn config(global: &str, when: &str) -> String {
    format!(
        "engine_settings:
  dispatch: policy
{global}plugins:
  - name: api-key
    kind: scripted
    hooks: [identity.resolve]
  - name: jwt
    kind: scripted
    hooks: [identity.resolve]
routes:
  - tool: get_weather
    authentication:
      - first_applicable:
          fills: subject
          steps:
            - when: {when}
              do: [run(api-key)]
            - do: [run(jwt)]
"
    )
}

fn engine() -> Arc<PolicyEngine> {
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("scripted", Box::new(NamedSubjectFactory));
    let mut options = AplOptions::in_process();
    options.pdp_factories = vec![Arc::new(CelPdpFactory::new())];
    register_apl(&mgr, options);
    mgr
}

async fn loaded(global: &str, when: &str) -> Arc<PolicyEngine> {
    let mgr = engine();
    mgr.load_config_yaml(&config(global, when))
        .expect("the configuration loads");
    mgr.initialize().await.expect("initialize");
    mgr
}

fn load_error(global: &str, when: &str) -> String {
    engine()
        .load_config_yaml(&config(global, when))
        .expect_err(when)
        .to_string()
}

fn http(headers: &[(&str, &str)]) -> HttpExtension {
    HttpExtension {
        method: Some("GET".to_owned()),
        request_headers: headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
        ..Default::default()
    }
}

async fn resolve(mgr: &PolicyEngine, http: impl Into<Option<HttpExtension>>) -> PipelineResult {
    let extensions = Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("tool".to_owned()),
            entity_name: Some("get_weather".to_owned()),
            ..Default::default()
        })),
        http: http.into().map(Arc::new),
        ..Default::default()
    };
    mgr.invoke_named::<IdentityHook>(
        HOOK_IDENTITY_RESOLVE,
        IdentityPayload::new("", TokenSource::Bearer),
        extensions,
        None,
    )
    .await
    .0
}

/// The resolver that ran, or the code of the denial.
fn outcome(result: &PipelineResult) -> String {
    if let Some(violation) = &result.violation {
        return violation.code.clone();
    }
    result
        .modified_payload
        .as_ref()
        .and_then(|payload| payload.as_any().downcast_ref::<IdentityPayload>())
        .and_then(|identity| identity.subject.as_ref()?.id.clone())
        .expect("a resolver filled the subject")
}

#[tokio::test]
async fn a_cel_condition_chooses_the_resolver_per_request() {
    let mgr = loaded(
        CEL_PDP,
        r#"{ cel: "'x-api-key' in http.request_headers && http.request_headers['x-api-key'].startsWith('sk-')" }"#,
    )
    .await;

    for (case, http, expected) in [
        (
            "an sk- key",
            Some(http(&[("X-Api-Key", "sk-1")])),
            "api-key",
        ),
        ("another key", Some(http(&[("X-Api-Key", "other")])), "jwt"),
        (
            "a bearer token",
            Some(http(&[("authorization", "Bearer t")])),
            "jwt",
        ),
        ("no headers", Some(http(&[])), "jwt"),
        ("no http extension", None, "jwt"),
    ] {
        assert_eq!(outcome(&resolve(&mgr, http).await), expected, "{case}");
    }
}

#[tokio::test]
async fn a_cel_condition_reads_the_parsed_authorization() {
    let mgr = loaded(
        CEL_PDP,
        r#"{ cel: "has(http.authorization) && http.authorization.scheme == 'bearer'" }"#,
    )
    .await;

    let bearer = resolve(&mgr, http(&[("Authorization", "Bearer t")])).await;
    assert_eq!(
        outcome(&bearer),
        "api-key",
        "a bearer header selects the conditional resolver"
    );
    let absent = resolve(&mgr, http(&[])).await;
    assert_eq!(
        outcome(&absent),
        "jwt",
        "no Authorization header falls through to the fallback"
    );
}

/// `on_error: allow` is for `cel:` steps; here it would choose a resolver.
#[tokio::test]
async fn a_cel_condition_error_denies_whatever_on_error_says() {
    for on_error in ["deny", "allow"] {
        let global = format!("{CEL_PDP}      on_error: {on_error}\n");
        let mgr = loaded(
            &global,
            r#"{ cel: "http.request_headers['x-api-key'].startsWith('sk-')" }"#,
        )
        .await;

        let result = resolve(&mgr, http(&[("x-other", "v")])).await;
        assert_eq!(outcome(&result), "auth.condition_error", "{on_error}");
        let note = result.decision_log.notes().last().unwrap();
        assert_eq!(
            note.fields()["reason"],
            "the `cel` decision point could not evaluate the condition",
            "{on_error}: the note names the decision point, not CEL's error"
        );
    }
}

#[tokio::test]
async fn a_client_cannot_change_a_header_by_adding_another() {
    let mgr = loaded(
        CEL_PDP,
        r#"{ cel: "http.request_headers['x-tier'] == 'internal'" }"#,
    )
    .await;

    let dotted = http(&[("x-tier", "internal"), ("x-tier.a", "b")]);
    assert_eq!(
        outcome(&resolve(&mgr, dotted).await),
        "api-key",
        "a header whose name extends another's does not change it"
    );

    let respelled = http(&[("x-tier", "internal"), ("X-Tier", "public")]);
    assert_eq!(
        outcome(&resolve(&mgr, respelled).await),
        "auth.condition_error",
        "a header under two spellings is an error, not a choice"
    );
}

#[test]
fn an_invalid_condition_fails_the_load_naming_the_step() {
    for (global, when, says) in [
        (CEL_PDP, r#"{ cel: "http.method ==" }"#, "CEL compile error"),
        (CEL_PDP, r#"{ cel: "" }"#, "non-empty CEL expression"),
        (
            CEL_PDP,
            r#"{ cel: { expr: "true" } }"#,
            "non-empty CEL expression",
        ),
        (
            CEL_PDP,
            r#"{ cel: "http.method == 'GET' && subject.id == 'alice'" }"#,
            "reads `subject`",
        ),
        (
            "",
            r#"{ cel: "true" }"#,
            "add `- kind: cel` under `global.pdp`",
        ),
        (
            CEL_PDP,
            r#"{ opa: "true" }"#,
            "no `opa` decision point is loaded",
        ),
    ] {
        let error = load_error(global, when);
        assert!(error.contains(says), "{when}: {error}");
        assert!(
            error.contains("route 0 authentication step [0] branch [0]"),
            "{when}: {error}"
        );
    }
}

#[tokio::test]
async fn a_reload_with_an_invalid_condition_keeps_the_running_config() {
    let mgr = loaded(CEL_PDP, r#"{ cel: "http.method == 'GET'" }"#).await;

    let error = mgr
        .load_config_yaml(&config(CEL_PDP, r#"{ cel: "subject.id == 'a'" }"#))
        .expect_err("the condition reads `subject`")
        .to_string();
    assert!(
        error.contains("reads `subject`"),
        "the reload is refused for its condition, not some other check: {error}"
    );

    assert_eq!(
        outcome(&resolve(&mgr, http(&[])).await),
        "api-key",
        "the running config still chooses by its own condition"
    );
}

#[tokio::test]
async fn a_cel_condition_needs_no_apl_runtime() {
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("scripted", Box::new(NamedSubjectFactory));
    mgr.register_pdp_factory(Arc::new(CelPdpFactory::new()));
    mgr.load_config_yaml(&config(CEL_PDP, r#"{ cel: "http.method == 'GET'" }"#))
        .expect("core builds the decision point");
    mgr.initialize().await.expect("initialize");

    assert_eq!(
        outcome(&resolve(&mgr, http(&[])).await),
        "api-key",
        "the condition ran without the APL runtime installed"
    );
}

/// A file and the same YAML string build the same decision points.
#[tokio::test]
async fn a_config_file_keeps_its_decision_points() {
    let path = std::env::temp_dir().join(format!(
        "ppe-cel-condition-file-{}.yaml",
        std::process::id()
    ));
    std::fs::write(&path, config(CEL_PDP, r#"{ cel: "http.method == 'GET'" }"#))
        .expect("the config file is written");
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("scripted", Box::new(NamedSubjectFactory));
    mgr.register_pdp_factory(Arc::new(CelPdpFactory::new()));
    let loaded = mgr.load_config_file(&path);
    std::fs::remove_file(&path).expect("the config file is removed");
    loaded.expect("global.pdp in a file builds the cel decision point");
    mgr.initialize().await.expect("initialize");

    assert_eq!(
        outcome(&resolve(&mgr, http(&[])).await),
        "api-key",
        "the file's cel condition chooses the first branch"
    );
}
