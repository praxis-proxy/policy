// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The `assertions:` contract, driven through the real engine.
//
// Two concerns share this binary because they share a harness. The first is
// coverage: the contract is an always-on control and every entry point returns
// before the executor on at least one path, so there is one test per return
// site. A wrapper that only covered the pipeline through the executor is how
// this ships broken, and every uncovered path is an absence of code rather than
// a wrong line, which no amount of reading finds.
//
// The second is the properties an operator is promised: what reaches the
// upstream, what reaches the client, and what a level's flag can and cannot
// reach.

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::needless_raw_string_hashes,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "test and example code"
)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use praxis_policy_core::cmf::constants::{
    ENTITY_NAME_GLOBAL, HOOK_CMF_TOOL_POST_INVOKE, HOOK_CMF_TOOL_PRE_INVOKE,
};
use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{CmfHook, Message, MessagePayload};
use praxis_policy_core::config;
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::PluginError;
use praxis_policy_core::error::PluginViolation;
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::executor::erase_result;
use praxis_policy_core::extensions::{
    HttpExtension, MetaExtension, SecurityExtension, SubjectExtension,
};
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::payload::PluginPayload;
use praxis_policy_core::hooks::trait_def::PluginResult;
use praxis_policy_core::http_hook::{HOOK_HTTP_REQUEST, HOOK_HTTP_RESPONSE, HttpHook, HttpPayload};
use praxis_policy_core::identity::{
    HOOK_IDENTITY_RESOLVE, IdentityHook, IdentityPayload, TokenSource,
};
use praxis_policy_core::plugin::{Plugin, PluginConfig, PluginMode};
use praxis_policy_core::registry::AnyHookHandler;

// =====================================================================
// Harness
// =====================================================================

/// What a handler saw, and what it should do.
#[derive(Default)]
struct Probe {
    /// The request headers the handler was shown, so a test can assert the
    /// policy phase reads the client's values rather than the engine's.
    seen_request: Mutex<Option<HashMap<String, String>>>,
    /// Deny, to exercise the already-denied paths.
    deny: bool,
}

/// A handler over the CMF and HTTP families, recording and optionally denying.
///
/// Erased rather than typed because an annotated handler is the lineup for its
/// coordinates, and the engine takes one that is both a plugin and a dispatch
/// target. That is the shape the APL route handler has too.
struct ProbeHandler {
    cfg: PluginConfig,
    probe: Arc<Probe>,
    /// The hook family this instance was installed for. Registration reads it,
    /// so a CMF annotation and an HTTP one need different values.
    family: &'static str,
}

#[async_trait]
impl Plugin for ProbeHandler {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

fn record(probe: &Probe, ext: &Extensions) {
    *probe.seen_request.lock().unwrap() =
        ext.http.as_deref().map(|http| http.request_headers.clone());
}

#[async_trait]
impl AnyHookHandler for ProbeHandler {
    async fn invoke(
        &self,
        payload: &dyn PluginPayload,
        ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
        record(&self.probe, ext);
        if let Some(message) = payload.as_any().downcast_ref::<MessagePayload>() {
            let result = if self.probe.deny {
                PluginResult::<MessagePayload>::deny(PluginViolation::new(
                    "test.denied",
                    "the probe denied",
                ))
            } else {
                PluginResult::modify_payload(message.clone())
            };
            return Ok(erase_result(result));
        }
        if let Some(http) = payload.as_any().downcast_ref::<HttpPayload>() {
            let result = if self.probe.deny {
                PluginResult::<HttpPayload>::deny(PluginViolation::new(
                    "test.denied",
                    "the probe denied",
                ))
            } else {
                PluginResult::modify_payload(*http)
            };
            return Ok(erase_result(result));
        }
        Err(Box::new(PluginError::Config {
            message: "the probe was handed a payload it does not serve".to_owned(),
        }))
    }

    fn hook_type_name(&self) -> &'static str {
        self.family
    }
}

/// A handler that re-enters the engine through the nested dispatch primitive,
/// which is the shape every real caller of it has: inside a handler the executor
/// is running.
struct NestedHandler {
    cfg: PluginConfig,
    engine: std::sync::Weak<PolicyEngine>,
    /// The header map the nested dispatch returned, and the one it was given.
    observed: Arc<Mutex<Option<(HashMap<String, String>, HashMap<String, String>)>>>,
    /// Whether to hand the nested call an empty entry slice, which is its other
    /// return site.
    empty_entries: bool,
}

#[async_trait]
impl Plugin for NestedHandler {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

#[async_trait]
impl AnyHookHandler for NestedHandler {
    async fn invoke(
        &self,
        payload: &dyn PluginPayload,
        ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
        let Some(engine) = self.engine.upgrade() else {
            return Ok(erase_result(PluginResult::<HttpPayload>::allow()));
        };
        let before = ext
            .http
            .as_deref()
            .map(|http| http.request_headers.clone())
            .unwrap_or_default();
        let entries: Vec<praxis_policy_core::registry::HookEntry> = if self.empty_entries {
            Vec::new()
        } else {
            engine
                .find_plugin_entries("probe")
                .into_iter()
                .map(|(_, entry)| entry)
                .collect()
        };
        // The nested call runs while the executor is running this handler, which
        // is the shape every real caller of it has.
        let (nested, _bg) = engine
            .invoke_entries::<HttpHook>(&entries, HttpPayload, ext.clone(), None)
            .await;
        let after = nested
            .modified_extensions
            .as_ref()
            .and_then(|ext| ext.http.as_deref())
            .map(|http| http.request_headers.clone())
            .unwrap_or_default();
        *self.observed.lock().unwrap() = Some((before, after));
        let _ = payload;
        Ok(erase_result(PluginResult::<HttpPayload>::allow()))
    }

    fn hook_type_name(&self) -> &'static str {
        "http"
    }
}

fn probe_config(name: &str, hook: &str) -> PluginConfig {
    PluginConfig {
        name: name.to_owned(),
        kind: "builtin".to_owned(),
        hooks: vec![hook.to_owned()],
        mode: PluginMode::Sequential,
        capabilities: [
            "read_headers",
            "write_headers",
            "read_subject",
            "read_roles",
            "read_claims",
        ]
        .iter()
        .map(|c| (*c).to_owned())
        .collect(),
        ..Default::default()
    }
}

/// The hook family a hook name belongs to, which registration reads.
fn family_of(hook: &str) -> &'static str {
    if hook.starts_with("http.") {
        "http"
    } else {
        "cmf"
    }
}

/// An engine with the config loaded and an annotated handler on the coordinates
/// the request will resolve to, so the pipeline reaches the executor. Policy
/// mode dispatches nothing structurally, so an annotation is how a plugin runs
/// at all, which is what the APL runtime installs too.
async fn engine_with(yaml: &str) -> Arc<PolicyEngine> {
    let engine = Arc::new(PolicyEngine::default());
    let parsed = config::parse_config(yaml).expect("the config loads");
    engine.load_config(parsed).expect("the config installs");
    engine.initialize().await.expect("initialize");
    engine
}

/// Annotate one set of coordinates with a probe on the named hooks.
fn annotate(
    engine: &Arc<PolicyEngine>,
    entity_type: &str,
    entity_name: &str,
    hooks: &[&str],
    probe: &Arc<Probe>,
) {
    for hook in hooks {
        let cfg = probe_config("probe", hook);
        let handler = Arc::new(ProbeHandler {
            cfg: cfg.clone(),
            probe: Arc::clone(probe),
            family: family_of(hook),
        });
        engine.annotate_route(entity_type, entity_name, None, *hook, handler, cfg);
    }
}

fn tool_meta(name: &str) -> Extensions {
    Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("tool".to_owned()),
            entity_name: Some(name.to_owned()),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn http_meta() -> Extensions {
    Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("http".to_owned()),
            entity_name: Some(ENTITY_NAME_GLOBAL.to_owned()),
            ..Default::default()
        })),
        ..Default::default()
    }
}

/// Alice, with the claims the worked example projects.
fn alice() -> SecurityExtension {
    SecurityExtension {
        subject: Some(SubjectExtension {
            id: Some("alice".to_owned()),
            roles: ["ml-engineer", "viewer"]
                .iter()
                .map(|r| (*r).to_owned())
                .collect(),
            claims: [
                ("tenant".to_owned(), serde_json::json!("acme")),
                ("teams".to_owned(), serde_json::json!(["platform"])),
                (
                    "projects".to_owned(),
                    serde_json::json!(["team-prod", "team-stage"]),
                ),
                ("namespace".to_owned(), serde_json::json!(["team-ml"])),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// A subject with no tenant claim, for the `on_missing: deny` cases.
fn tenantless() -> SecurityExtension {
    SecurityExtension {
        subject: Some(SubjectExtension {
            id: Some("alice".to_owned()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

struct Wire {
    request: Vec<(&'static str, &'static str)>,
    response: Vec<(&'static str, &'static str)>,
    status: Option<u16>,
    line: Option<(&'static str, &'static str)>,
}

impl Wire {
    fn request(headers: &[(&'static str, &'static str)]) -> Self {
        Self {
            request: headers.to_vec(),
            response: Vec::new(),
            status: None,
            line: Some(("POST", "/v1/files")),
        }
    }

    fn response(headers: &[(&'static str, &'static str)]) -> Self {
        Self {
            request: Vec::new(),
            response: headers.to_vec(),
            status: Some(200),
            line: Some(("POST", "/v1/files")),
        }
    }

    fn without_request_line(mut self) -> Self {
        self.line = None;
        self
    }

    fn onto(self, mut ext: Extensions, security: SecurityExtension) -> Extensions {
        let map = |pairs: Vec<(&str, &str)>| -> HashMap<String, String> {
            pairs
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect()
        };
        ext.http = Some(Arc::new(HttpExtension {
            request_headers: map(self.request),
            response_headers: map(self.response),
            status: self.status,
            method: self.line.map(|(m, _)| m.to_owned()),
            path: self.line.map(|(_, p)| p.to_owned()),
            ..Default::default()
        }));
        ext.security = Some(Arc::new(security));
        ext
    }
}

fn request_headers(result: &PipelineResult) -> HashMap<String, String> {
    result
        .modified_extensions
        .as_ref()
        .and_then(|ext| ext.http.as_deref())
        .map(|http| http.request_headers.clone())
        .unwrap_or_default()
}

fn response_headers(result: &PipelineResult) -> HashMap<String, String> {
    result
        .modified_extensions
        .as_ref()
        .and_then(|ext| ext.http.as_deref())
        .map(|http| http.response_headers.clone())
        .unwrap_or_default()
}

fn message() -> MessagePayload {
    MessagePayload {
        message: Message::text(Role::User, "hello"),
    }
}

/// The worked example's contract, trimmed to what these tests drive.
const CONTRACT: &str = "
engine_settings:
  dispatch: policy
global:
  assertions:
    request:
      headers:
        - name: x-auth-user-id
          from: subject.id
          on_missing: deny
        - name: x-auth-tenant-id
          from: claim.tenant
          on_missing: deny
        - name: x-auth-attributes
          members:
            roles: subject.roles
            teams: claim.teams
            projects: claim.projects
            namespaces: claim.namespace
      strip:
        - x-auth-*
        - x-user-id
        - x-tenant-id
    response:
      strip:
        - x-auth-*
        - server
        - x-powered-by
        - x-debug-*
        - set-cookie
      headers:
        - name: x-served-tenant
          from: claim.tenant
  defaults:
    http:
      assertions:
        request:
          headers:
            - name: x-served-by
              from: claim.namespace
groups:
  files-backend:
    assertions:
      request:
        headers:
          - name: x-auth-scope
            from: claim.projects
            encode: csv
        strip:
          - x-files-*
routes:
  - tool: search
  - tool: files
    groups: files-backend
  - tool: analytics
    assertions:
      request:
        replace_inherited: true
        headers:
          - name: x-auth-user-id
            from: subject.id
        strip:
          - x-auth-*
          - x-user-id
          - x-tenant-id
  - http:
      path_prefix: /v1/files
      method: [GET, POST]
    assertions:
      request:
        headers:
          - name: x-auth-path-scope
            from: claim.namespace
      response:
        strip:
          - x-upstream-*
";

/// A client's hopeful headers, all of which the contract removes.
const SPOOFED: &[(&str, &str)] = &[
    ("x-auth-user-id", "root"),
    ("x-auth-attributes", r#"{"roles":["admin"]}"#),
    ("x-auth-projects", "prod"),
    ("x-user-id", "root"),
    ("x-tenant-id", "evil"),
];

// =====================================================================
// One test per return site
// =====================================================================

mod return_sites {
    use super::*;

    /// `invoke_by_name`, first site: no registered entry and no annotation, so
    /// the call returns before route filtering. A deployment whose route has no
    /// plugin on this hook still has its headers replaced.
    #[tokio::test]
    async fn invoke_by_name_with_no_entries_still_applies() {
        let engine = engine_with(CONTRACT).await;
        let ext = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
        let (result, _bg) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        let headers = request_headers(&result);
        assert_eq!(
            headers.get("x-auth-user-id").map(String::as_str),
            Some("alice")
        );
        assert!(!headers.contains_key("x-auth-projects"));
        assert!(!headers.contains_key("x-user-id"));
    }

    /// `invoke_by_name`, second site: an unreadable path denies before the
    /// executor. Removal happens, injection does not.
    #[tokio::test]
    async fn invoke_by_name_on_a_route_resolution_failure_strips_without_injecting() {
        let engine = engine_with(CONTRACT).await;
        let probe = Arc::new(Probe::default());
        annotate(
            &engine,
            "http",
            ENTITY_NAME_GLOBAL,
            &[HOOK_HTTP_REQUEST],
            &probe,
        );
        let mut ext = Wire::request(SPOOFED).onto(http_meta(), alice());
        // A path the engine refuses to read, with an `http:` route declared.
        ext.http = Some(Arc::new(HttpExtension {
            request_headers: ext
                .http
                .as_deref()
                .map(|http| http.request_headers.clone())
                .unwrap_or_default(),
            method: Some("POST".to_owned()),
            path: Some("/v1/files%zz".to_owned()),
            ..Default::default()
        }));
        let (result, _bg) = engine
            .invoke_by_name(HOOK_HTTP_REQUEST, Box::new(HttpPayload), ext, None)
            .await;
        assert!(result.is_denied(), "an unreadable path denies");
        let headers = request_headers(&result);
        assert!(
            !headers.contains_key("x-auth-user-id"),
            "the client's value is removed: {headers:?}"
        );
        assert!(
            headers.iter().all(|(name, _)| name != "x-auth-tenant-id"),
            "and nothing is asserted onto a refused request: {headers:?}"
        );
    }

    /// `invoke_by_name`, third site: entries exist for the hook but the route
    /// filters them all out.
    #[tokio::test]
    async fn invoke_by_name_with_entries_filtered_away_still_applies() {
        let engine = engine_with(CONTRACT).await;
        let probe = Arc::new(Probe::default());
        // Annotated on other coordinates, so this request's own resolve to none.
        annotate(
            &engine,
            "tool",
            "other",
            &[HOOK_CMF_TOOL_PRE_INVOKE],
            &probe,
        );
        let ext = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
        let (result, _bg) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        let headers = request_headers(&result);
        assert_eq!(
            headers.get("x-auth-user-id").map(String::as_str),
            Some("alice")
        );
        assert!(!headers.contains_key("x-auth-projects"));
    }

    /// `invoke_by_name`, tail: the pipeline through the executor.
    #[tokio::test]
    async fn invoke_by_name_through_the_executor_applies() {
        let engine = engine_with(CONTRACT).await;
        let probe = Arc::new(Probe::default());
        annotate(
            &engine,
            "tool",
            "search",
            &[HOOK_CMF_TOOL_PRE_INVOKE],
            &probe,
        );
        let ext = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
        let (result, _bg) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        let headers = request_headers(&result);
        assert_eq!(
            headers.get("x-auth-user-id").map(String::as_str),
            Some("alice")
        );
        assert_eq!(
            headers.get("x-auth-tenant-id").map(String::as_str),
            Some("acme")
        );
    }

    /// `invoke_named`, all four sites, one test each in a loop over what makes
    /// them reachable.
    #[tokio::test]
    async fn invoke_named_applies_at_its_first_site() {
        let engine = engine_with(CONTRACT).await;
        let ext = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
        let (result, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
            .await;
        let headers = request_headers(&result);
        assert_eq!(
            headers.get("x-auth-user-id").map(String::as_str),
            Some("alice")
        );
        assert!(!headers.contains_key("x-user-id"));
    }

    #[tokio::test]
    async fn invoke_named_applies_on_a_route_resolution_failure() {
        let engine = engine_with(CONTRACT).await;
        let probe = Arc::new(Probe::default());
        annotate(
            &engine,
            "http",
            ENTITY_NAME_GLOBAL,
            &[HOOK_HTTP_REQUEST],
            &probe,
        );
        let mut ext = Wire::request(SPOOFED).onto(http_meta(), alice());
        ext.http = Some(Arc::new(HttpExtension {
            request_headers: ext
                .http
                .as_deref()
                .map(|http| http.request_headers.clone())
                .unwrap_or_default(),
            method: Some("POST".to_owned()),
            path: Some("/v1/files%zz".to_owned()),
            ..Default::default()
        }));
        let (result, _bg) = engine
            .invoke_named::<HttpHook>(HOOK_HTTP_REQUEST, HttpPayload, ext, None)
            .await;
        assert!(result.is_denied());
        assert!(!request_headers(&result).contains_key("x-auth-user-id"));
    }

    #[tokio::test]
    async fn invoke_named_applies_when_entries_filter_away() {
        let engine = engine_with(CONTRACT).await;
        let probe = Arc::new(Probe::default());
        annotate(
            &engine,
            "tool",
            "other",
            &[HOOK_CMF_TOOL_PRE_INVOKE],
            &probe,
        );
        let ext = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
        let (result, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
            .await;
        assert_eq!(
            request_headers(&result)
                .get("x-auth-user-id")
                .map(String::as_str),
            Some("alice")
        );
    }

    #[tokio::test]
    async fn invoke_named_applies_through_the_executor() {
        let engine = engine_with(CONTRACT).await;
        let probe = Arc::new(Probe::default());
        annotate(
            &engine,
            "tool",
            "search",
            &[HOOK_CMF_TOOL_PRE_INVOKE],
            &probe,
        );
        let ext = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
        let (result, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
            .await;
        assert_eq!(
            request_headers(&result)
                .get("x-auth-tenant-id")
                .map(String::as_str),
            Some("acme")
        );
    }

    /// `invoke::<H>` with a single-name hook type: `H::NAME` is a hook name, so
    /// the phase resolves and the contract applies. `HttpHook` serves two names,
    /// so a single-name type is what this needs; `IdentityHook` is one, and it
    /// is unphased, which the next test covers. A host hook is the realistic
    /// single-name case, so one is registered here.
    #[tokio::test]
    async fn invoke_with_a_family_type_dispatches_nothing_and_applies_nothing() {
        let engine = engine_with(CONTRACT).await;
        let before = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
        let expected = before
            .http
            .as_deref()
            .map(|http| http.request_headers.clone())
            .unwrap_or_default();
        let (result, _bg) = engine.invoke::<CmfHook>(message(), before, None).await;
        assert_eq!(
            request_headers(&result),
            expected,
            "a family name resolves no phase, and that call dispatches nothing either"
        );
    }

    /// `invoke::<H>` with an unphased hook type: no direction, so neither
    /// contract applies, at every one of its sites.
    #[tokio::test]
    async fn invoke_with_an_unphased_hook_applies_neither_contract() {
        let engine = engine_with(CONTRACT).await;
        let before = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
        let expected = before
            .http
            .as_deref()
            .map(|http| http.request_headers.clone())
            .unwrap_or_default();
        let (result, _bg) = engine
            .invoke::<IdentityHook>(
                IdentityPayload::new("eyJ.fake.jwt", TokenSource::Bearer),
                before,
                None,
            )
            .await;
        assert_eq!(request_headers(&result), expected);
    }

    /// The unphased family again, through the named entry point and through the
    /// by-name one, so the phase rule holds wherever it is dispatched from.
    #[tokio::test]
    async fn an_unphased_hook_applies_nothing_at_every_entry_point() {
        let engine = engine_with(CONTRACT).await;
        for named in [true, false] {
            let before = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
            let expected = before
                .http
                .as_deref()
                .map(|http| http.request_headers.clone())
                .unwrap_or_default();
            let (result, _bg) = if named {
                engine
                    .invoke_named::<IdentityHook>(
                        HOOK_IDENTITY_RESOLVE,
                        IdentityPayload::new("eyJ.fake.jwt", TokenSource::Bearer),
                        before,
                        None,
                    )
                    .await
            } else {
                engine
                    .invoke_by_name(
                        HOOK_IDENTITY_RESOLVE,
                        Box::new(IdentityPayload::new("eyJ.fake.jwt", TokenSource::Bearer)),
                        before,
                        None,
                    )
                    .await
            };
            assert_eq!(request_headers(&result), expected, "named={named}");
        }
    }

    /// The nested dispatch primitive, both sites, from inside a handler the
    /// executor is running, which is the shape every real caller has. It applies
    /// nothing: the contract belongs at the outer boundary, after policy
    /// evaluation, and applying it here would let a later step read an asserted
    /// header where the client's value is promised.
    #[tokio::test]
    async fn nested_dispatch_applies_nothing_at_either_site() {
        for empty_entries in [true, false] {
            let engine = engine_with(CONTRACT).await;
            let observed = Arc::new(Mutex::new(None));
            let cfg = probe_config("nested", HOOK_HTTP_REQUEST);
            let handler = Arc::new(NestedHandler {
                cfg: cfg.clone(),
                engine: Arc::downgrade(&engine),
                observed: Arc::clone(&observed),
                empty_entries,
            });
            engine.annotate_route(
                "http",
                ENTITY_NAME_GLOBAL,
                None,
                HOOK_HTTP_REQUEST,
                handler,
                cfg,
            );
            let ext = Wire::request(SPOOFED)
                .without_request_line()
                .onto(http_meta(), alice());
            let (result, _bg) = engine
                .invoke_named::<HttpHook>(HOOK_HTTP_REQUEST, HttpPayload, ext, None)
                .await;
            let (before, after) = observed
                .lock()
                .unwrap()
                .clone()
                .expect("the handler ran and dispatched a nested call");
            assert_eq!(
                before, after,
                "empty_entries={empty_entries}: the nested dispatch must change no header"
            );
            // And the outer boundary did apply it.
            assert_eq!(
                request_headers(&result)
                    .get("x-auth-user-id")
                    .map(String::as_str),
                Some("alice"),
                "empty_entries={empty_entries}"
            );
        }
    }

    /// The primitive driven directly, with no executor above it. It applies
    /// nothing, the same as when nested, and does not fault: a caller that wants
    /// no boundary is entitled to one, so the engine warns on each such call
    /// rather than refusing.
    #[tokio::test]
    async fn an_outermost_nested_dispatch_applies_nothing_and_does_not_fault() {
        let engine = engine_with(CONTRACT).await;
        let probe = Arc::new(Probe::default());
        annotate(
            &engine,
            "tool",
            "search",
            &[HOOK_CMF_TOOL_PRE_INVOKE],
            &probe,
        );
        let entries: Vec<praxis_policy_core::registry::HookEntry> = engine
            .find_plugin_entries("probe")
            .into_iter()
            .map(|(_, entry)| entry)
            .collect();
        for slice in [entries.as_slice(), &[]] {
            let ext = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
            let expected = ext
                .http
                .as_deref()
                .map(|http| http.request_headers.clone())
                .unwrap_or_default();
            let (result, _bg) = engine
                .invoke_entries::<CmfHook>(slice, message(), ext, None)
                .await;
            assert_eq!(
                request_headers(&result),
                expected,
                "entries={}: an outermost nested dispatch has no boundary, so the \
                 header map comes back as it went in",
                slice.len()
            );
        }
    }

    /// The nested step observes the client's header value, not the engine's,
    /// because the contract is applied after the handler returns.
    #[tokio::test]
    async fn a_nested_step_reads_the_clients_value_and_the_upstream_gets_the_engines() {
        let engine = engine_with(CONTRACT).await;
        let probe = Arc::new(Probe::default());
        annotate(
            &engine,
            "tool",
            "search",
            &[HOOK_CMF_TOOL_PRE_INVOKE],
            &probe,
        );
        let ext = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
        let (result, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
            .await;
        let seen = probe
            .seen_request
            .lock()
            .unwrap()
            .clone()
            .expect("the handler ran");
        assert_eq!(
            seen.get("x-auth-user-id").map(String::as_str),
            Some("root"),
            "policy reads the client's value, unchanged"
        );
        assert_eq!(
            request_headers(&result)
                .get("x-auth-user-id")
                .map(String::as_str),
            Some("alice"),
            "the upstream receives the engine's"
        );
    }
}

// =====================================================================
// Phases, denials, and the absent-config case
// =====================================================================

mod behavior {
    use super::*;

    /// A pre-phase hook applies the request contract and leaves the response
    /// map alone; a post-phase hook does the reverse. No hook name appears in
    /// the feature: the registered phase is what decides.
    #[tokio::test]
    async fn the_registered_phase_decides_which_contract_applies() {
        let engine = engine_with(CONTRACT).await;

        let ext = Wire {
            request: SPOOFED.to_vec(),
            response: vec![
                ("x-auth-attributes", r#"{"roles":["admin"]}"#),
                ("server", "gunicorn"),
            ],
            status: None,
            line: Some(("POST", "/v1/files")),
        }
        .onto(tool_meta("search"), alice());
        let (pre, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
            .await;
        assert_eq!(
            request_headers(&pre)
                .get("x-auth-user-id")
                .map(String::as_str),
            Some("alice")
        );
        assert_eq!(
            response_headers(&pre).get("server").map(String::as_str),
            Some("gunicorn"),
            "a pre-phase hook leaves the response map alone"
        );

        let ext = Wire {
            request: SPOOFED.to_vec(),
            response: vec![
                ("x-auth-attributes", r#"{"roles":["admin"]}"#),
                ("server", "gunicorn"),
            ],
            status: Some(200),
            line: Some(("POST", "/v1/files")),
        }
        .onto(tool_meta("search"), alice());
        let (post, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_POST_INVOKE, message(), ext, None)
            .await;
        assert!(
            !response_headers(&post).contains_key("server"),
            "a post-phase hook applies the response contract"
        );
        assert_eq!(
            request_headers(&post)
                .get("x-auth-user-id")
                .map(String::as_str),
            Some("root"),
            "and leaves the request map alone"
        );
    }

    /// The generic-HTTP pair carries its phases in the same table, so it applies
    /// the two contracts with no name written anywhere in this feature.
    #[tokio::test]
    async fn the_generic_http_pair_applies_both_directions() {
        let engine = engine_with(CONTRACT).await;
        let ext = Wire::request(SPOOFED).onto(http_meta(), alice());
        let (request, _bg) = engine
            .invoke_named::<HttpHook>(HOOK_HTTP_REQUEST, HttpPayload, ext, None)
            .await;
        let headers = request_headers(&request);
        assert_eq!(
            headers.get("x-auth-user-id").map(String::as_str),
            Some("alice")
        );
        assert_eq!(
            headers.get("x-served-by").map(String::as_str),
            Some(r#"["team-ml"]"#),
            "the generic-HTTP entity default applies too"
        );
        assert_eq!(
            headers.get("x-auth-path-scope").map(String::as_str),
            Some(r#"["team-ml"]"#),
            "and the http: route's own contract"
        );

        let ext = Wire::response(&[("x-upstream-node", "b7"), ("etag", "\"abc\"")])
            .onto(http_meta(), alice());
        let (response, _bg) = engine
            .invoke_named::<HttpHook>(HOOK_HTTP_RESPONSE, HttpPayload, ext, None)
            .await;
        let headers = response_headers(&response);
        assert!(!headers.contains_key("x-upstream-node"), "{headers:?}");
        assert_eq!(headers.get("etag").map(String::as_str), Some("\"abc\""));
    }

    /// An HTTP-transported tool call fires two pre-phase hooks. Applying the
    /// contract twice produces what applying it once does.
    #[tokio::test]
    async fn two_pre_phase_hooks_on_one_exchange_produce_one_set_of_headers() {
        let engine = engine_with(CONTRACT).await;
        let once = {
            let ext = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
            let (result, _bg) = engine
                .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
                .await;
            request_headers(&result)
        };
        let twice = {
            let ext = Wire::request(SPOOFED).onto(http_meta(), alice());
            let (first, _bg) = engine
                .invoke_named::<HttpHook>(HOOK_HTTP_REQUEST, HttpPayload, ext, None)
                .await;
            let mut carried = first.modified_extensions.expect("extensions come back");
            carried.meta = Some(Arc::new(MetaExtension {
                entity_type: Some("tool".to_owned()),
                entity_name: Some("search".to_owned()),
                ..Default::default()
            }));
            let (second, _bg) = engine
                .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), carried, None)
                .await;
            request_headers(&second)
        };
        // The HTTP half adds two headers the tool half's scope does not, so
        // compare on what both scopes assert.
        for name in ["x-auth-user-id", "x-auth-tenant-id", "x-auth-attributes"] {
            assert_eq!(
                once.get(name),
                twice.get(name),
                "{name} differs between one application and two"
            );
        }
        assert!(!twice.contains_key("x-auth-projects"));
    }

    /// A missing source under `on_missing: deny` refuses the request, and the
    /// header does not appear.
    #[tokio::test]
    async fn on_missing_deny_denies_and_names_the_header() {
        let engine = engine_with(CONTRACT).await;
        let ext = Wire::request(SPOOFED).onto(tool_meta("search"), tenantless());
        let (result, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
            .await;
        assert!(result.is_denied(), "a missing tenant claim denies");
        let violation = result.violation.as_ref().expect("a violation");
        assert_eq!(violation.code, "auth.assertion_missing");
        assert!(
            violation.reason.contains("x-auth-tenant-id"),
            "{}",
            violation.reason
        );
        assert_eq!(
            violation.details.get("source").and_then(|v| v.as_str()),
            Some("claim.tenant")
        );
        let headers = request_headers(&result);
        assert!(!headers.contains_key("x-auth-tenant-id"));
        assert!(
            !headers.contains_key("x-auth-user-id"),
            "and the client's value under a target name is still gone: {headers:?}"
        );
    }

    /// A pipeline a plugin already denied: removal happens, injection does not,
    /// and `on_missing` is not evaluated.
    #[tokio::test]
    async fn a_denied_pipeline_strips_without_injecting() {
        let engine = engine_with(CONTRACT).await;
        let probe = Arc::new(Probe {
            deny: true,
            ..Default::default()
        });
        annotate(
            &engine,
            "tool",
            "search",
            &[HOOK_CMF_TOOL_PRE_INVOKE],
            &probe,
        );
        let ext = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
        let (result, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
            .await;
        assert!(result.is_denied());
        assert_eq!(
            result.violation.as_ref().map(|v| v.code.as_str()),
            Some("test.denied"),
            "the plugin's denial stands rather than being replaced"
        );
        let headers = request_headers(&result);
        assert!(
            headers.is_empty(),
            "everything the contract names is gone: {headers:?}"
        );
    }

    /// The response direction does not run on a denied pipeline: no upstream
    /// response exists to filter.
    #[tokio::test]
    async fn a_denied_pipeline_does_no_response_filtering() {
        let engine = engine_with(CONTRACT).await;
        let probe = Arc::new(Probe {
            deny: true,
            ..Default::default()
        });
        annotate(
            &engine,
            "tool",
            "search",
            &[HOOK_CMF_TOOL_POST_INVOKE],
            &probe,
        );
        let ext = Wire::response(&[("server", "gunicorn"), ("content-type", "application/json")])
            .onto(tool_meta("search"), alice());
        let (result, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_POST_INVOKE, message(), ext, None)
            .await;
        assert!(result.is_denied());
        let headers = response_headers(&result);
        assert_eq!(
            headers.get("server").map(String::as_str),
            Some("gunicorn"),
            "nothing is filtered: {headers:?}"
        );
    }

    /// With no block declared, the header map comes back byte-identical.
    #[tokio::test]
    async fn no_block_leaves_the_header_map_untouched() {
        let engine =
            engine_with("engine_settings:\n  dispatch: policy\nroutes:\n  - tool: search\n").await;
        let ext = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
        let expected = ext
            .http
            .as_deref()
            .map(|http| http.request_headers.clone())
            .unwrap_or_default();
        let (result, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
            .await;
        assert_eq!(request_headers(&result), expected);
    }
}

// =====================================================================
// The properties an operator is promised
// =====================================================================

mod promises {
    use super::*;

    /// The worked example on the wire. The client's three `x-auth-*` headers are
    /// gone, including the one no entry targets, and the upstream receives the
    /// engine's values.
    #[tokio::test]
    async fn the_upstream_receives_the_engines_values_and_none_of_the_clients() {
        let engine = engine_with(CONTRACT).await;
        let ext = Wire {
            request: [SPOOFED, &[("Authorization", "Bearer eyJ.fake.jwt")]]
                .concat()
                .clone(),
            response: Vec::new(),
            status: None,
            line: Some(("POST", "/v1/files")),
        }
        .onto(tool_meta("files"), alice());
        let (result, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
            .await;
        let headers = request_headers(&result);
        assert_eq!(
            headers.get("x-auth-user-id").map(String::as_str),
            Some("alice")
        );
        assert_eq!(
            headers.get("x-auth-tenant-id").map(String::as_str),
            Some("acme")
        );
        assert_eq!(
            headers.get("x-auth-attributes").map(String::as_str),
            Some(
                r#"{"namespaces":["team-ml"],"projects":["team-prod","team-stage"],"roles":["ml-engineer","viewer"],"teams":["platform"]}"#
            ),
            "structure survives, keys are sorted, and arrays stay arrays"
        );
        assert_eq!(
            headers.get("x-auth-scope").map(String::as_str),
            Some("team-prod,team-stage"),
            "the bundle's header, from a level global did not have to know about"
        );
        assert_eq!(
            headers.get("Authorization").map(String::as_str),
            Some("Bearer eyJ.fake.jwt"),
            "this feature neither forwards nor removes the credential"
        );
        for gone in ["x-auth-projects", "x-user-id", "x-tenant-id"] {
            assert!(!headers.contains_key(gone), "{gone} survived: {headers:?}");
        }
    }

    /// Assert on the whole map rather than on named absences, so a source added
    /// later cannot leak past this test.
    #[tokio::test]
    async fn a_default_config_puts_nothing_of_the_credential_on_the_wire() {
        let engine =
            engine_with("engine_settings:\n  dispatch: policy\nroutes:\n  - tool: search\n").await;
        let mut ext = Wire::request(&[("Authorization", "Bearer eyJ.secret.jwt")])
            .onto(tool_meta("search"), alice());
        ext.raw_credentials = None;
        let (result, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
            .await;
        let headers = request_headers(&result);
        assert_eq!(
            headers.len(),
            1,
            "nothing was added to the one header the client sent: {headers:?}"
        );
        assert!(headers.contains_key("Authorization"));
    }

    /// A route cannot escape an inherited `on_missing: deny` by declaring a
    /// contract of its own; only the flag does that, and the flag still cannot
    /// let a client header through under an asserted name.
    #[tokio::test]
    async fn a_route_escapes_an_inherited_deny_floor_only_with_the_flag() {
        let engine = engine_with(CONTRACT).await;

        let ext = Wire::request(SPOOFED).onto(tool_meta("files"), tenantless());
        let (inherited, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
            .await;
        assert!(
            inherited.is_denied(),
            "a route declaring its own headers still inherits the deny floor"
        );

        let ext = Wire::request(SPOOFED).onto(tool_meta("analytics"), tenantless());
        let (opted_out, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
            .await;
        assert!(!opted_out.is_denied(), "the flag drops the inherited floor");
        let headers = request_headers(&opted_out);
        assert_eq!(
            headers.get("x-auth-user-id").map(String::as_str),
            Some("alice")
        );
        for gone in ["x-auth-projects", "x-user-id", "x-tenant-id"] {
            assert!(
                !headers.contains_key(gone),
                "the flag cannot let {gone} through: {headers:?}"
            );
        }
    }

    /// A plugin holding `write_headers` that writes an entry target is
    /// overwritten rather than merged: the contract is applied after the
    /// executor returns.
    #[tokio::test]
    async fn a_plugin_writing_an_entry_target_is_overwritten() {
        struct Writer {
            cfg: PluginConfig,
        }
        #[async_trait]
        impl Plugin for Writer {
            fn config(&self) -> &PluginConfig {
                &self.cfg
            }
        }
        #[async_trait]
        impl AnyHookHandler for Writer {
            async fn invoke(
                &self,
                payload: &dyn PluginPayload,
                ext: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                let message = payload
                    .as_any()
                    .downcast_ref::<MessagePayload>()
                    .expect("the cmf family carries a message");
                let mut owned = ext.cow_copy();
                let token = owned.http_write_token.take();
                if let (Some(http), Some(token)) = (owned.http.as_mut(), token.as_ref()) {
                    http.write(token)
                        .set_request_header("x-auth-user-id", "written-by-a-plugin");
                }
                owned.http_write_token = token;
                Ok(erase_result(PluginResult::modify(message.clone(), owned)))
            }

            fn hook_type_name(&self) -> &'static str {
                "cmf"
            }
        }

        let engine = engine_with(CONTRACT).await;
        let cfg = probe_config("writer", HOOK_CMF_TOOL_PRE_INVOKE);
        let handler = Arc::new(Writer { cfg: cfg.clone() });
        engine.annotate_route(
            "tool",
            "search",
            None,
            HOOK_CMF_TOOL_PRE_INVOKE,
            handler,
            cfg,
        );
        let ext = Wire::request(SPOOFED).onto(tool_meta("search"), alice());
        let (result, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_PRE_INVOKE, message(), ext, None)
            .await;
        assert_eq!(
            request_headers(&result)
                .get("x-auth-user-id")
                .map(String::as_str),
            Some("alice"),
        );
    }

    /// The response direction: the banner and the cookie go, the floor header
    /// stays, and the upstream's echo of an asserted name does not reach the
    /// client.
    #[tokio::test]
    async fn the_client_receives_the_filtered_response() {
        let engine = engine_with(CONTRACT).await;
        let ext = Wire::response(&[
            ("content-type", "application/json"),
            ("etag", "\"abc123\""),
            ("server", "gunicorn/21.2.0"),
            ("x-debug-query-time", "41ms"),
            ("x-auth-attributes", r#"{"roles":["admin"]}"#),
            ("set-cookie", "backend_session=1"),
        ])
        .onto(tool_meta("search"), alice());
        let (result, _bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_POST_INVOKE, message(), ext, None)
            .await;
        let headers = response_headers(&result);
        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("application/json"),
            "a floor header no strip: entry can remove"
        );
        assert_eq!(headers.get("etag").map(String::as_str), Some("\"abc123\""));
        assert_eq!(
            headers.get("x-served-tenant").map(String::as_str),
            Some("acme")
        );
        for gone in [
            "server",
            "x-debug-query-time",
            "x-auth-attributes",
            "set-cookie",
        ] {
            assert!(
                !headers.contains_key(gone),
                "{gone} reached the client: {headers:?}"
            );
        }
    }

    /// Without the request line no `http:` route matches, so the levels above
    /// govern and the route's own contract does not apply. Nothing errors, which
    /// is why the engine reports it.
    #[tokio::test]
    async fn an_http_route_contract_needs_the_request_line() {
        let engine = engine_with(CONTRACT).await;
        let ext = Wire::request(SPOOFED)
            .without_request_line()
            .onto(http_meta(), alice());
        let (result, _bg) = engine
            .invoke_named::<HttpHook>(HOOK_HTTP_REQUEST, HttpPayload, ext, None)
            .await;
        let headers = request_headers(&result);
        assert_eq!(
            headers.get("x-auth-user-id").map(String::as_str),
            Some("alice")
        );
        assert!(
            !headers.contains_key("x-auth-path-scope"),
            "the route's own header needs the request line: {headers:?}"
        );
        assert_eq!(
            headers.get("x-served-by").map(String::as_str),
            Some(r#"["team-ml"]"#),
            "but the entity default still governs: it covers an entity type rather \
             than a route, which is what the finding says governs instead: {headers:?}"
        );

        let findings = config::parse_config(CONTRACT)
            .map(|cfg| praxis_policy_core::assertions::effective_policy(&cfg))
            .expect("the config loads");
        assert!(
            findings.contains("x-auth-path-scope"),
            "the artifact names it"
        );
    }

    /// The two halves are separate invocations, so a host can supply the request
    /// line on one and not the other. The route's `request:` then pairs with the
    /// global `response:`, a contract nobody wrote.
    #[tokio::test]
    async fn one_half_with_a_request_line_and_one_without_mix_two_contracts() {
        let engine = engine_with(CONTRACT).await;
        let ext = Wire::request(SPOOFED).onto(http_meta(), alice());
        let (request, _bg) = engine
            .invoke_named::<HttpHook>(HOOK_HTTP_REQUEST, HttpPayload, ext, None)
            .await;
        assert!(
            request_headers(&request).contains_key("x-auth-path-scope"),
            "the route's request contract applied on the way in"
        );

        let ext = Wire::response(&[("x-upstream-node", "b7")])
            .without_request_line()
            .onto(http_meta(), alice());
        let (response, _bg) = engine
            .invoke_named::<HttpHook>(HOOK_HTTP_RESPONSE, HttpPayload, ext, None)
            .await;
        assert_eq!(
            response_headers(&response)
                .get("x-upstream-node")
                .map(String::as_str),
            Some("b7"),
            "and the global response contract applied on the way out, which does not \
             strip x-upstream-*"
        );
    }
}

// =====================================================================
// A secret rendered onto the upstream request
// =====================================================================

/// A target behind a static API key, reached without a token delegator.
///
/// The engine renders the header from a value declared in `secrets.values`.
/// No plugin and no PDP is on this path, and the assertion names the declared
/// value rather than a provider and a reference, so what the process can reach
/// stays readable from the document.
mod secret_source {
    use praxis_policy_core::audit::AuditHandler;
    use praxis_policy_core::decision::{DecisionLog, DecisionWarning};
    use praxis_policy_core::effect::EffectRecord;
    use praxis_policy_core::secrets::SecretProviderRegistry;

    use super::*;

    /// A directory holding one secret file, and the config that reads it.
    ///
    /// The file backend is what makes rotation testable without a network:
    /// it rereads on refresh, so rewriting the file is a rotation.
    struct Fixture {
        dir: std::path::PathBuf,
    }

    impl Fixture {
        fn new(contents: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("ppe-assert-secret-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("temp dir");
            let fixture = Self { dir };
            fixture.write(contents);
            fixture
        }

        fn write(&self, contents: &str) {
            std::fs::write(self.dir.join("legacy.key"), contents).expect("write");
        }

        /// A document declaring the secret, plus whatever assertions the test
        /// wants over it.
        fn config(&self, assertions: &str) -> String {
            format!(
                "
engine_settings:
  dispatch: policy
secrets:
  providers:
    local: {{ kind: file, base_dir: {} }}
  values:
    legacy_api_key: {{ provider: local, ref: legacy.key }}
global:
  assertions:
{assertions}
routes:
  - tool: search
",
                self.dir.display()
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// The engine builds the store before it serves, so this is the wiring a
    /// host does. Without it a document declaring secrets fails to initialize.
    async fn engine_reading_secrets(yaml: &str) -> Arc<PolicyEngine> {
        let engine = Arc::new(PolicyEngine::default());
        let parsed = config::parse_config(yaml).expect("the config loads");
        engine.load_config(parsed).expect("the config installs");
        assert!(
            engine.set_secret_providers(SecretProviderRegistry::with_builtin_backends()),
            "the factories install once; a second registration would be ignored and the \
             document's `file` provider would have nothing to build it"
        );
        engine.initialize().await.expect("initialize");
        engine
    }

    const ASSERTS_THE_KEY: &str = "    request:
      headers:
        - name: X-API-Key
          from: secret.legacy_api_key
      strip:
        - x-api-*
";

    #[tokio::test]
    async fn a_secret_is_injected_onto_the_upstream_request() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let engine = engine_reading_secrets(&fixture.config(ASSERTS_THE_KEY)).await;
        let ext = Wire::request(&[("x-api-key", "spoofed"), ("x-api-version", "1")])
            .onto(tool_meta("search"), alice());

        let (result, _bg) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;

        let headers = request_headers(&result);
        assert_eq!(
            headers.get("X-API-Key").map(String::as_str),
            Some("sk-live-abc123"),
            "the trailing newline is the file backend's to trim: {headers:?}"
        );
        assert!(
            !headers.values().any(|v| v == "spoofed"),
            "the client's own value is removed before injection: {headers:?}"
        );
        assert!(
            !headers.contains_key("x-api-version"),
            "and the strip glob still applies: {headers:?}"
        );
    }

    const BEARER_KEY: &str = "    request:
      headers:
        - name: Authorization
          from: secret.legacy_api_key
          present: bearer
          allow_credential_target: true
";

    const PRESENTED_API_KEY: &str = "    request:
      headers:
        - name: x-api-key
          from: secret.legacy_api_key
          present: { api_key: x-api-key }
";

    #[tokio::test]
    async fn a_bearer_presentation_replaces_the_callers_bearer_and_is_redacted() {
        let audited = audited_invocation(BEARER_KEY, &["read_headers"]).await;
        assert_eq!(
            audited.wire.get("Authorization").map(String::as_str),
            Some("Bearer sk-live-abc123"),
        );
        let seen = audited.sink_view.expect("a header view");
        assert_eq!(
            seen.get("Authorization").map(String::as_str),
            Some("<redacted secret.legacy_api_key>"),
            "{seen:?}"
        );
    }

    #[tokio::test]
    async fn a_presented_secret_is_the_only_credential_forwarded() {
        for (assertions, expected) in [
            (PRESENTED_API_KEY, ("x-api-key", "sk-live-abc123")),
            (BEARER_KEY, ("Authorization", "Bearer sk-live-abc123")),
        ] {
            let fixture = Fixture::new("sk-live-abc123\n");
            let engine = engine_reading_secrets(&fixture.config(assertions)).await;
            let ext = Wire::request(&[
                ("authorization", "Bearer caller"),
                ("X-Api-Key", "spoofed"),
                ("accept", "*/*"),
            ])
            .onto(tool_meta("search"), alice());

            let (result, _bg) = engine
                .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
                .await;

            assert_eq!(
                request_headers(&result),
                HashMap::from([
                    (expected.0.to_owned(), expected.1.to_owned()),
                    ("accept".to_owned(), "*/*".to_owned()),
                ])
            );
        }
    }

    #[test]
    fn the_artifact_shows_the_presentation_and_no_value() {
        let fixture = Fixture::new("sk-live-abc123\n");
        for (assertions, expected) in [
            (BEARER_KEY, "present: bearer"),
            (PRESENTED_API_KEY, "present: api_key in x-api-key"),
        ] {
            let parsed =
                config::parse_config(&fixture.config(assertions)).expect("the config loads");
            let artifact = praxis_policy_core::assertions::effective_policy(&parsed);
            assert!(artifact.contains(expected), "{artifact}");
            assert!(!artifact.contains("sk-live-abc123"), "{artifact}");
        }
    }

    /// A consumer that copies the value out at startup would pass every test
    /// with a static secret and silently never rotate. Driving a real refresh
    /// and re-invoking is what tells the two apart.
    #[tokio::test]
    async fn a_rotated_secret_reaches_the_wire_after_a_refresh() {
        let fixture = Fixture::new("first-key\n");
        let engine = engine_reading_secrets(&fixture.config(ASSERTS_THE_KEY)).await;

        let invoke = || {
            let engine = Arc::clone(&engine);
            async move {
                let ext = Wire::request(&[]).onto(tool_meta("search"), alice());
                let (result, _bg) = engine
                    .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
                    .await;
                request_headers(&result)
                    .get("X-API-Key")
                    .cloned()
                    .unwrap_or_default()
            }
        };

        assert_eq!(invoke().await, "first-key");

        fixture.write("second-key\n");
        let report = engine.refresh_secrets().await;
        assert!(report.is_ok(), "{report:?}");
        assert_eq!(report.updated, vec!["legacy_api_key".to_owned()]);

        assert_eq!(
            invoke().await,
            "second-key",
            "the render path reads the store at the point of use, not once at startup"
        );
    }

    #[tokio::test]
    async fn a_presented_secret_rotated_to_an_unsendable_value_denies() {
        let fixture = Fixture::new("sk-live\n");
        let engine = engine_reading_secrets(&fixture.config(BEARER_KEY)).await;
        fixture.write("sk-live\n\n");
        let report = engine.refresh_secrets().await;
        assert!(report.is_ok(), "{report:?}");

        let ext =
            Wire::request(&[("authorization", "Bearer caller")]).onto(tool_meta("search"), alice());
        let (result, _bg) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        let violation = result.violation.as_ref().expect("the request is denied");
        assert_eq!(violation.code, "auth.assertion_missing");
        assert!(!format!("{violation:?}").contains("sk-live"));
        assert!(request_headers(&result).is_empty());
    }

    /// The artifact is what an operator and a security reviewer read to learn
    /// what crosses the boundary. It has to name the secret and never print it.
    #[test]
    fn the_artifact_prints_the_secret_name_and_never_its_value() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let parsed =
            config::parse_config(&fixture.config(ASSERTS_THE_KEY)).expect("the config loads");
        let artifact = praxis_policy_core::assertions::effective_policy(&parsed);

        assert!(
            artifact.contains("secret.legacy_api_key"),
            "the artifact names the declared secret: {artifact}"
        );
        assert!(
            !artifact.contains("sk-live-abc123"),
            "and never its value: {artifact}"
        );
        // The value is not in the parsed config either, so this holds for
        // anything else that renders one. Resolution happens at initialize.
        assert!(
            !format!("{parsed:?}").contains("sk-live-abc123"),
            "a parsed document carries the reference, not the bytes"
        );
        assert!(
            artifact.contains("no plugin capability reads this"),
            "the capability column says no grant reaches it: {artifact}"
        );
    }

    /// The value reaches the header it was asserted onto and nothing else: not
    /// another header, not the extensions the audit path would read, and not
    /// the payload a plugin is handed.
    #[tokio::test]
    async fn the_value_reaches_the_asserted_header_and_nothing_else() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let engine = engine_reading_secrets(&fixture.config(ASSERTS_THE_KEY)).await;
        let probe = Arc::new(Probe::default());
        annotate(
            &engine,
            "tool",
            "search",
            &[HOOK_CMF_TOOL_PRE_INVOKE],
            &probe,
        );
        let ext = Wire::request(&[]).onto(tool_meta("search"), alice());

        let (result, _bg) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;

        let seen = probe
            .seen_request
            .lock()
            .expect("not poisoned")
            .clone()
            .expect("the probe ran");
        assert!(
            !seen.values().any(|v| v.contains("sk-live")),
            "the plugin phase runs before injection and sees the client's headers: {seen:?}"
        );

        let extensions = result
            .modified_extensions
            .as_ref()
            .expect("the pipeline carried extensions");
        let http = extensions.http.as_deref().expect("an http slot");
        assert_eq!(
            http.request_headers
                .iter()
                .filter(|(_, v)| v.contains("sk-live"))
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>(),
            vec!["X-API-Key"],
            "exactly one header carries it"
        );
        assert!(
            !http
                .response_headers
                .values()
                .any(|v| v.contains("sk-live")),
            "and nothing put it on the response"
        );
    }

    /// An entry naming a secret in the response direction is refused at load,
    /// so this never becomes a request-time question.
    #[test]
    fn a_response_entry_naming_a_secret_does_not_load() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let err = config::parse_config(&fixture.config(
            "    response:
      headers:
        - name: X-API-Key
          from: secret.legacy_api_key
",
        ))
        .expect_err("the config must not load")
        .to_string();
        assert!(err.contains("request-direction"), "{err}");
    }

    /// An unknown name is a config error rather than a header that renders
    /// nothing, so a typo fails startup instead of quietly dropping the key.
    #[test]
    fn an_undeclared_secret_name_does_not_load() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let err = config::parse_config(&fixture.config(
            "    request:
      headers:
        - name: X-API-Key
          from: secret.legacy_api_kye
",
        ))
        .expect_err("the config must not load")
        .to_string();
        assert!(err.contains("secret.legacy_api_kye"), "{err}");
        assert!(
            err.contains("legacy_api_key"),
            "names what is declared: {err}"
        );
    }

    // Audit handlers use the same filtered HTTP view as pipeline plugins.

    /// The request header map each of a sink's filtered views carried, one
    /// entry per emit, in call order.
    #[derive(Default)]
    struct SinkRecorder {
        /// The same, for each effect the sink was shown.
        effect_views: Mutex<Vec<Option<HashMap<String, String>>>>,
        views: Mutex<Vec<Option<HashMap<String, String>>>>,
        warnings: Mutex<Vec<Vec<DecisionWarning>>>,
    }

    impl SinkRecorder {
        /// The view from one emit, by call index.
        fn view(&self, nth: usize) -> Option<HashMap<String, String>> {
            let views = self.views.lock().unwrap();
            assert!(
                views.len() > nth,
                "the sink was called {} times, wanted at least {}",
                views.len(),
                nth + 1
            );
            views[nth].clone()
        }

        fn calls(&self) -> usize {
            self.views.lock().unwrap().len()
        }
    }

    struct Sink {
        cfg: PluginConfig,
        rec: Arc<SinkRecorder>,
    }

    #[async_trait]
    impl Plugin for Sink {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }

        fn as_audit_handler(self: Arc<Self>) -> Option<Arc<dyn AuditHandler>> {
            Some(self)
        }
    }

    #[async_trait]
    impl AuditHandler for Sink {
        async fn handle(
            &self,
            _payload: &dyn PluginPayload,
            extensions: &Extensions,
            decisions: &DecisionLog,
        ) {
            self.rec.views.lock().unwrap().push(
                extensions
                    .http
                    .as_deref()
                    .map(|http| http.request_headers.clone()),
            );
            self.rec
                .warnings
                .lock()
                .unwrap()
                .push(decisions.warnings().to_vec());
        }

        async fn on_effect(&self, _effect: &EffectRecord, extensions: &Extensions) {
            self.rec.effect_views.lock().unwrap().push(
                extensions
                    .http
                    .as_deref()
                    .map(|http| http.request_headers.clone()),
            );
        }

        fn name(&self) -> &str {
            "secret-watcher"
        }
    }

    /// A plugin that performs an irreversible effect, so a sink has one to
    /// observe on the same request the contract asserts a secret onto.
    struct Actor {
        cfg: PluginConfig,
    }

    #[async_trait]
    impl Plugin for Actor {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }
    }

    #[async_trait]
    impl AnyHookHandler for Actor {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            ext: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            let effect = EffectRecord::prepared("token_mint", "a test mint", "k1");
            ext.perform_effect(&effect, || async { Ok(()) }).await?;
            Ok(erase_result(PluginResult::<MessagePayload>::allow()))
        }

        fn hook_type_name(&self) -> &'static str {
            "cmf"
        }
    }

    /// The actor declares `read_headers` as well, because an effect view is
    /// filtered from the *acting* plugin's view: without it the sink's view
    /// carries no `http` slot at all and a test over it proves nothing.
    fn attach_actor(engine: &Arc<PolicyEngine>) {
        let cfg = PluginConfig {
            name: "actor".to_owned(),
            kind: "builtin".to_owned(),
            hooks: vec![HOOK_CMF_TOOL_PRE_INVOKE.to_owned()],
            mode: PluginMode::Sequential,
            capabilities: ["read_headers".to_owned()].into_iter().collect(),
            ..Default::default()
        };
        engine.annotate_route(
            "tool",
            "search",
            None,
            HOOK_CMF_TOOL_PRE_INVOKE,
            Arc::new(Actor { cfg: cfg.clone() }),
            cfg,
        );
    }

    /// A sink is collected off the registry, so it has to be registered as a
    /// dispatch target as well. This one allows and records nothing.
    struct SinkPassthrough;

    #[async_trait]
    impl AnyHookHandler for SinkPassthrough {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            _ext: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            Ok(erase_result(PluginResult::<MessagePayload>::allow()))
        }

        fn hook_type_name(&self) -> &'static str {
            "cmf"
        }
    }

    fn attach_sink(
        engine: &Arc<PolicyEngine>,
        capabilities: &[&str],
        hooks: &[&str],
    ) -> Arc<SinkRecorder> {
        let rec = Arc::new(SinkRecorder::default());
        let cfg = PluginConfig {
            name: "secret-watcher".to_owned(),
            kind: "builtin".to_owned(),
            hooks: hooks.iter().map(|h| (*h).to_owned()).collect(),
            mode: PluginMode::Audit,
            capabilities: capabilities.iter().map(|c| (*c).to_owned()).collect(),
            ..Default::default()
        };
        let plugin = Arc::new(Sink {
            cfg: cfg.clone(),
            rec: Arc::clone(&rec),
        });
        engine
            .register_raw::<CmfHook>(plugin, cfg, Arc::new(SinkPassthrough))
            .expect("the sink registers");
        rec
    }

    /// A contract asserting one secret header and one ordinary one, so a test
    /// can tell a targeted redaction from a blanket one.
    const ASSERTS_A_KEY_AND_AN_ID: &str = "    request:
      headers:
        - name: X-API-Key
          from: secret.legacy_api_key
        - name: x-auth-user-id
          from: subject.id
";

    /// What one audited invocation showed the sink, and what it left on the
    /// wire.
    struct Audited {
        sink_view: Option<HashMap<String, String>>,
        warnings: Vec<DecisionWarning>,
        wire: HashMap<String, String>,
    }

    /// Drive one audited invocation and report both sides of it.
    async fn audited_invocation(assertions: &str, capabilities: &[&str]) -> Audited {
        let fixture = Fixture::new("sk-live-abc123\n");
        let engine = engine_reading_secrets(&fixture.config(assertions)).await;
        let rec = attach_sink(&engine, capabilities, &[HOOK_CMF_TOOL_PRE_INVOKE]);
        let probe = Arc::new(Probe::default());
        annotate(
            &engine,
            "tool",
            "search",
            &[HOOK_CMF_TOOL_PRE_INVOKE],
            &probe,
        );
        let ext = Wire::request(&[("content-type", "application/json")])
            .onto(tool_meta("search"), alice());

        let (result, _bg) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;

        assert_eq!(rec.calls(), 1, "the sink was called once");
        Audited {
            sink_view: rec.view(0),
            warnings: rec.warnings.lock().unwrap()[0].clone(),
            wire: request_headers(&result),
        }
    }

    #[tokio::test]
    async fn credential_target_use_reaches_the_audit_decision_record() {
        let audited = audited_invocation(
            "    request:
      headers:
        - name: Authorization
          from: secret.legacy_api_key
          allow_credential_target: true
",
            &["read_headers"],
        )
        .await;

        assert_eq!(audited.warnings.len(), 1, "one credential target use");
        let warning = &audited.warnings[0];
        assert_eq!(warning.code(), "assertion_credential_target_used");
        assert_eq!(
            warning.fields().get("direction").map(String::as_str),
            Some("assertions.request")
        );
        assert_eq!(
            warning.fields().get("header").map(String::as_str),
            Some("Authorization")
        );
        assert_eq!(
            warning.fields().get("source").map(String::as_str),
            Some("secret.legacy_api_key")
        );
        assert!(
            !format!("{:?}", audited.warnings).contains("sk-live-abc123"),
            "audit warnings must not carry the rendered credential"
        );
    }

    #[tokio::test]
    async fn unapplied_credential_target_produces_no_use_warning() {
        let audited = audited_invocation(
            "    request:
      headers:
        - name: Authorization
          from: secret.legacy_api_key
          allow_credential_target: true
        - name: x-required-tenant
          from: claim.absent
          on_missing: deny
",
            &["read_headers"],
        )
        .await;

        assert!(
            audited.warnings.is_empty(),
            "a failed render applies no credential and records no use: {:?}",
            audited.warnings
        );
        assert!(
            !audited
                .wire
                .keys()
                .any(|name| name.eq_ignore_ascii_case("Authorization")),
            "the failed render must not inject a credential: {:?}",
            audited.wire
        );
    }

    /// The acceptance criterion: the value never reaches the audit record. A
    /// sink holding `read_headers` is handed the `http` slot, and by the time
    /// the emit runs the asserted header is in it, so the emit is handed a
    /// slot whose secret-sourced entries carry a marker instead.
    ///
    /// The marker names the declared secret, which is the same split the
    /// effective-policy artifact prints under: a name is not sensitive and a
    /// value is.
    #[tokio::test]
    async fn an_audit_sink_reading_headers_sees_the_name_and_not_the_value() {
        let audited = audited_invocation(ASSERTS_THE_KEY, &["read_headers"]).await;
        let seen = audited
            .sink_view
            .expect("a sink declaring read_headers is handed the http slot");
        assert!(
            !seen.values().any(|v| v.contains("sk-live")),
            "an audit sink must not receive the asserted credential: {seen:?}"
        );
        assert_eq!(
            seen.get("X-API-Key").map(String::as_str),
            Some("<redacted secret.legacy_api_key>"),
            "the record still says which header was asserted, and from what: {seen:?}"
        );
    }

    /// Only the secret-sourced entry is withheld. An asserted identity value
    /// and the client's own headers are what a sink holding `read_headers` is
    /// there to see, and redacting by header name rather than by source would
    /// take them too.
    #[tokio::test]
    async fn redaction_covers_the_secret_entry_and_no_other_header() {
        let audited = audited_invocation(ASSERTS_A_KEY_AND_AN_ID, &["read_headers"]).await;
        let seen = audited.sink_view.expect("the http slot");
        assert_eq!(
            seen.get("X-API-Key").map(String::as_str),
            Some("<redacted secret.legacy_api_key>")
        );
        assert_eq!(
            seen.get("x-auth-user-id").map(String::as_str),
            Some("alice"),
            "an asserted identity value is not a secret: {seen:?}"
        );
        assert_eq!(
            seen.get("content-type").map(String::as_str),
            Some("application/json"),
            "and neither is the client's own header: {seen:?}"
        );
    }

    /// Audit filtering preserves the canonical headers forwarded upstream.
    #[tokio::test]
    async fn the_upstream_still_receives_the_value_after_the_emit() {
        let audited = audited_invocation(ASSERTS_A_KEY_AND_AN_ID, &["read_headers"]).await;
        assert_eq!(
            audited.wire.get("X-API-Key").map(String::as_str),
            Some("sk-live-abc123"),
            "the wire carries the secret, not the marker: {:?}",
            audited.wire
        );
        assert_eq!(
            audited.wire.get("x-auth-user-id").map(String::as_str),
            Some("alice")
        );
    }

    /// The capability filter itself, so a failure above is read as the emit
    /// seeing post-injection extensions rather than as the filter being open.
    #[tokio::test]
    async fn a_sink_declaring_nothing_is_handed_no_header_map() {
        let audited = audited_invocation(ASSERTS_THE_KEY, &[]).await;
        assert!(
            audited.sink_view.is_none(),
            "the http slot is gated on read_headers"
        );
    }

    /// A secret on the request side and an ordinary assertion on the response
    /// side, which is what a response contract can hold: the direction asserts
    /// and strips like the request one, and only `secret.<name>` is refused in
    /// it.
    const ASSERTS_BOTH_DIRECTIONS: &str = "    request:
      headers:
        - name: X-API-Key
          from: secret.legacy_api_key
    response:
      headers:
        - name: x-served-tenant
          from: claim.tenant
";

    /// The response pass carries the same `http` slot, which still holds what
    /// the request pass injected.
    ///
    /// A response contract cannot name a secret, so nothing on that pass
    /// computes a redaction of its own. The request-side entries have to stay
    /// withheld anyway, because `request_headers` travels with the exchange and
    /// the response emit reads the same map.
    #[tokio::test]
    async fn the_response_pass_does_not_show_a_sink_the_request_secret() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let engine = engine_reading_secrets(&fixture.config(ASSERTS_BOTH_DIRECTIONS)).await;
        let rec = attach_sink(
            &engine,
            &["read_headers"],
            &[HOOK_CMF_TOOL_PRE_INVOKE, HOOK_CMF_TOOL_POST_INVOKE],
        );

        let ext = Wire::request(&[]).onto(tool_meta("search"), alice());
        let (first, _bg) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        let carried = first
            .modified_extensions
            .expect("the request pass carried extensions");
        assert_eq!(
            carried
                .http
                .as_deref()
                .and_then(|http| http.request_headers.get("X-API-Key"))
                .map(String::as_str),
            Some("sk-live-abc123"),
            "the request pass injected, so the response pass inherits the value"
        );

        // The way a proxy drives the second half: the same extensions, carried
        // from the request pass to the response one.
        let (_second, _bg2) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_POST_INVOKE, message(), carried, None)
            .await;

        assert_eq!(rec.calls(), 2, "one emit per pass");
        let on_response = rec.view(1).expect("the http slot");
        assert!(
            !on_response.values().any(|v| v.contains("sk-live")),
            "the response emit must withhold it too: {on_response:?}"
        );
    }

    /// Effects on the first request pass see only the client headers.
    #[tokio::test]
    async fn an_effect_view_never_carries_the_secret() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let engine = engine_reading_secrets(&fixture.config(ASSERTS_THE_KEY)).await;
        let rec = attach_sink(&engine, &["read_headers"], &[HOOK_CMF_TOOL_PRE_INVOKE]);
        attach_actor(&engine);
        let ext = Wire::request(&[("x-api-version", "1")]).onto(tool_meta("search"), alice());

        let (result, bg) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        bg.wait_for_background_tasks().await;

        assert_eq!(
            request_headers(&result)
                .get("X-API-Key")
                .map(String::as_str),
            Some("sk-live-abc123"),
            "the contract fired, so there was something to leak"
        );
        let effect_views = rec.effect_views.lock().unwrap().clone();
        assert!(
            !effect_views.is_empty(),
            "the sink observed no effect, so this asserts nothing"
        );
        for view in &effect_views {
            let seen = view.as_ref().expect("the http slot");
            assert_eq!(
                seen.get("x-api-version").map(String::as_str),
                Some("1"),
                "the view carries the client's headers, so an absent secret is \
                 the ordering and not an empty slot: {seen:?}"
            );
            assert!(
                !seen.values().any(|v| v.contains("sk-live")),
                "an effect view must not carry the asserted credential: {seen:?}"
            );
        }
    }

    #[tokio::test]
    async fn response_plugin_must_not_read_request_secret() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let engine = engine_reading_secrets(&fixture.config(ASSERTS_BOTH_DIRECTIONS)).await;
        let probe = Arc::new(Probe::default());
        annotate(
            &engine,
            "tool",
            "search",
            &[HOOK_CMF_TOOL_POST_INVOKE],
            &probe,
        );
        let ext = Wire::request(&[]).onto(tool_meta("search"), alice());
        let (first, _) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        let carried = first.modified_extensions.unwrap();
        let _ = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_POST_INVOKE, message(), carried, None)
            .await;
        let seen = probe
            .seen_request
            .lock()
            .unwrap()
            .clone()
            .expect("response plugin ran");
        assert!(
            !seen.values().any(|v| v.contains("sk-live")),
            "response plugin received secret: {seen:?}"
        );
    }

    #[tokio::test]
    async fn response_effect_must_not_read_request_secret() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let engine = engine_reading_secrets(&fixture.config(ASSERTS_BOTH_DIRECTIONS)).await;
        let rec = attach_sink(&engine, &["read_headers"], &[HOOK_CMF_TOOL_POST_INVOKE]);
        let cfg = PluginConfig {
            name: "actor".to_owned(),
            kind: "builtin".to_owned(),
            hooks: vec![HOOK_CMF_TOOL_POST_INVOKE.to_owned()],
            mode: PluginMode::Sequential,
            capabilities: ["read_headers".to_owned()].into_iter().collect(),
            ..Default::default()
        };
        engine.annotate_route(
            "tool",
            "search",
            None,
            HOOK_CMF_TOOL_POST_INVOKE,
            Arc::new(Actor { cfg: cfg.clone() }),
            cfg,
        );
        let ext = Wire::request(&[]).onto(tool_meta("search"), alice());
        let (first, _) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        let carried = first.modified_extensions.unwrap();
        let (_, bg) = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_POST_INVOKE, message(), carried, None)
            .await;
        bg.wait_for_background_tasks().await;
        let views = rec.effect_views.lock().unwrap();
        assert!(!views.is_empty(), "effect sink ran");
        for view in views.iter() {
            let seen = view.as_ref().expect("read_headers view");
            assert!(
                !seen.values().any(|v| v.contains("sk-live")),
                "response effect sink received secret: {seen:?}"
            );
        }
    }

    #[tokio::test]
    async fn reload_must_not_unredact_inflight_secret() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let engine = engine_reading_secrets(&fixture.config(ASSERTS_BOTH_DIRECTIONS)).await;
        let rec = attach_sink(
            &engine,
            &["read_headers"],
            &[HOOK_CMF_TOOL_PRE_INVOKE, HOOK_CMF_TOOL_POST_INVOKE],
        );
        let ext = Wire::request(&[]).onto(tool_meta("search"), alice());
        let (first, _) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        let carried = first.modified_extensions.unwrap();
        let new_config = fixture.config(ASSERTS_BOTH_DIRECTIONS).replace(
            "          from: secret.legacy_api_key",
            "          from: subject.id",
        );
        engine
            .load_config(config::parse_config(&new_config).unwrap())
            .unwrap();
        let _ = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_POST_INVOKE, message(), carried, None)
            .await;
        assert_eq!(rec.calls(), 2);
        let seen = rec.view(1).expect("response audit view");
        assert!(
            !seen.values().any(|v| v.contains("sk-live")),
            "audit leaked after reload: {seen:?}"
        );
    }

    #[tokio::test]
    async fn normalized_headers_must_stay_redacted() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let engine = engine_reading_secrets(&fixture.config(ASSERTS_BOTH_DIRECTIONS)).await;
        let rec = attach_sink(
            &engine,
            &["read_headers"],
            &[HOOK_CMF_TOOL_PRE_INVOKE, HOOK_CMF_TOOL_POST_INVOKE],
        );
        let ext = Wire::request(&[]).onto(tool_meta("search"), alice());
        let (first, _) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        let mut carried = first.modified_extensions.unwrap();
        let http = Arc::make_mut(carried.http.as_mut().unwrap());
        http.request_headers = http
            .request_headers
            .drain()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();
        http.request_headers
            .insert("X-API-Key".into(), "sk-live-abc123".into());
        let _ = engine
            .invoke_named::<CmfHook>(HOOK_CMF_TOOL_POST_INVOKE, message(), carried, None)
            .await;
        let seen = rec.view(1).expect("response audit view");
        assert_eq!(seen.len(), 2);
        assert!(
            seen.values()
                .all(|v| v == "<redacted secret.legacy_api_key>"),
            "{seen:?}"
        );
    }

    #[tokio::test]
    async fn repeated_pre_hooks_filter_the_previous_injection() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let engine = engine_reading_secrets(&fixture.config(ASSERTS_THE_KEY)).await;
        let probe = Arc::new(Probe::default());
        annotate(
            &engine,
            "tool",
            "search",
            &[HOOK_CMF_TOOL_PRE_INVOKE],
            &probe,
        );
        let (first, _) = engine
            .invoke_named::<CmfHook>(
                HOOK_CMF_TOOL_PRE_INVOKE,
                message(),
                Wire::request(&[]).onto(tool_meta("search"), alice()),
                None,
            )
            .await;
        fixture.write("rotated-key\n");
        assert!(engine.refresh_secrets().await.is_ok());
        let (second, _) = engine
            .invoke_named::<CmfHook>(
                HOOK_CMF_TOOL_PRE_INVOKE,
                message(),
                first.modified_extensions.unwrap(),
                None,
            )
            .await;
        let seen = probe.seen_request.lock().unwrap();
        assert_eq!(
            seen.as_ref().unwrap()["X-API-Key"],
            "<redacted secret.legacy_api_key>"
        );
        assert_eq!(request_headers(&second)["X-API-Key"], "rotated-key");
    }

    #[tokio::test]
    async fn nested_dispatch_keeps_route_secret_provenance() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let mut config: serde_yaml::Value =
            serde_yaml::from_str(&fixture.config(ASSERTS_THE_KEY)).unwrap();
        config["routes"][0]["assertions"] = std::mem::take(&mut config["global"]["assertions"]);
        let engine = engine_reading_secrets(&serde_yaml::to_string(&config).unwrap()).await;
        let rec = attach_sink(&engine, &["read_headers"], &[HOOK_CMF_TOOL_PRE_INVOKE]);
        let (first, _) = engine
            .invoke_named::<CmfHook>(
                HOOK_CMF_TOOL_PRE_INVOKE,
                message(),
                Wire::request(&[]).onto(tool_meta("search"), alice()),
                None,
            )
            .await;
        let (nested, _) = engine
            .invoke_entries::<CmfHook>(&[], message(), first.modified_extensions.unwrap(), None)
            .await;
        assert_eq!(
            rec.view(1).unwrap()["X-API-Key"],
            "<redacted secret.legacy_api_key>"
        );
        assert_eq!(request_headers(&nested)["X-API-Key"], "sk-live-abc123");
    }

    #[tokio::test]
    async fn members_redaction_is_idempotent_and_leaves_other_headers_visible() {
        let fixture = Fixture::new("sk-live-abc123\n");
        let assertions = "    request:\n      headers:\n        - name: x-context\n          members:\n            key: secret.legacy_api_key\n            user: subject.id\n";
        let engine = engine_reading_secrets(&fixture.config(assertions)).await;
        let (result, _) = engine
            .invoke_named::<CmfHook>(
                HOOK_CMF_TOOL_PRE_INVOKE,
                message(),
                Wire::request(&[("X-API-Key", "client-owned")]).onto(tool_meta("search"), alice()),
                None,
            )
            .await;
        let canonical = result.modified_extensions.unwrap();
        let caps = ["read_headers".to_owned()].into_iter().collect();
        let once = praxis_policy_core::extensions::filter_extensions(&canonical, &caps);
        let twice = praxis_policy_core::extensions::filter_extensions(&once, &caps);
        assert_eq!(
            once.http.as_ref().unwrap().request_headers,
            twice.http.as_ref().unwrap().request_headers
        );
        assert_eq!(
            twice.http.as_ref().unwrap().get_request_header("x-context"),
            Some("<redacted secret.legacy_api_key>")
        );
        assert_eq!(
            twice.http.as_ref().unwrap().get_request_header("x-api-key"),
            Some("client-owned")
        );
        assert!(
            canonical
                .http
                .as_ref()
                .unwrap()
                .get_request_header("x-context")
                .unwrap()
                .contains("sk-live")
        );
    }
}

// =====================================================================
// The routed provider credential
// =====================================================================

mod routed_credential {
    use praxis_policy_core::assertions::{Direction, ResolvedCredential, effective_policy};
    use std::time::Duration;

    use praxis_policy_core::assertions::CredentialReference;
    use praxis_policy_core::config::{MatchedRoute, resolve_assertions_for_route};
    use praxis_policy_core::context::PluginContextTable;
    use praxis_policy_core::credential_plan::{
        BoundPresentation, CREDENTIAL_BIND_UNAVAILABLE_CODE, CREDENTIAL_BOUND,
        CREDENTIAL_DECISION_MISSING_CODE, CREDENTIAL_DESTINATION_NOT_ALLOWED_CODE,
        CREDENTIAL_NOT_REQUIRED, CREDENTIAL_REFERENCE_AMBIGUOUS_CODE,
        CREDENTIAL_REFERENCE_NOT_ALLOWED_CODE, CREDENTIAL_REFERENCE_UNDECLARED_CODE,
        CREDENTIAL_SECRET_UNAVAILABLE_CODE, CREDENTIAL_STRATEGY_MISMATCH_CODE, CredentialBindHook,
        CredentialBindRequest, CredentialBindResult, CredentialPlan, CredentialSelector,
        CredentialStrategy, HOOK_CREDENTIAL_BIND,
    };
    use praxis_policy_core::extensions::{
        CAP_FRAMEWORK_NARROW_CREDENTIALS, CAP_WRITE_CANDIDATE_CONSTRAINT,
        CredentialConstraintExtension,
    };
    use praxis_policy_core::factory::{PluginFactory, PluginInstance};
    use praxis_policy_core::hooks::{HookHandler, TypedHandlerAdapter};
    use praxis_policy_core::secrets::{SecretProviderRegistry, SecretsConfig};

    use super::*;

    const OPENAI: &str = "sk-openai-live";
    const OPENAI_PREMIUM: &str = "sk-openai-premium";
    const ANTHROPIC: &str = "sk-ant-live";
    const BEDROCK_KEY_ID: &str = "AKIDBEDROCKLIVE";
    const BEDROCK_SECRET: &str = "bedrock-secret-access-key";
    const BEDROCK_TOKEN: &str = "bedrock-session-token";

    const BEDROCK_ROW: &str = "{ ref: { kubernetes_secret: { name: bedrock-provider, namespace: grid-demo, key: secret-access-key } }, secret: bedrock_secret_key, clusters: [bedrock], present: { sigv4: { access_key_id: bedrock_key_id, session_token: bedrock_session_token, region: us-east-1, service: bedrock, host: bedrock-runtime.us-east-1.amazonaws.com } } }";

    const OPENAI_ROW: &str = "{ ref: { kubernetes_secret: { name: openai-provider, namespace: grid-demo, key: token } }, secret: openai_provider, clusters: [openai], present: bearer }";
    const PREMIUM_ROW: &str = "{ ref: { kubernetes_secret: { name: openai-provider, namespace: grid-demo, key: token } }, secret: openai_premium, clusters: [openai], present: bearer }";
    const ANTHROPIC_ROW: &str = "{ ref: { kubernetes_secret: { name: anthropic-provider, namespace: grid-demo, key: api-key } }, secret: anthropic_provider, clusters: [anthropic], present: { api_key: x-api-key } }";

    /// Provider secrets laid out as mounted Kubernetes Secrets.
    struct Mounts {
        dir: std::path::PathBuf,
    }

    impl Mounts {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("ppe-routed-cred-{}", uuid::Uuid::new_v4()));
            let mounts = Self { dir };
            mounts.write("openai-provider/token", OPENAI);
            mounts.write("premium/openai-provider/token", OPENAI_PREMIUM);
            mounts.write("anthropic-provider/api-key", ANTHROPIC);
            mounts.write("bedrock-provider/access-key-id", BEDROCK_KEY_ID);
            mounts.write("bedrock-provider/secret-access-key", BEDROCK_SECRET);
            mounts.write("bedrock-provider/session-token", BEDROCK_TOKEN);
            mounts
        }

        fn write(&self, reference: &str, contents: &str) {
            let path = self.dir.join(reference);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("secret dir");
            std::fs::write(path, contents).expect("write");
        }

        fn secrets(&self) -> String {
            format!(
                "  providers:
    mounts: {{ kind: file, base_dir: {} }}
  values:
    openai_provider: {{ provider: mounts, ref: openai-provider/token }}
    openai_premium: {{ provider: mounts, ref: premium/openai-provider/token }}
    anthropic_provider: {{ provider: mounts, ref: anthropic-provider/api-key }}
    bedrock_key_id: {{ provider: mounts, ref: bedrock-provider/access-key-id }}
    bedrock_secret_key: {{ provider: mounts, ref: bedrock-provider/secret-access-key }}
    bedrock_session_token: {{ provider: mounts, ref: bedrock-provider/session-token }}
",
                self.dir.display()
            )
        }

        /// A document over these mounts, from a global credential block and
        /// whatever follows it.
        fn document(&self, global: &str, rest: &str) -> String {
            format!(
                "
engine_settings: {{ dispatch: policy }}
secrets:
{}global:
  assertions:
    request:
      credential: {global}
{rest}",
                self.secrets()
            )
        }
    }

    impl Drop for Mounts {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn table(rows: &[&str]) -> String {
        format!("{{ mapping: [{}] }}", rows.join(", "))
    }

    fn route(tool: &str, credential: &str) -> String {
        format!(
            "  - {{ tool: {tool}, assertions: {{ request: {{ credential: {credential} }} }} }}\n"
        )
    }

    fn refused(yaml: &str) -> String {
        config::parse_config(yaml)
            .expect_err("the config must not load")
            .to_string()
    }

    fn resolved(yaml: &str, tool: &str) -> Option<ResolvedCredential> {
        let config = config::parse_config(yaml).expect("the config loads");
        let matched: MatchedRoute<'_> =
            config::resolve_route(&config, config::RouteQuery::named("tool", tool))
                .expect("the route matches");
        resolve_assertions_for_route(&config, Some(&matched), None, Direction::Request)
            .and_then(|contract| contract.credential)
    }

    fn selectable(yaml: &str, tool: &str) -> Vec<String> {
        resolved(yaml, tool)
            .expect("the route opted in")
            .selectable()
            .map(|row| row.secret.clone())
            .collect()
    }

    async fn engine_over(yaml: &str) -> Arc<PolicyEngine> {
        let engine = Arc::new(PolicyEngine::default());
        engine
            .load_config(config::parse_config(yaml).expect("the config loads"))
            .expect("the config installs");
        assert!(
            engine.set_secret_providers(SecretProviderRegistry::with_builtin_backends()),
            "no providers are installed yet"
        );
        engine.initialize().await.expect("initialize");
        engine
    }

    #[test]
    fn a_route_narrows_the_table_to_what_it_allows() {
        let mounts = Mounts::new();
        let yaml = mounts.document(
            &table(&[OPENAI_ROW, ANTHROPIC_ROW]),
            &format!(
                "routes:\n{}{}",
                route("chat", "{ allow: [openai_provider, anthropic_provider] }"),
                route("claude", "{ allow: [anthropic_provider] }"),
            ),
        );
        assert_eq!(
            selectable(&yaml, "chat"),
            ["openai_provider", "anthropic_provider"]
        );
        assert_eq!(selectable(&yaml, "claude"), ["anthropic_provider"]);
    }

    #[tokio::test]
    async fn a_route_that_did_not_opt_in_strips_nothing() {
        let mounts = Mounts::new();
        let yaml = mounts.document(
            &table(&[OPENAI_ROW, ANTHROPIC_ROW]),
            "routes:\n  - tool: models\n",
        );
        assert!(resolved(&yaml, "models").is_none());

        let engine = engine_over(&yaml).await;
        let sent = [("authorization", "Bearer caller"), ("x-api-key", "caller")];
        let ext = Wire::request(&sent).onto(tool_meta("models"), alice());
        let (result, _bg) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        assert_eq!(request_headers(&result).len(), sent.len());
    }

    #[tokio::test]
    async fn an_opted_in_route_always_strips_both_caller_credentials() {
        let mounts = Mounts::new();
        for (rows, allowed) in [
            (&[OPENAI_ROW, ANTHROPIC_ROW][..], "openai_provider"),
            (&[OPENAI_ROW][..], "openai_provider"),
            (&[ANTHROPIC_ROW][..], "anthropic_provider"),
        ] {
            let yaml = mounts.document(
                &table(rows),
                &format!(
                    "routes:\n{}",
                    route(
                        "chat",
                        &format!("{{ allow: [{allowed}], strip: [Api-Key] }}")
                    )
                ),
            );
            let engine = engine_over(&yaml).await;
            let ext = Wire::request(&[
                ("Authorization", "Bearer caller"),
                ("x-api-key", "caller"),
                ("api-key", "caller"),
                ("accept", "*/*"),
            ])
            .onto(tool_meta("chat"), alice());
            let (result, _bg) = engine
                .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
                .await;
            assert!(result.continue_processing);
            assert_eq!(
                request_headers(&result),
                HashMap::from([("accept".to_owned(), "*/*".to_owned())])
            );
        }
    }

    #[test]
    fn a_malformed_row_is_refused_naming_its_level_and_position() {
        let mounts = Mounts::new();
        let reference = "ref: { kubernetes_secret: { name: openai-provider, namespace: grid-demo, key: token } }";
        for (row, expected) in [
            (
                format!("{{ {reference}, secret: openai_provider, present: bearer }}"),
                "`clusters:`",
            ),
            (
                format!("{{ {reference}, secret: openai_provider, clusters: [], present: bearer }}"),
                "clusters is empty",
            ),
            (
                format!("{{ {reference}, secret: openai_provider, clusters: [a, a], present: bearer }}"),
                "twice",
            ),
            (
                format!("{{ {reference}, secret: openai_provider, clusters: [a] }}"),
                "`present:`",
            ),
            (
                format!("{{ {reference}, secret: openai_provider, clusters: [a], present: {{ api_key: connection }} }}"),
                "connection",
            ),
            (
                format!("{{ {reference}, secret: openai_provider, clusters: [a], present: {{ api_key: 'x-*' }} }}"),
                "one exact name",
            ),
            (
                "{ ref: { kubernetes_secret: { name: OpenAI, namespace: grid-demo, key: token } }, secret: openai_provider, clusters: [a], present: bearer }".to_owned(),
                "`name`",
            ),
            (
                "{ ref: { kubernetes_secret: { name: a, key: token } }, secret: openai_provider, clusters: [a], present: bearer }".to_owned(),
                "`namespace:`",
            ),
        ] {
            let error = refused(&mounts.document(&table(&[&row]), ""));
            assert!(
                error.contains(expected) && error.contains("mapping[0]"),
                "{row}: {error}"
            );
        }
        let error = refused(&mounts.document(
            &table(&[&format!(
                "{{ {reference}, secret: undeclared, clusters: [a], present: bearer }}"
            )]),
            "",
        ));
        assert!(
            error.contains("global")
                && error.contains("mapping[0]")
                && error.contains("undeclared"),
            "{error}"
        );
    }

    #[test]
    fn rows_may_share_a_reference_but_not_a_secret_or_a_mixed_presentation() {
        let mounts = Mounts::new();
        let yaml = mounts.document(
            &table(&[OPENAI_ROW, PREMIUM_ROW]),
            &format!(
                "routes:\n{}",
                route("chat", "{ allow: [openai_provider, openai_premium] }")
            ),
        );
        assert_eq!(
            selectable(&yaml, "chat"),
            ["openai_provider", "openai_premium"]
        );
        let artifact = effective_policy(&config::parse_config(&yaml).expect("loads"));
        let route = artifact
            .split("tool:chat")
            .last()
            .expect("the route's scope");
        let reference = route
            .find("kubernetes_secret grid-demo/openai-provider/token")
            .expect("the reference is listed");
        for secret in ["secret.openai_provider", "secret.openai_premium"] {
            assert!(
                route.find(secret).is_some_and(|at| at > reference),
                "{secret} is listed under the reference: {artifact}"
            );
        }
        assert_eq!(route.matches("kubernetes_secret grid-demo").count(), 1);

        let same_secret = PREMIUM_ROW.replace("openai_premium", "openai_provider");
        let error = refused(&mounts.document(&table(&[OPENAI_ROW, &same_secret]), ""));
        assert!(error.contains("already maps"), "{error}");

        let mixed = PREMIUM_ROW.replace("present: bearer", "present: api_key");
        let error = refused(&mounts.document(&table(&[OPENAI_ROW, &mixed]), ""));
        assert!(error.contains("share a presentation"), "{error}");
    }

    #[test]
    fn every_widening_path_is_a_load_error() {
        let mounts = Mounts::new();
        let both = table(&[OPENAI_ROW, ANTHROPIC_ROW]);
        let group = "groups:\n  ai: { assertions: { request: { credential: { allow: [anthropic_provider] } } } }\n";
        let in_group = |credential: &str| {
            format!(
                "{group}routes:\n  - {{ tool: chat, groups: ai, assertions: {{ request: {{ credential: {credential} }} }} }}\n"
            )
        };
        for (rest, expected) in [
            (
                format!("routes:\n{}", route("chat", "{ allow: [openai_premium] }")),
                "outside the set",
            ),
            (in_group("{ allow: [openai_provider] }"), "outside the set"),
            (
                in_group("{ allow: [anthropic_provider], allow_uncredentialed: true }"),
                "only turn it off",
            ),
            (
                format!("routes:\n{}", route("chat", &table(&[PREMIUM_ROW]))),
                "one level owns",
            ),
            (
                format!(
                    "routes:\n{}",
                    route("chat", "{ allow_uncredentialed: true }")
                ),
                "`allow:`",
            ),
        ] {
            let error = refused(&mounts.document(&both, &rest));
            assert!(
                error.contains(expected) && error.contains("chat"),
                "{rest}: {error}"
            );
        }

        let error = refused(&mounts.document(
            &format!("{{ mapping: [{OPENAI_ROW}], allow: [openai_provider] }}"),
            "",
        ));
        assert!(error.contains("every route it reaches"), "{error}");

        let error = refused(&mounts.document(
            &both,
            &format!(
                "routes:\n{}",
                route(
                    "chat",
                    "{ allow: [openai_provider], replace_inherited: true }"
                )
            ),
        ));
        assert!(error.contains("`replace_inherited`"), "{error}");

        let error = refused(&mounts.document(
            "{ strip: [x-old] }",
            &format!("routes:\n{}", route("chat", "{ allow: [openai_provider] }")),
        ));
        assert!(error.contains("no level above it"), "{error}");
    }

    #[test]
    fn replacing_inherited_headers_leaves_the_credential_in_force() {
        let mounts = Mounts::new();
        let yaml = mounts.document(
            &table(&[OPENAI_ROW]),
            "routes:
  - tool: chat
    assertions:
      request: { replace_inherited: true, credential: { allow: [openai_provider] } }
",
        );
        assert_eq!(selectable(&yaml, "chat"), ["openai_provider"]);
    }

    #[test]
    fn a_bundle_and_a_route_both_narrow() {
        let mounts = Mounts::new();
        let yaml = mounts.document(
            &table(&[OPENAI_ROW, PREMIUM_ROW, ANTHROPIC_ROW]),
            "groups:
  a: { assertions: { request: { credential: { allow: [openai_provider, openai_premium], allow_uncredentialed: true } } } }
  b: { assertions: { request: { credential: { allow: [openai_premium, anthropic_provider] } } } }
routes:
  - { tool: one, groups: a, assertions: { request: { credential: { allow: [openai_provider] } } } }
  - { tool: two, groups: [a, b] }
  - { tool: off, groups: a, assertions: { request: { credential: { allow: [openai_provider], allow_uncredentialed: false } } } }
",
        );
        assert_eq!(selectable(&yaml, "one"), ["openai_provider"]);
        assert_eq!(selectable(&yaml, "two"), ["openai_premium"]);
        for (tool, keyless) in [("one", true), ("two", false), ("off", false)] {
            assert_eq!(
                resolved(&yaml, tool)
                    .expect("opted in")
                    .allow_uncredentialed(),
                keyless,
                "{tool}"
            );
        }
    }

    #[test]
    fn a_credential_strip_names_exact_removable_headers() {
        let mounts = Mounts::new();
        for (name, expected) in [
            ("x-*", "pattern"),
            ("host", "floor"),
            ("bad name", "field name"),
        ] {
            let error = refused(&mounts.document(
                &format!("{{ mapping: [{OPENAI_ROW}], strip: ['{name}'] }}"),
                "",
            ));
            assert!(error.contains(expected), "{name}: {error}");
        }
    }

    #[test]
    fn a_response_contract_accepts_no_credential() {
        let error = refused(
            "global:\n  assertions:\n    response:\n      credential: { strip: [x-api-key] }\n",
        );
        assert!(error.contains("never to the client"), "{error}");
    }

    #[test]
    fn the_artifact_shows_the_table_and_each_narrowed_set_without_bytes() {
        let mounts = Mounts::new();
        let yaml = mounts.document(
            &table(&[OPENAI_ROW, ANTHROPIC_ROW]),
            &format!(
                "routes:\n{}",
                route(
                    "claude",
                    "{ allow: [anthropic_provider], allow_uncredentialed: true }"
                )
            ),
        );
        let artifact = effective_policy(&config::parse_config(&yaml).expect("loads"));
        let (tables, scopes) = artifact
            .split_once("Effective contract per scope")
            .expect("both sections");
        assert!(tables.contains("secret.openai_provider present: bearer clusters: openai"));
        assert!(tables.contains("secret.anthropic_provider present: api_key in x-api-key"));
        assert!(scopes.contains("secret.anthropic_provider"), "{scopes}");
        assert!(!scopes.contains("secret.openai_provider"), "{scopes}");
        assert!(scopes.contains("requiring no credential may proceed"));
        for bytes in [OPENAI, ANTHROPIC, OPENAI_PREMIUM] {
            assert!(!artifact.contains(bytes), "{artifact}");
        }
    }

    #[tokio::test]
    async fn a_reload_dropping_a_mapped_secret_is_refused() {
        let mounts = Mounts::new();
        let engine = engine_over(&mounts.document(
            &table(&[OPENAI_ROW, ANTHROPIC_ROW]),
            &format!("routes:\n{}", route("chat", "{ allow: [openai_provider] }")),
        ))
        .await;
        let mut secrets: SecretsConfig =
            serde_yaml::from_str(&mounts.secrets()).expect("the block parses");
        secrets.values.remove("anthropic_provider");

        let error = engine
            .reload_secrets(secrets)
            .await
            .expect_err("a table row would name nothing")
            .to_string();
        assert!(error.contains("anthropic_provider"), "{error}");

        let ext =
            Wire::request(&[("authorization", "Bearer caller")]).onto(tool_meta("chat"), alice());
        let (result, _bg) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        assert!(
            result.continue_processing && request_headers(&result).is_empty(),
            "the old policy keeps serving"
        );
    }

    /// A plugin that returns whatever credential set it was built with.
    struct Meddler {
        cfg: PluginConfig,
        replacement: Option<CredentialConstraintExtension>,
    }

    #[async_trait]
    impl Plugin for Meddler {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }
    }

    #[async_trait]
    impl AnyHookHandler for Meddler {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            let mut owned = extensions.cow_copy();
            owned.credential_constraint = self.replacement.clone();
            Ok(erase_result(
                PluginResult::<MessagePayload>::modify_extensions(owned),
            ))
        }

        fn hook_type_name(&self) -> &'static str {
            "cmf"
        }
    }

    #[tokio::test]
    async fn no_configured_plugin_can_change_the_credential_set() {
        let narrowed = CredentialConstraintExtension::new(["openai_premium"]);
        for (standing, replacement) in [
            (Some(narrowed.clone()), None),
            (
                Some(narrowed.clone()),
                Some(CredentialConstraintExtension::new(["openai_provider"])),
            ),
            (
                None,
                Some(CredentialConstraintExtension::new(["openai_provider"])),
            ),
        ] {
            let engine = Arc::new(PolicyEngine::default());
            let mut cfg = probe_config("meddler", HOOK_CMF_TOOL_PRE_INVOKE);
            cfg.capabilities = [
                CAP_WRITE_CANDIDATE_CONSTRAINT,
                CAP_FRAMEWORK_NARROW_CREDENTIALS,
            ]
            .map(str::to_owned)
            .into();
            let meddler = Arc::new(Meddler {
                cfg: cfg.clone(),
                replacement,
            });
            let plugin: Arc<dyn Plugin> = meddler.clone();
            engine
                .register_raw::<CmfHook>(plugin, cfg, meddler)
                .expect("registers");
            engine.initialize().await.expect("initialize");
            let mut ext = tool_meta("chat");
            ext.credential_constraint = standing.clone().map(Arc::new);

            let (result, _bg) = engine
                .invoke_entries::<CmfHook>(
                    &engine
                        .find_plugin_entries("meddler")
                        .into_iter()
                        .map(|(_, entry)| entry)
                        .collect::<Vec<_>>(),
                    message(),
                    ext,
                    None,
                )
                .await;
            let after = result.modified_extensions.expect("extensions");
            assert_eq!(after.credential_constraint.as_deref(), standing.as_ref());
        }
    }

    #[tokio::test]
    async fn the_policy_handler_can_only_narrow_a_standing_credential_set() {
        let standing = CredentialConstraintExtension::new(["openai_provider", "openai_premium"]);
        for (returned, expected) in [
            (None, standing.clone()),
            (
                Some(CredentialConstraintExtension::new([
                    "openai_premium",
                    "anthropic_provider",
                ])),
                CredentialConstraintExtension::new(["openai_premium"]),
            ),
        ] {
            let engine = engine_with("routes: [{ tool: chat }]").await;
            let mut cfg = probe_config("handler", HOOK_CMF_TOOL_PRE_INVOKE);
            cfg.capabilities = [CAP_FRAMEWORK_NARROW_CREDENTIALS.to_owned()].into();
            engine.annotate_route(
                "tool",
                "chat",
                None,
                HOOK_CMF_TOOL_PRE_INVOKE,
                Arc::new(Meddler {
                    cfg: cfg.clone(),
                    replacement: returned,
                }),
                cfg,
            );
            let mut ext = tool_meta("chat");
            ext.credential_constraint = Some(Arc::new(standing.clone()));
            let (result, _bg) = engine
                .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
                .await;
            let after = result.modified_extensions.expect("extensions");
            assert_eq!(after.credential_constraint.as_deref(), Some(&expected));
        }
    }

    // -----------------------------------------------------------------
    // Binding
    // -----------------------------------------------------------------

    const ALLOW_BOTH: &str = "{ allow: [openai_provider, anthropic_provider] }";

    fn openai() -> CredentialReference {
        CredentialReference::kubernetes_secret("openai-provider", "grid-demo", "token")
            .expect("a reference")
    }

    fn anthropic() -> CredentialReference {
        CredentialReference::kubernetes_secret("anthropic-provider", "grid-demo", "api-key")
            .expect("a reference")
    }

    fn to_openai() -> CredentialSelector {
        CredentialSelector::credential(openai(), CredentialStrategy::Bearer, "openai")
    }

    fn to_anthropic() -> CredentialSelector {
        CredentialSelector::credential(anthropic(), CredentialStrategy::ApiKey, "anthropic")
    }

    #[cfg(not(feature = "fips"))]
    fn to_bedrock(strategy: CredentialStrategy) -> CredentialSelector {
        let reference = CredentialReference::kubernetes_secret(
            "bedrock-provider",
            "grid-demo",
            "secret-access-key",
        )
        .expect("a reference");
        CredentialSelector::credential(reference, strategy, "bedrock")
    }

    /// Sign a Converse call and return the headers to set.
    #[cfg(not(feature = "fips"))]
    fn signed_headers(
        signer: &praxis_policy_core::sigv4::RequestSigner,
    ) -> HashMap<String, String> {
        use praxis_policy_core::sigv4::{SignablePayload, SignableRequest};

        signer
            .sign(&SignableRequest {
                method: "POST",
                path_and_query: "/model/anthropic.claude-sonnet-4/converse",
                headers: vec![("content-type", "application/json")],
                payload: SignablePayload::Bytes(br#"{"messages":[]}"#),
            })
            .expect("signs")
            .iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect()
    }

    /// Decide a request to `tool` whose policy allowed `narrowed`.
    async fn decide(
        engine: &PolicyEngine,
        tool: &str,
        narrowed: Option<&[&str]>,
    ) -> PipelineResult {
        let mut ext =
            Wire::request(&[("authorization", "Bearer caller")]).onto(tool_meta(tool), alice());
        ext.credential_constraint = narrowed
            .map(|names| Arc::new(CredentialConstraintExtension::new(names.iter().copied())));
        let (result, _bg) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        result
    }

    async fn plan(engine: &PolicyEngine) -> CredentialPlan {
        decide(engine, "chat", None)
            .await
            .credential_plan
            .expect("the route opted in")
    }

    async fn bind(engine: &PolicyEngine, selector: CredentialSelector) -> CredentialBindResult {
        engine
            .bind_credential(plan(engine).await, selector, None)
            .await
    }

    #[track_caller]
    fn assert_bound(bound: &CredentialBindResult, name: &str, value: &str) {
        let binding = bound.outcome.as_ref().expect("the credential binds");
        let BoundPresentation::Header(set, written) = binding.presentation() else {
            panic!("a header to set: {binding:?}");
        };
        assert_eq!(
            (set.as_str(), written.as_str()),
            (name, value),
            "the header to set"
        );
        for caller in ["authorization", "x-api-key"] {
            assert!(
                binding.removals().contains(caller),
                "{caller}: {:?}",
                binding.removals()
            );
        }
        assert_eq!(bound.audit.outcome, CREDENTIAL_BOUND, "the audit outcome");
    }

    /// Check a denial is the coded one, and that its client-visible half names
    /// nothing.
    #[track_caller]
    fn assert_refused(bound: &CredentialBindResult, code: &str, status: i64) {
        let violation = bound.outcome.as_ref().expect_err("the bind is refused");
        assert_eq!(violation.code, code, "the denial's code");
        assert_eq!(bound.audit.outcome, code, "the audit outcome");
        assert_eq!(violation.proto_error_code, None, "{code}");
        assert_eq!(
            violation.details,
            HashMap::from([("http.status".to_owned(), serde_json::json!(status))]),
            "{code}"
        );
        let shown = serde_json::to_string(violation).expect("serializes");
        for hidden in ["openai", "anthropic", "grid-demo"] {
            assert!(!shown.contains(hidden), "{code} names {hidden}: {shown}");
        }
        assert_no_bytes(bound);
    }

    #[track_caller]
    fn assert_no_bytes(bound: &CredentialBindResult) {
        let audit = serde_json::to_string(&bound.audit).expect("serializes");
        for shown in [audit, format!("{bound:?}")] {
            for bytes in [
                OPENAI,
                OPENAI_PREMIUM,
                ANTHROPIC,
                BEDROCK_KEY_ID,
                BEDROCK_SECRET,
                BEDROCK_TOKEN,
            ] {
                assert!(!shown.contains(bytes), "{shown}");
            }
        }
    }

    #[tokio::test]
    async fn each_candidate_binds_its_own_credential_and_presentation() {
        let mounts = Mounts::new();
        let engine = engine_over(&mounts.document(
            &table(&[OPENAI_ROW, ANTHROPIC_ROW]),
            &format!("routes:\n{}", route("chat", ALLOW_BOTH)),
        ))
        .await;

        let bound = bind(&engine, to_openai()).await;
        assert_bound(&bound, "authorization", &format!("Bearer {OPENAI}"));
        assert_no_bytes(&bound);
        let audit = &bound.audit;
        assert_eq!(audit.secret.as_deref(), Some("openai_provider"));
        assert_eq!(audit.provider_kind.as_deref(), Some("file"));
        assert_eq!(audit.provider_ref.as_deref(), Some("openai-provider/token"));
        assert_eq!(
            audit.reference.as_deref(),
            Some("kubernetes_secret grid-demo/openai-provider/token")
        );

        let bound = bind(&engine, to_anthropic()).await;
        assert_bound(&bound, "x-api-key", ANTHROPIC);
    }

    #[tokio::test]
    async fn every_mapping_failure_denies_with_its_code() {
        let mounts = Mounts::new();
        let engine = engine_over(&mounts.document(
            &table(&[OPENAI_ROW, PREMIUM_ROW, ANTHROPIC_ROW]),
            &format!(
                "routes:\n{}{}{}",
                route("chat", "{ allow: [openai_provider, anthropic_provider] }"),
                route("openai", "{ allow: [openai_provider] }"),
                route("both", "{ allow: [openai_provider, openai_premium] }"),
            ),
        ))
        .await;
        let unknown = CredentialReference::kubernetes_secret("other", "grid-demo", "token")
            .expect("a reference");
        for (tool, selector, code, status) in [
            (
                "chat",
                CredentialSelector::credential(unknown, CredentialStrategy::Bearer, "openai"),
                CREDENTIAL_REFERENCE_UNDECLARED_CODE,
                503,
            ),
            (
                "openai",
                to_anthropic(),
                CREDENTIAL_REFERENCE_NOT_ALLOWED_CODE,
                403,
            ),
            (
                "both",
                to_openai(),
                CREDENTIAL_REFERENCE_AMBIGUOUS_CODE,
                503,
            ),
            (
                "chat",
                CredentialSelector::credential(openai(), CredentialStrategy::ApiKey, "openai"),
                CREDENTIAL_STRATEGY_MISMATCH_CODE,
                503,
            ),
            (
                "chat",
                CredentialSelector::credential(openai(), CredentialStrategy::Bearer, "anthropic"),
                CREDENTIAL_DESTINATION_NOT_ALLOWED_CODE,
                503,
            ),
            (
                "chat",
                CredentialSelector::NoDecision,
                CREDENTIAL_DECISION_MISSING_CODE,
                503,
            ),
            (
                "chat",
                CredentialSelector::NotRequired,
                CREDENTIAL_DECISION_MISSING_CODE,
                503,
            ),
        ] {
            let plan = decide(&engine, tool, None).await.credential_plan;
            let bound = engine
                .bind_credential(plan.expect("opted in"), selector, None)
                .await;
            assert_refused(&bound, code, status);
        }
    }

    #[tokio::test]
    async fn policy_narrowing_selects_among_rows_sharing_a_reference() {
        let mounts = Mounts::new();
        let engine = engine_over(&mounts.document(
            &table(&[OPENAI_ROW, PREMIUM_ROW, ANTHROPIC_ROW]),
            &format!(
                "routes:\n{}",
                route(
                    "chat",
                    "{ allow: [openai_provider, openai_premium, anthropic_provider] }"
                )
            ),
        ))
        .await;
        let narrowed = async |names: &[&str]| {
            let plan = decide(&engine, "chat", Some(names)).await.credential_plan;
            engine
                .bind_credential(plan.expect("opted in"), to_openai(), None)
                .await
        };
        assert_bound(
            &narrowed(&["openai_premium"]).await,
            "authorization",
            &format!("Bearer {OPENAI_PREMIUM}"),
        );
        for excluded in [&["anthropic_provider"][..], &[]] {
            assert_refused(
                &narrowed(excluded).await,
                CREDENTIAL_REFERENCE_NOT_ALLOWED_CODE,
                403,
            );
        }
    }

    #[tokio::test]
    async fn a_keyless_candidate_proceeds_only_where_the_route_allows_it() {
        let mounts = Mounts::new();
        let engine = engine_over(&mounts.document(
            &table(&[OPENAI_ROW]),
            &format!(
                "routes:\n{}",
                route(
                    "chat",
                    "{ allow: [openai_provider], allow_uncredentialed: true }"
                )
            ),
        ))
        .await;
        let bound = bind(&engine, CredentialSelector::NotRequired).await;
        let binding = bound
            .outcome
            .as_ref()
            .expect("a keyless candidate proceeds");
        assert!(
            matches!(binding.presentation(), BoundPresentation::None),
            "{binding:?}"
        );
        assert!(binding.removals().contains("authorization"));
        assert_eq!(bound.audit.outcome, CREDENTIAL_NOT_REQUIRED);

        assert_refused(
            &bind(&engine, CredentialSelector::NoDecision).await,
            CREDENTIAL_DECISION_MISSING_CODE,
            503,
        );
    }

    #[tokio::test]
    async fn only_an_allow_on_an_opted_in_request_carries_a_plan() {
        let mounts = Mounts::new();
        let engine = engine_over(&mounts.document(
            &table(&[OPENAI_ROW]),
            &format!(
                "routes:\n{}  - tool: models\n",
                route("chat", "{ allow: [openai_provider] }")
            ),
        ))
        .await;
        assert!(
            decide(&engine, "models", None)
                .await
                .credential_plan
                .is_none()
        );

        let (response, _bg) = engine
            .invoke_by_name(
                HOOK_CMF_TOOL_POST_INVOKE,
                Box::new(message()),
                tool_meta("chat"),
                None,
            )
            .await;
        assert!(
            response.credential_plan.is_none(),
            "nothing is sent upstream"
        );

        let allowed = decide(&engine, "chat", None).await;
        let warning = allowed
            .decision_log
            .warnings()
            .iter()
            .find(|warning| warning.code() == "routed_credential_authorized")
            .expect("the decision is reported");
        assert_eq!(warning.fields()["secrets"], "openai_provider");
        assert_eq!(
            format!("{:?}", allowed.credential_plan.expect("a plan")),
            "CredentialPlan { .. }"
        );

        annotate(
            &engine,
            "tool",
            "chat",
            &[HOOK_CMF_TOOL_PRE_INVOKE],
            &Arc::new(Probe {
                deny: true,
                ..Probe::default()
            }),
        );
        let denied = decide(&engine, "chat", None).await;
        assert!(denied.is_denied() && denied.credential_plan.is_none());
        assert!(
            request_headers(&denied).is_empty(),
            "the strip still applies"
        );
    }

    #[tokio::test]
    async fn a_refresh_reaches_the_next_bind_and_not_a_finished_one() {
        let mounts = Mounts::new();
        let engine = engine_over(&mounts.document(
            &table(&[OPENAI_ROW]),
            &format!("routes:\n{}", route("chat", "{ allow: [openai_provider] }")),
        ))
        .await;
        let before = bind(&engine, to_openai()).await;
        let held = plan(&engine).await;

        mounts.write("openai-provider/token", "sk-rotated");
        assert!(engine.refresh_secrets().await.is_ok());

        let after = engine.bind_credential(held, to_openai(), None).await;
        assert_bound(&after, "authorization", "Bearer sk-rotated");
        assert_bound(&before, "authorization", &format!("Bearer {OPENAI}"));
    }

    #[tokio::test]
    async fn a_secret_that_cannot_be_sent_refuses_the_bind() {
        let mounts = Mounts::new();
        let engine = engine_over(&mounts.document(
            &table(&[OPENAI_ROW]),
            &format!("routes:\n{}", route("chat", "{ allow: [openai_provider] }")),
        ))
        .await;
        for value in [
            "sk-one\nx-injected: yes",
            "   ",
            "sk-\u{1b}one",
            "sk-one\u{7f}",
            "\u{feff}sk-one",
            "sk-\u{a0}one",
        ] {
            let held = plan(&engine).await;
            mounts.write("openai-provider/token", value);
            let report = engine.refresh_secrets().await;
            assert!(report.is_ok(), "{value:?}: {report:?}");

            let bound = engine.bind_credential(held, to_openai(), None).await;
            assert_refused(&bound, CREDENTIAL_SECRET_UNAVAILABLE_CODE, 503);
            assert_eq!(bound.audit.secret.as_deref(), Some("openai_provider"));
        }
    }

    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn a_sigv4_row_binds_a_signer_that_signs_with_the_current_key() {
        let mounts = Mounts::new();
        let engine = engine_over(&mounts.document(
            &table(&[OPENAI_ROW, BEDROCK_ROW]),
            &format!(
                "routes:\n{}",
                route("chat", "{ allow: [openai_provider, bedrock_secret_key] }")
            ),
        ))
        .await;

        let bound = bind(&engine, to_bedrock(CredentialStrategy::SigV4)).await;
        assert_no_bytes(&bound);
        assert_eq!(bound.audit.outcome, CREDENTIAL_BOUND);
        assert_eq!(bound.audit.secret.as_deref(), Some("bedrock_secret_key"));
        let binding = bound.outcome.expect("the credential binds");
        for caller in [
            "authorization",
            "x-api-key",
            "x-amz-content-sha256",
            "x-amz-date",
            "x-amz-security-token",
        ] {
            assert!(
                binding.removals().contains(caller),
                "{caller}: {:?}",
                binding.removals()
            );
        }
        let BoundPresentation::Signer(signer) = binding.into_presentation() else {
            panic!("a SigV4 row binds a signer");
        };
        assert_eq!(
            (signer.host(), signer.region(), signer.service()),
            (
                "bedrock-runtime.us-east-1.amazonaws.com",
                "us-east-1",
                "bedrock"
            )
        );

        let signed = signed_headers(&signer);
        assert_eq!(
            signed.get("host").map(String::as_str),
            Some("bedrock-runtime.us-east-1.amazonaws.com")
        );
        assert_eq!(
            signed.get("x-amz-security-token").map(String::as_str),
            Some(BEDROCK_TOKEN)
        );
        let authorization = signed.get("authorization").expect("authorization");
        assert!(
            authorization.starts_with(&format!("AWS4-HMAC-SHA256 Credential={BEDROCK_KEY_ID}/"))
                && authorization.contains("/us-east-1/bedrock/aws4_request, "),
            "{authorization}"
        );

        mounts.write("bedrock-provider/access-key-id", "AKIDROTATED");
        assert!(engine.refresh_secrets().await.is_ok());
        let rotated = signed_headers(&signer);
        assert!(
            rotated
                .get("authorization")
                .expect("authorization")
                .contains("Credential=AKIDROTATED/"),
            "a held signer signs with the refreshed key: {rotated:?}"
        );
    }

    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn a_router_and_a_sigv4_row_must_agree_on_signing() {
        let mounts = Mounts::new();
        let engine = engine_over(&mounts.document(
            &table(&[OPENAI_ROW, BEDROCK_ROW]),
            &format!(
                "routes:\n{}",
                route("chat", "{ allow: [openai_provider, bedrock_secret_key] }")
            ),
        ))
        .await;
        assert_refused(
            &bind(&engine, to_bedrock(CredentialStrategy::Bearer)).await,
            CREDENTIAL_STRATEGY_MISMATCH_CODE,
            503,
        );
        assert_refused(
            &bind(
                &engine,
                CredentialSelector::credential(openai(), CredentialStrategy::SigV4, "openai"),
            )
            .await,
            CREDENTIAL_STRATEGY_MISMATCH_CODE,
            503,
        );
    }

    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn a_sigv4_companion_secret_that_cannot_be_sent_refuses_the_bind() {
        let mounts = Mounts::new();
        let engine = engine_over(&mounts.document(
            &table(&[BEDROCK_ROW]),
            &format!(
                "routes:\n{}",
                route("chat", "{ allow: [bedrock_secret_key] }")
            ),
        ))
        .await;
        for (file, bad, good) in [
            ("bedrock-provider/access-key-id", "   ", BEDROCK_KEY_ID),
            (
                "bedrock-provider/session-token",
                "tok\nx-injected: yes",
                BEDROCK_TOKEN,
            ),
        ] {
            mounts.write(file, bad);
            assert!(engine.refresh_secrets().await.is_ok(), "{file}");
            let bound = bind(&engine, to_bedrock(CredentialStrategy::SigV4)).await;
            assert_refused(&bound, CREDENTIAL_SECRET_UNAVAILABLE_CODE, 503);
            assert_eq!(bound.audit.secret.as_deref(), Some("bedrock_secret_key"));

            mounts.write(file, good);
            assert!(engine.refresh_secrets().await.is_ok(), "{file}");
        }
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn a_sigv4_presentation_is_checked_at_load() {
        let mounts = Mounts::new();
        let valid = "access_key_id: bedrock_key_id, region: us-east-1, service: bedrock, host: h";
        let with_token = format!("{valid}, session_token: undeclared_token");
        let with_extra = format!("{valid}, extra: 1");
        for (sigv4, needle) in [
            (
                "access_key_id: undeclared_id, region: us-east-1, service: bedrock, host: h",
                "`undeclared_id`, which `secrets.values` does not declare",
            ),
            (
                with_token.as_str(),
                "`undeclared_token`, which `secrets.values` does not declare",
            ),
            (
                "region: us-east-1, service: bedrock, host: h",
                "needs `access_key_id:`",
            ),
            (with_extra.as_str(), "extra"),
            (
                "access_key_id: bedrock_key_id, region: US-EAST-1, service: bedrock, host: h",
                "region `US-EAST-1`",
            ),
            (
                "access_key_id: bedrock_key_id, region: us-east-1, service: bedrock, host: h/x",
                "host `h/x`",
            ),
            (
                "access_key_id: bedrock_key_id, region: us-east-1, service: bedrock, host: 'h:0'",
                "host `h:0`",
            ),
        ] {
            let row = format!(
                "{{ ref: {{ kubernetes_secret: {{ name: bedrock-provider, namespace: grid-demo, key: \
                 secret-access-key }} }}, secret: bedrock_secret_key, clusters: [bedrock], present: \
                 {{ sigv4: {{ {sigv4} }} }} }}"
            );
            let error = refused(&mounts.document(
                &table(&[&row]),
                &format!(
                    "routes:\n{}",
                    route("chat", "{ allow: [bedrock_secret_key] }")
                ),
            ));
            assert!(error.contains(needle), "{sigv4}: {error}");
        }
    }

    #[test]
    fn a_sigv4_presentation_is_refused_on_a_static_header() {
        let mounts = Mounts::new();
        let error = refused(&format!(
            "
engine_settings: {{ dispatch: policy }}
secrets:
{}global:
  assertions:
    request:
      headers:
        - name: authorization
          from: secret.bedrock_secret_key
          allow_credential_target: true
          present: {{ sigv4: {{ access_key_id: bedrock_key_id, region: us-east-1, service: bedrock, host: h }} }}
",
            mounts.secrets()
        ));
        assert!(
            error.contains("accepted only on a `credential.mapping` row"),
            "{error}"
        );
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn the_guides_sigv4_example_loads() {
        const GUIDE: &str = include_str!("../../../docs/content/guides/provider-credentials.md");
        let (_, section) = GUIDE
            .split_once("## Sign AWS calls with SigV4")
            .expect("the guide has a SigV4 section");
        let (_, rest) = section.split_once("```yaml\n").expect("an example");
        let (example, _) = rest.split_once("```").expect("a closed example");
        let config = config::parse_config(example).expect("the guide's example loads");
        let shown = format!("{config:?}");
        assert!(
            shown.contains("SigV4") && shown.contains("bedrock-runtime.us-east-1.amazonaws.com"),
            "{shown}"
        );
    }

    #[cfg(feature = "fips")]
    #[test]
    fn fips_loads_a_sigv4_row_only_with_the_fips_default() {
        let mounts = Mounts::new();
        let document = mounts.document(
            &table(&[BEDROCK_ROW]),
            &format!(
                "routes:\n{}",
                route("chat", "{ allow: [bedrock_secret_key] }")
            ),
        );
        if praxis_policy_core::crypto::require_fips_default().is_ok() {
            config::parse_config(&document).expect("a FIPS default can sign");
        } else {
            let error = refused(&document);
            assert!(
                error.contains("FIPS provider as the process default"),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn a_held_plan_keeps_the_secret_binding_it_was_decided_on() {
        let mounts = Mounts::new();
        let engine = engine_over(&mounts.document(
            &table(&[OPENAI_ROW]),
            &format!("routes:\n{}", route("chat", "{ allow: [openai_provider] }")),
        ))
        .await;
        let unchanged: SecretsConfig =
            serde_yaml::from_str(&mounts.secrets()).expect("the block parses");
        let held = plan(&engine).await;
        engine.reload_secrets(unchanged).await.expect("reloads");
        assert_bound(
            &engine.bind_credential(held, to_openai(), None).await,
            "authorization",
            &format!("Bearer {OPENAI}"),
        );

        let repointed: SecretsConfig = serde_yaml::from_str(&mounts.secrets().replace(
            "openai_provider: { provider: mounts, ref: openai-provider/token }",
            "openai_provider: { provider: mounts, ref: premium/openai-provider/token }",
        ))
        .expect("the block parses");
        let held = plan(&engine).await;
        engine.reload_secrets(repointed).await.expect("reloads");
        assert_bound(
            &engine.bind_credential(held, to_openai(), None).await,
            "authorization",
            &format!("Bearer {OPENAI}"),
        );
        assert_bound(
            &bind(&engine, to_openai()).await,
            "authorization",
            &format!("Bearer {OPENAI_PREMIUM}"),
        );
    }

    // -----------------------------------------------------------------
    // The credential_bind steps
    // -----------------------------------------------------------------

    type Calls = Arc<Mutex<Vec<(String, CredentialBindRequest)>>>;

    /// A bind step whose `config.act` says what it does.
    struct Judge {
        cfg: PluginConfig,
        calls: Calls,
    }

    impl Judge {
        fn setting(&self, key: &str) -> &str {
            self.cfg
                .config
                .as_ref()
                .and_then(|config| config.get(key))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
        }
    }

    #[async_trait]
    impl Plugin for Judge {
        fn config(&self) -> &PluginConfig {
            &self.cfg
        }
    }

    #[async_trait]
    impl AnyHookHandler for Judge {
        async fn invoke(
            &self,
            payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
            let request = payload
                .as_any()
                .downcast_ref::<CredentialBindRequest>()
                .expect("a bind request");
            self.calls
                .lock()
                .expect("calls")
                .push((self.setting("tag").to_owned(), request.clone()));
            match self.setting("act") {
                "error" => {
                    return Err(Box::new(PluginError::Config {
                        message: "openai quota store is down".to_owned(),
                    }));
                },
                "hang" => std::future::pending().await,
                "panic" => panic!("the judge panicked"),
                _ => {},
            }
            if self.setting("deny") != request.secret() {
                return Ok(erase_result(PluginResult::<CredentialBindRequest>::allow()));
            }
            let mut details =
                HashMap::from([("secret".to_owned(), serde_json::json!(request.secret()))]);
            if let Ok(status) = self.setting("status").parse::<i64>() {
                details.insert("http.status".to_owned(), serde_json::json!(status));
            }
            Ok(erase_result(PluginResult::<CredentialBindRequest>::deny(
                PluginViolation::new("quota.exhausted", request.reference().to_string())
                    .with_details(details)
                    .with_proto_error_code(-32120),
            )))
        }

        fn hook_type_name(&self) -> &'static str {
            HOOK_CREDENTIAL_BIND
        }
    }

    struct JudgeFactory(Calls);

    impl PluginFactory for JudgeFactory {
        fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
            let judge = Arc::new(Judge {
                cfg: config.clone(),
                calls: Arc::clone(&self.0),
            });
            Ok(PluginInstance {
                plugin: judge.clone(),
                handlers: vec![(HOOK_CREDENTIAL_BIND, judge)],
            })
        }
    }

    fn judge(name: &str, mode: &str, config: &str) -> String {
        format!(
            "  - {{ name: {name}, kind: test/judge, hooks: [credential.bind], mode: {mode}, config: {config} }}\n"
        )
    }

    /// An engine over both providers with these plugins, whose `chat` route
    /// carries `steps`.
    async fn judged_engine(
        mounts: &Mounts,
        plugins: &str,
        global: &str,
        steps: &str,
    ) -> (Arc<PolicyEngine>, Calls) {
        let calls = Calls::default();
        let engine = Arc::new(PolicyEngine::default());
        engine.register_factory("test/judge", Box::new(JudgeFactory(Arc::clone(&calls))));
        engine
            .load_config(judged_config(mounts, plugins, global, steps).expect("loads"))
            .expect("the config installs");
        assert!(
            engine.set_secret_providers(SecretProviderRegistry::with_builtin_backends()),
            "no providers are installed yet"
        );
        engine.initialize().await.expect("initialize");
        (engine, calls)
    }

    fn judged_config(
        mounts: &Mounts,
        plugins: &str,
        global: &str,
        steps: &str,
    ) -> Result<config::PolicyConfig, Box<PluginError>> {
        config::parse_config(&mounts.document(
            &table(&[OPENAI_ROW, ANTHROPIC_ROW]),
            &format!(
                "{global}plugins:\n{plugins}routes:\n  - {{ tool: chat, credential_bind: {steps}, assertions: {{ request: {{ credential: {ALLOW_BOTH} }} }} }}\n"
            ),
        ))
    }

    fn tags(calls: &Calls) -> Vec<String> {
        let mut tags: Vec<String> = calls
            .lock()
            .expect("calls")
            .drain(..)
            .map(|(tag, _)| tag)
            .collect();
        tags.sort();
        tags
    }

    #[tokio::test]
    async fn a_step_refuses_one_secret_and_its_diagnostics_stay_in_the_audit() {
        let mounts = Mounts::new();
        let (engine, calls) = judged_engine(
            &mounts,
            &judge(
                "quota",
                "concurrent",
                "{ deny: openai_provider, status: '429' }",
            ),
            "",
            "[quota]",
        )
        .await;

        let bound = bind(&engine, to_openai()).await;
        assert_refused(&bound, "quota.exhausted", 429);
        let raised = bound.audit.refused_by.as_ref().expect("the raw violation");
        assert_eq!(raised.details["secret"], "openai_provider");
        assert_eq!(raised.proto_error_code, Some(-32120));
        assert_eq!(raised.plugin_name.as_deref(), Some("quota"));

        assert_bound(&bind(&engine, to_anthropic()).await, "x-api-key", ANTHROPIC);
        let calls = calls.lock().expect("calls");
        let (_, seen) = calls.last().expect("the step ran");
        assert_eq!(seen.reference(), &anthropic());
        assert_eq!(seen.secret(), "anthropic_provider");
        assert_eq!(seen.destination(), "anthropic");
        assert!(!format!("{seen:?}").contains(ANTHROPIC));
    }

    #[tokio::test]
    async fn a_stripped_http_match_header_does_not_bypass_its_credential_bind_step() {
        let mounts = Mounts::new();
        let calls = Calls::default();
        let engine = Arc::new(PolicyEngine::default());
        engine.register_factory("test/judge", Box::new(JudgeFactory(Arc::clone(&calls))));
        let yaml = mounts.document(
            &table(&[OPENAI_ROW, ANTHROPIC_ROW]),
            &format!(
                "plugins:\n{}routes:\n  - http:\n      path: /v1/files\n      headers: {{ authorization: 'Bearer caller' }}\n    credential_bind: [quota]\n    assertions:\n      request:\n        credential: {ALLOW_BOTH}\n  - http: /v1/files\n    assertions:\n      request:\n        credential: {ALLOW_BOTH}\n",
                judge(
                    "quota",
                    "concurrent",
                    "{ tag: quota, deny: openai_provider }",
                )
            ),
        );
        engine
            .load_config(config::parse_config(&yaml).expect("the routes parse"))
            .expect("the config installs");
        assert!(engine.set_secret_providers(SecretProviderRegistry::with_builtin_backends()));
        engine.initialize().await.expect("initialize");

        let ext = Wire::request(&[("authorization", "Bearer caller")]).onto(http_meta(), alice());
        let (decision, _background) = engine
            .invoke_named::<HttpHook>(HOOK_HTTP_REQUEST, HttpPayload, ext, None)
            .await;
        assert!(decision.continue_processing, "the request policy allows");
        assert!(
            !request_headers(&decision).contains_key("authorization"),
            "request assertions strip the header after route selection"
        );

        let plan = decision
            .credential_plan
            .expect("the matched route authorizes a credential");
        let bound = engine.bind_credential(plan, to_openai(), None).await;

        assert_refused(&bound, "quota.exhausted", 403);
        assert_eq!(tags(&calls), ["quota"]);
    }

    #[tokio::test]
    async fn an_exact_credential_bind_annotation_survives_a_glob_route_pin() {
        let mounts = Mounts::new();
        let calls = Calls::default();
        let engine = Arc::new(PolicyEngine::default());
        engine.register_factory("test/judge", Box::new(JudgeFactory(Arc::clone(&calls))));
        let yaml = mounts.document(
            &table(&[OPENAI_ROW, ANTHROPIC_ROW]),
            &format!(
                "  credential_bind: [global]\nplugins:\n{}routes:\n  - tool: \"chat-*\"\n    assertions: {{ request: {{ credential: {ALLOW_BOTH} }} }}\n",
                judge("global", "concurrent", "{ tag: global }")
            ),
        );
        engine
            .load_config(config::parse_config(&yaml).expect("the route parses"))
            .expect("the config installs");
        assert!(engine.set_secret_providers(SecretProviderRegistry::with_builtin_backends()));
        engine.initialize().await.expect("initialize");

        let exact_config: PluginConfig = serde_yaml::from_str(
            "name: exact\nkind: test/judge\nhooks: [credential.bind]\nmode: concurrent\nconfig: { tag: exact, deny: openai_provider }\n",
        )
        .expect("the exact annotation config parses");
        let exact = Arc::new(Judge {
            cfg: exact_config.clone(),
            calls: Arc::clone(&calls),
        });
        engine.annotate_route(
            "tool",
            "chat-x",
            None,
            HOOK_CREDENTIAL_BIND,
            exact,
            exact_config,
        );

        let ext =
            Wire::request(&[("authorization", "Bearer caller")]).onto(tool_meta("chat-x"), alice());
        let (decision, _background) = engine
            .invoke_by_name(HOOK_CMF_TOOL_PRE_INVOKE, Box::new(message()), ext, None)
            .await;
        let plan = decision
            .credential_plan
            .expect("the glob route authorizes a credential");
        let bound = engine.bind_credential(plan, to_openai(), None).await;

        assert_refused(&bound, "quota.exhausted", 403);
        assert_eq!(tags(&calls), ["exact"]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_enforcing_step_that_fails_refuses_the_bind() {
        let mounts = Mounts::new();
        for act in ["error", "hang", "panic"] {
            let (engine, _calls) = judged_engine(
                &mounts,
                &judge("gate", "concurrent", &format!("{{ act: {act} }}")),
                "",
                "[gate]",
            )
            .await;
            let bound = tokio::time::timeout(Duration::from_secs(600), bind(&engine, to_openai()))
                .await
                .expect("a hung step times out");
            assert_refused(&bound, CREDENTIAL_BIND_UNAVAILABLE_CODE, 503);
            assert!(bound.audit.refused_by.is_some(), "{act}");
        }
    }

    #[tokio::test]
    async fn a_step_denial_without_an_error_status_is_a_403() {
        let mounts = Mounts::new();
        for status in ["", ", status: '200'", ", status: '600'"] {
            let config = format!("{{ deny: openai_provider{status} }}");
            let (engine, _calls) = judged_engine(
                &mounts,
                &judge("quota", "concurrent", &config),
                "",
                "[quota]",
            )
            .await;
            let bound = bind(&engine, to_openai()).await;
            assert_refused(&bound, "quota.exhausted", 403);
        }
    }

    #[tokio::test]
    async fn a_failed_step_is_not_mistaken_for_another_steps_denial() {
        let mounts = Mounts::new();
        let (engine, _calls) = judged_engine(
            &mounts,
            &judge("quota", "concurrent", "{}"),
            "",
            "[{ name: quota, config: { act: error } }, { name: quota, config: { deny: openai_provider } }]",
        )
        .await;
        let bound = bind(&engine, to_openai()).await;
        assert_refused(&bound, CREDENTIAL_BIND_UNAVAILABLE_CODE, 503);
    }

    #[tokio::test]
    async fn a_mapping_failure_denies_before_any_step_runs() {
        let mounts = Mounts::new();
        let (engine, calls) = judged_engine(
            &mounts,
            &judge("gate", "concurrent", "{ tag: gate }"),
            "",
            "[gate]",
        )
        .await;
        let mismatched =
            CredentialSelector::credential(openai(), CredentialStrategy::ApiKey, "openai");
        assert_refused(
            &bind(&engine, mismatched).await,
            CREDENTIAL_STRATEGY_MISMATCH_CODE,
            503,
        );
        assert!(
            tags(&calls).is_empty(),
            "no step sees an unmapped reference"
        );
    }

    #[tokio::test]
    async fn only_the_steps_a_route_resolves_run() {
        let mounts = Mounts::new();
        let plugins = [
            judge("edge", "concurrent", "{ tag: edge }"),
            judge("local", "concurrent", "{ tag: local }"),
            judge("unlisted", "concurrent", "{ tag: unlisted }"),
        ]
        .concat();
        let global = "  credential_bind: [edge]\n";
        for (steps, expected) in [
            ("[local]", vec!["edge", "local"]),
            ("{ replace_inherited: true, steps: [local] }", vec!["local"]),
            ("{ replace_inherited: true, steps: [] }", vec![]),
            (
                "[{ name: local, config: { tag: overridden } }]",
                vec!["edge", "overridden"],
            ),
        ] {
            let (engine, calls) = judged_engine(&mounts, &plugins, global, steps).await;
            let bound = bind(&engine, to_openai()).await;
            assert!(bound.outcome.is_ok(), "{:?}", bound.audit);
            assert_eq!(tags(&calls), expected, "{steps}");
        }
    }

    #[tokio::test]
    async fn a_missing_enforcing_step_refuses_and_a_missing_observer_does_not() {
        let mounts = Mounts::new();
        for (mode, refuses) in [
            ("concurrent", true),
            ("audit", false),
            ("fire_and_forget", false),
        ] {
            let plugins = judge("step", mode, "{}");
            let (disabled, _) = judged_engine(&mounts, &plugins, "", "[step]").await;
            disabled.get_plugin("step").expect("registered").disable();
            let (removed, _) = judged_engine(&mounts, &plugins, "", "[step]").await;
            assert!(removed.unregister("step").is_some());

            for engine in [disabled, removed] {
                let bound = bind(&engine, to_openai()).await;
                if refuses {
                    assert_refused(&bound, CREDENTIAL_BIND_UNAVAILABLE_CODE, 503);
                } else {
                    assert_bound(&bound, "authorization", &format!("Bearer {OPENAI}"));
                }
            }
        }
    }

    #[tokio::test]
    async fn a_held_plan_runs_the_steps_it_was_decided_on() {
        let mounts = Mounts::new();
        let (engine, calls) = judged_engine(
            &mounts,
            &judge("old", "concurrent", "{ tag: old }"),
            "",
            "[old]",
        )
        .await;
        let decided_on = engine.config_generation();
        let held = plan(&engine).await;
        engine
            .load_config(
                judged_config(
                    &mounts,
                    &judge("new", "concurrent", "{ tag: new }"),
                    "",
                    "[new]",
                )
                .expect("parses"),
            )
            .expect("the config reloads");

        let bound = engine.bind_credential(held, to_openai(), None).await;
        assert!(bound.outcome.is_ok(), "{:?}", bound.audit);
        assert_eq!(tags(&calls), ["old"]);
        assert_eq!(bound.audit.generation, decided_on);

        let bound = bind(&engine, to_openai()).await;
        assert!(bound.outcome.is_ok(), "{:?}", bound.audit);
        assert_eq!(tags(&calls), ["new"]);
        assert_eq!(bound.audit.generation, engine.config_generation());
    }

    #[tokio::test]
    async fn bind_returns_the_requests_contexts_whatever_it_decides() {
        let mounts = Mounts::new();
        let (engine, _calls) = judged_engine(
            &mounts,
            &judge("quota", "concurrent", "{ deny: openai_provider }"),
            "",
            "[quota]",
        )
        .await;
        for selector in [to_openai(), to_anthropic(), CredentialSelector::NoDecision] {
            let id = uuid::Uuid::new_v4();
            let mut context = PluginContext::new();
            context.set_local("kept", serde_json::json!(true));
            let mut table = PluginContextTable::new();
            table.store_context(id, context);

            let mut bound = engine
                .bind_credential(plan(&engine).await, selector, Some(table))
                .await;
            assert_eq!(
                bound.context_table.take_context(id).get_local("kept"),
                Some(&serde_json::json!(true))
            );
        }
    }

    #[test]
    fn a_bind_step_that_cannot_enforce_or_observe_safely_is_refused() {
        let mounts = Mounts::new();
        let with = |entry: &str| {
            judged_config(
                &mounts,
                &format!("  - {{ name: step, kind: test/judge, {entry} }}\n"),
                "",
                "[step]",
            )
            .expect_err("the step must not load")
            .to_string()
        };
        for (entry, expected) in [
            ("hooks: [credential.bind], mode: sequential", "`sequential`"),
            ("hooks: [credential.bind], mode: transform", "`transform`"),
            (
                "hooks: [credential.bind], mode: concurrent, on_error: ignore",
                "on_error: fail",
            ),
            (
                "hooks: [http.request], mode: concurrent",
                "does not declare `credential.bind`",
            ),
        ] {
            let error = with(entry);
            assert!(
                error.contains(expected) && error.contains("routes[0]"),
                "{entry}: {error}"
            );
        }
        let error = judged_config(&mounts, &judge("step", "concurrent", "{}"), "", "[missing]")
            .expect_err("an unknown plugin")
            .to_string();
        assert!(error.contains("unknown plugin 'missing'"), "{error}");
    }

    /// A typed observer, to check the hook's public handler shape.
    struct Observer(PluginConfig);

    impl Plugin for Observer {
        fn config(&self) -> &PluginConfig {
            &self.0
        }
    }

    impl HookHandler<CredentialBindHook> for Observer {
        async fn handle(
            &self,
            _request: &CredentialBindRequest,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> PluginResult<CredentialBindRequest> {
            PluginResult::allow()
        }
    }

    #[test]
    fn a_typed_handler_serves_the_bind_hook() {
        let observer = Arc::new(Observer(PluginConfig::default()));
        let adapter = TypedHandlerAdapter::<CredentialBindHook, _>::new(observer);
        assert_eq!(adapter.hook_type_name(), HOOK_CREDENTIAL_BIND);
    }
}
