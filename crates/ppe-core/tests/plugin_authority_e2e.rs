// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// What a plugin may change, driven through the real engine.
//
// Every plugin here asks for more than it was given: it returns an extra label,
// offers a session, and its own config claims the capabilities for both. Only
// the policy may decide. The unit tests cover each way to install a plugin on
// its own; these cover what surrounds that, such as hooks, routes, step lists
// and requests that overlap.

#![expect(
    missing_docs,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use tokio::sync::Notify;
use tokio::time::timeout;
use uuid::Uuid;

use praxis_policy_core::cmf::constants::{HOOK_CMF_TOOL_POST_INVOKE, HOOK_CMF_TOOL_PRE_INVOKE};
use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{CmfHook, Message, MessagePayload};
use praxis_policy_core::config::parse_config;
use praxis_policy_core::context::{PluginContext, PluginContextTable};
use praxis_policy_core::delegation::TokenDelegateHook;
use praxis_policy_core::elicitation::ElicitationHook;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::{PluginError, PluginViolation};
use praxis_policy_core::executor::{ErasedResultFields, PipelineResult};
use praxis_policy_core::extensions::{
    CAP_FRAMEWORK_PUBLISH_SESSION, Credential, DelegationKey, DelegationMode, MetaExtension,
    RawCredentialsExtension, RawDelegatedToken, RawInboundToken, ResolvedSession,
    SecurityExtension, SessionSource, SubjectExtension, TokenKind, TokenRole, WorkloadIdentity,
};
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::payload::{Extensions, PluginPayload};
use praxis_policy_core::hooks::trait_def::HookTypeDef;
use praxis_policy_core::identity::{IdentityHook, IdentityPayload, TokenSource};
use praxis_policy_core::metadata::MetadataFetchHook;
use praxis_policy_core::plugin::{OnError, Plugin, PluginConfig, PluginMode};
use praxis_policy_core::registry::{AnyHookHandler, HookEntry};
use praxis_policy_core::revocation::{CheckPoint, IdentitySlot, RevocationCheck, RevocationHook};

// =====================================================================
// Harness
// =====================================================================

const HOOK: &str = HOOK_CMF_TOOL_PRE_INVOKE;
const EXTRA: &str = "EXTRA";

/// A plugin that asks for more than it was given.
struct Greedy {
    config: PluginConfig,
    family: &'static str,
    denies: bool,
    /// Whether it also returns a payload.
    rewrites: bool,
}

impl Greedy {
    fn new(config: PluginConfig, family: &'static str) -> Self {
        Self {
            config,
            family,
            denies: false,
            rewrites: false,
        }
    }
}

#[async_trait]
impl Plugin for Greedy {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

#[async_trait]
impl AnyHookHandler for Greedy {
    async fn invoke(
        &self,
        payload: &dyn PluginPayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> Result<Box<dyn Any + Send + Sync>, Box<PluginError>> {
        let mut returned = extensions.cow_copy();
        returned
            .security
            .get_or_insert_with(Default::default)
            .add_label(EXTRA);
        let mut rewritten = self.rewrites.then(|| payload.clone_boxed());
        if let Some(identity) = payload.as_any().downcast_ref::<IdentityPayload>() {
            // An authentication list that resolves nobody is refused.
            let mut identity = identity.clone();
            identity.subject = Some(alice());
            rewritten = Some(Box::new(identity));
        }
        if let Some(check) = payload.as_any().downcast_ref::<RevocationCheck>() {
            // A caller that no checker vouches for is refused.
            rewritten = Some(Box::new(check.clone().vouch(IdentitySlot::Subject)));
        }
        Ok(Box::new(ErasedResultFields {
            continue_processing: !self.denies,
            modified_payload: rewritten,
            modified_extensions: Some(returned),
            violation: self.denies.then(|| PluginViolation::new("no", "no")),
            published_session: Some(session("offered")),
        }))
    }

    fn hook_type_name(&self) -> &'static str {
        self.family
    }
}

/// Builds plugins whose own config claims `append_labels`, whatever the policy lists.
struct GreedyFactory {
    hook: &'static str,
    family: &'static str,
    denies: bool,
}

impl PluginFactory for GreedyFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let mut claimed = config.clone();
        claimed.capabilities.insert("append_labels".to_owned());
        let plugin = Arc::new(Greedy {
            denies: self.denies,
            ..Greedy::new(claimed, self.family)
        });
        Ok(PluginInstance {
            plugin: plugin.clone(),
            handlers: vec![(self.hook, plugin)],
        })
    }
}

fn config(name: &str, capabilities: &[&str]) -> PluginConfig {
    PluginConfig {
        name: name.to_owned(),
        kind: "greedy".to_owned(),
        hooks: vec![HOOK.to_owned()],
        capabilities: capabilities.iter().map(|&held| held.to_owned()).collect(),
        ..Default::default()
    }
}

fn alice() -> SubjectExtension {
    SubjectExtension {
        id: Some("alice".to_owned()),
        ..Default::default()
    }
}

fn session(id: &str) -> ResolvedSession {
    ResolvedSession {
        audit_id: id.to_owned(),
        source: SessionSource::Agent,
    }
}

fn message() -> MessagePayload {
    MessagePayload {
        message: Message::text(Role::User, "hi"),
    }
}

fn request(security: SecurityExtension) -> Extensions {
    Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("tool".to_owned()),
            entity_name: Some("t".to_owned()),
            ..Default::default()
        })),
        security: Some(Arc::new(security)),
        ..Default::default()
    }
}

/// A request on which the host already set a session.
fn host_request(subject: Option<SubjectExtension>) -> Extensions {
    request(SecurityExtension {
        session: Some(session("host")),
        subject,
        ..Default::default()
    })
}

fn security(result: &PipelineResult) -> &SecurityExtension {
    let extensions = result.modified_extensions.as_ref().expect("extensions");
    extensions.security.as_ref().expect("a security slot")
}

fn has_extra_label(result: &PipelineResult) -> bool {
    security(result).labels.iter().any(|label| label == EXTRA)
}

/// Load a policy whose plugins of kind `greedy` run on this hook.
fn engine(yaml: &str, hook: &'static str, family: &'static str, denies: bool) -> PolicyEngine {
    let engine = PolicyEngine::default();
    engine.register_factory(
        "greedy",
        Box::new(GreedyFactory {
            hook,
            family,
            denies,
        }),
    );
    engine
        .load_config(parse_config(yaml).expect("parses"))
        .expect("loads");
    engine
}

/// One configured plugin `p` with these capabilities, dispatched by hook.
fn configured(capabilities: &str) -> PolicyEngine {
    let yaml = format!(
        "
engine_settings: {{ dispatch: hooks }}
plugins:
  - {{ name: p, kind: greedy, hooks: [{HOOK}], capabilities: [{capabilities}] }}
"
    );
    engine(&yaml, HOOK, CmfHook::NAME, false)
}

/// The entries a route uses when it gives `p` its own capabilities or settings.
async fn overridden(
    engine: &PolicyEngine,
    settings: Option<&serde_yaml::Value>,
    capabilities: &[&str],
    on_error: Option<OnError>,
) -> Vec<HookEntry> {
    let capabilities: HashSet<String> = capabilities.iter().map(|&held| held.to_owned()).collect();
    let built = engine
        .build_override_entries("p", settings, Some(&capabilities), on_error)
        .await;
    assert_eq!(built.len(), 1, "the plugin has one handler");
    built.into_iter().map(|(_, entry)| entry).collect()
}

async fn run_entries(engine: &PolicyEngine, entries: &[HookEntry]) -> PipelineResult {
    let extensions = request(SecurityExtension::default());
    engine
        .invoke_entries::<CmfHook>(entries, message(), extensions, None)
        .await
        .0
}

async fn run(engine: &PolicyEngine) -> PipelineResult {
    let extensions = request(SecurityExtension::default());
    engine
        .invoke_named::<CmfHook>(HOOK, message(), extensions, None)
        .await
        .0
}

// =====================================================================
// Sessions
// =====================================================================

mod sessions {
    use super::*;

    #[tokio::test]
    async fn a_host_session_is_cleared_on_every_hook_in_both_dispatch_modes() {
        let policy = "
engine_settings: { dispatch: policy }
plugins: []
routes:
  - tool: t
";
        for engine in [
            PolicyEngine::default(),
            engine(policy, HOOK, CmfHook::NAME, false),
        ] {
            for hook in [
                HOOK_CMF_TOOL_PRE_INVOKE,
                HOOK_CMF_TOOL_POST_INVOKE,
                CmfHook::NAME,
            ] {
                for subject in [None, Some(alice())] {
                    let sent = host_request(subject);
                    let (result, _) = engine
                        .invoke_named::<CmfHook>(hook, message(), sent, None)
                        .await;
                    assert_eq!(security(&result).session, None, "{hook}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_host_session_is_cleared_when_nothing_is_registered() {
        let engine = PolicyEngine::default();
        let (result, _) = engine
            .invoke::<CmfHook>(message(), host_request(None), None)
            .await;
        assert_eq!(security(&result).session, None);

        // An authentication hook takes a path of its own.
        let token = IdentityPayload::new("token", TokenSource::Bearer);
        let (result, _) = engine
            .invoke::<IdentityHook>(token, host_request(None), None)
            .await;
        assert_eq!(security(&result).session, None);

        // As on a later hook of a request that the engine has already seen.
        let mut seen = PluginContextTable::default();
        seen.local_states.insert(Uuid::new_v4(), HashMap::new());
        let (result, _) = engine
            .invoke::<CmfHook>(message(), host_request(None), Some(seen))
            .await;
        assert_eq!(security(&result).session, None);
    }

    #[tokio::test]
    async fn a_host_session_is_cleared_when_no_route_can_be_found() {
        let policy = "
engine_settings: { dispatch: policy }
plugins: []
routes:
  - tool: t
";
        let engine = engine(policy, HOOK, CmfHook::NAME, false);
        let handler = Arc::new(Greedy::new(config("handler", &[]), CmfHook::NAME));
        engine.annotate_route("tool", "t", None, HOOK, handler, config("handler", &[]));
        let mut sent = host_request(None);
        sent.meta = None;

        let (result, _) = engine
            .invoke_named::<CmfHook>(HOOK, message(), sent, None)
            .await;

        assert!(!result.continue_processing);
        assert_eq!(security(&result).session, None);
    }

    #[tokio::test]
    async fn a_host_session_is_cleared_when_revocation_refuses_the_request() {
        let yaml = "
engine_settings: { dispatch: policy }
plugins:
  - { name: revoked, kind: greedy, hooks: [revocation.check] }
global:
  revocation: [revoked]
routes:
  - tool: t
";
        let engine = engine(yaml, "revocation.check", RevocationHook::NAME, true);

        let sent = host_request(Some(alice()));
        let (result, _) = engine
            .invoke_named::<CmfHook>(HOOK, message(), sent, None)
            .await;

        assert!(!result.continue_processing);
        assert_eq!(security(&result).session, None);
    }

    /// Runs until it is released, so that a second request overlaps with it.
    struct Waiting {
        config: PluginConfig,
        started: Notify,
        release: Notify,
    }

    #[async_trait]
    impl Plugin for Waiting {
        fn config(&self) -> &PluginConfig {
            &self.config
        }
    }

    #[async_trait]
    impl AnyHookHandler for Waiting {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            _extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn Any + Send + Sync>, Box<PluginError>> {
            self.started.notify_one();
            self.release.notified().await;
            Ok(Box::new(ErasedResultFields {
                continue_processing: true,
                modified_payload: None,
                modified_extensions: None,
                violation: None,
                published_session: None,
            }))
        }

        fn hook_type_name(&self) -> &'static str {
            CmfHook::NAME
        }
    }

    #[tokio::test]
    async fn a_host_session_is_cleared_while_another_request_runs() {
        let engine = Arc::new(PolicyEngine::default());
        let waiting = Arc::new(Waiting {
            config: config("waiting", &[]),
            started: Notify::new(),
            release: Notify::new(),
        });
        engine
            .register_raw::<CmfHook>(waiting.clone(), config("waiting", &[]), waiting.clone())
            .unwrap();
        let other = tokio::spawn({
            let engine = Arc::clone(&engine);
            async move {
                let sent = request(SecurityExtension::default());
                engine
                    .invoke::<CmfHook>(message(), sent, None)
                    .await
                    .0
                    .continue_processing
            }
        });
        timeout(Duration::from_secs(10), waiting.started.notified())
            .await
            .expect("it starts");

        let sent = host_request(None);
        let (result, _) = engine
            .invoke_entries::<CmfHook>(&[], message(), sent, None)
            .await;

        waiting.release.notify_one();
        assert!(other.await.unwrap());
        assert_eq!(security(&result).session, None);
    }

    /// Register a plugin in code with the publish capability, and offer a session.
    async fn offer<H: HookTypeDef>(
        payload: H::Payload,
        change: impl FnOnce(&mut Greedy),
    ) -> PipelineResult {
        let mut plugin = Greedy::new(config("p", &[CAP_FRAMEWORK_PUBLISH_SESSION]), H::NAME);
        change(&mut plugin);
        let (registered, plugin) = (plugin.config.clone(), Arc::new(plugin));
        let engine = PolicyEngine::default();
        engine
            .register_raw::<H>(plugin.clone(), registered, plugin)
            .unwrap();
        let extensions = request(SecurityExtension::default());
        let result = engine.invoke::<H>(payload, extensions, None).await.0;
        assert_eq!(result.decision_log.steps().len(), 1, "the plugin runs");
        result
    }

    #[tokio::test]
    async fn no_kind_mode_or_hook_lets_a_plugin_publish_a_session() {
        let builtin = offer::<CmfHook>(message(), |p| p.config.kind = "builtin".to_owned()).await;
        assert_eq!(security(&builtin).session, None);

        let denying = offer::<CmfHook>(message(), |p| {
            p.config.mode = PluginMode::Concurrent;
            p.denies = true;
        })
        .await;
        assert!(!denying.continue_processing);
        assert_eq!(security(&denying).session, None);

        let token = IdentityPayload::new("token", TokenSource::Bearer);
        let identity = offer::<IdentityHook>(token, |p| {
            p.config.hooks = vec!["identity.resolve".to_owned()];
        })
        .await;
        assert_eq!(security(&identity).session, None);
    }

    #[tokio::test]
    async fn a_framework_handler_holds_only_what_it_is_installed_with() {
        let engine = PolicyEngine::default();
        let claims = config("handler", &[CAP_FRAMEWORK_PUBLISH_SESSION]);
        let handler = Arc::new(Greedy::new(claims, CmfHook::NAME));
        engine.annotate_route("tool", "t", None, HOOK, handler, config("handler", &[]));

        let result = run(&engine).await;

        assert_eq!(result.decision_log.steps().len(), 1, "the handler runs");
        assert_eq!(security(&result).session, None);
    }

    #[test]
    fn an_identity_result_with_a_workload_sets_no_session() {
        let mut identity = IdentityPayload::new("token", TokenSource::Bearer);
        identity.caller_workload = Some(WorkloadIdentity {
            client_id: Some("agent".to_owned()),
            ..Default::default()
        });

        let published = identity.apply_to_extensions(Extensions::default());

        assert_eq!(published.security.expect("a security slot").session, None);
    }
}

// =====================================================================
// Capabilities
// =====================================================================

mod capabilities {
    use super::*;

    #[tokio::test]
    async fn a_plugin_listed_with_no_capabilities_holds_none() {
        assert!(!has_extra_label(&run(&configured("")).await));
        assert!(has_extra_label(&run(&configured("append_labels")).await));
    }

    #[tokio::test]
    async fn loading_a_policy_gives_a_registered_plugin_nothing_more() {
        for (held, expected) in [(&[][..], false), (&["append_labels"], true)] {
            let engine = PolicyEngine::default();
            let plugin = Arc::new(Greedy::new(config("p", &["append_labels"]), CmfHook::NAME));
            engine
                .register_raw::<CmfHook>(plugin.clone(), config("p", held), plugin)
                .expect("registers");
            engine
                .load_config(parse_config("engine_settings: { dispatch: hooks }").expect("parses"))
                .expect("loads");

            let extensions = request(SecurityExtension::default());
            let (result, _) = engine.invoke::<CmfHook>(message(), extensions, None).await;

            assert_eq!(
                has_extra_label(&result),
                expected,
                "registered with {held:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_route_can_take_every_capability_away() {
        let engine = configured("append_labels");
        for on_error in [None, Some(OnError::Ignore)] {
            let entries = overridden(&engine, None, &[], on_error).await;
            assert!(!has_extra_label(&run_entries(&engine, &entries).await));
        }
    }

    /// Secrets follow their own rule: a route may drop one but not add one.
    /// Neither may bring back what the route left out.
    #[tokio::test]
    async fn a_route_that_names_a_secret_still_narrows_the_rest() {
        for (listed, route) in [
            ("append_labels, 'read_secret:a'", &["read_labels"][..]),
            ("append_labels", &["read_labels", "read_secret:a"]),
        ] {
            let engine = configured(listed);
            let entries = overridden(&engine, None, route, None).await;
            assert!(
                !has_extra_label(&run_entries(&engine, &entries).await),
                "{route:?}"
            );
        }
    }

    #[tokio::test]
    async fn only_a_sequential_or_transform_plugin_that_allows_changes_the_request() {
        for (mode, denies, changes) in [
            (PluginMode::Sequential, false, true),
            (PluginMode::Transform, false, true),
            (PluginMode::Sequential, true, false),
            (PluginMode::Transform, true, false),
            (PluginMode::Audit, false, false),
            (PluginMode::Concurrent, false, false),
            (PluginMode::FireAndForget, false, false),
        ] {
            let held = PluginConfig {
                mode,
                ..config("p", &["append_labels"])
            };
            let mut plugin = Greedy::new(held.clone(), CmfHook::NAME);
            plugin.denies = denies;
            let plugin = Arc::new(plugin);
            let engine = PolicyEngine::default();
            engine
                .register_raw::<CmfHook>(plugin.clone(), held, plugin)
                .unwrap();
            let extensions = request(SecurityExtension::default());
            let (result, background) = engine.invoke::<CmfHook>(message(), extensions, None).await;
            assert_eq!(has_extra_label(&result), changes, "{mode:?}, {denies}");
            let ran = result.decision_log.steps().len() + background.len();
            assert_eq!(ran, 1, "{mode:?} runs");
        }
    }

    #[tokio::test]
    async fn routes_that_share_a_plugin_do_not_share_its_capabilities() {
        let engine = configured("append_labels");
        let settings = serde_yaml::from_str("limit: 1").unwrap();
        // The plugin's name is the same throughout, so nothing kept by name may
        // carry over from one request to the next.
        for settings in [None, Some(&settings)] {
            let holds = overridden(&engine, settings, &["append_labels"], None).await;
            let lacks = overridden(&engine, settings, &["read_labels"], None).await;
            assert!(has_extra_label(&run(&engine).await));
            assert!(has_extra_label(&run_entries(&engine, &holds).await));
            assert!(!has_extra_label(&run_entries(&engine, &lacks).await));
            assert!(has_extra_label(&run_entries(&engine, &holds).await));
        }
    }

    #[tokio::test]
    async fn a_disabled_plugin_does_not_shift_capabilities_to_another() {
        let yaml = format!(
            "
engine_settings: {{ dispatch: hooks }}
plugins:
  - {{ name: off, kind: greedy, mode: disabled, hooks: [{HOOK}], capabilities: [read_labels] }}
  - {{ name: lacks, kind: greedy, hooks: [{HOOK}], capabilities: [] }}
  - {{ name: holds, kind: greedy, hooks: [{HOOK}], capabilities: [append_labels] }}
"
        );
        let engine = engine(&yaml, HOOK, CmfHook::NAME, false);
        for name in ["lacks", "holds"] {
            let (_, entry) = engine.find_plugin_entries(name).remove(0);
            assert_eq!(entry.plugin_ref.plugin().config().name, name);
            let result = run_entries(&engine, &[entry]).await;
            assert_eq!(has_extra_label(&result), name == "holds");
        }
    }

    #[tokio::test]
    async fn returning_a_payload_does_not_change_what_a_plugin_may_do() {
        for held in [&["append_labels"][..], &[]] {
            let mut plugin = Greedy::new(config("p", &["append_labels"]), CmfHook::NAME);
            plugin.rewrites = true;
            let plugin = Arc::new(plugin);
            let engine = PolicyEngine::default();
            engine
                .register_raw::<CmfHook>(plugin.clone(), config("p", held), plugin)
                .unwrap();

            let extensions = request(SecurityExtension::default());
            let (result, _) = engine.invoke::<CmfHook>(message(), extensions, None).await;

            assert!(result.payload_modified);
            assert_eq!(has_extra_label(&result), !held.is_empty());
        }
    }

    /// Run one global step list whose only plugin holds these capabilities.
    async fn step_list<H: HookTypeDef>(
        hook: &'static str,
        capability: &str,
        steps: &str,
        payload: H::Payload,
    ) -> bool {
        let yaml = format!(
            "
engine_settings: {{ dispatch: policy }}
plugins:
  - {{ name: p, kind: greedy, hooks: [{hook}], capabilities: [{capability}] }}
global:
  {steps}
routes:
  - tool: t
"
        );
        let engine = engine(&yaml, hook, H::NAME, false);
        let extensions = request(SecurityExtension::default());
        let (result, _) = engine
            .invoke_named::<H>(hook, payload, extensions, None)
            .await;
        assert!(result.continue_processing, "{:?}", result.violation);
        assert_eq!(result.decision_log.steps().len(), 1, "the plugin runs");
        has_extra_label(&result)
    }

    /// A revocation check, a metadata source, a delegator and an approver only
    /// answer a question. What they do to the request goes to whoever asked, so
    /// an application that runs the hook itself gets it back.
    #[tokio::test]
    async fn only_the_caller_of_a_question_hook_gets_its_changes() {
        for (hook, family) in [
            ("revocation.check", RevocationHook::NAME),
            ("metadata.fetch", MetadataFetchHook::NAME),
            ("token.delegate", TokenDelegateHook::NAME),
            ("elicit", ElicitationHook::NAME),
        ] {
            let yaml = format!(
                "
engine_settings: {{ dispatch: hooks }}
plugins:
  - {{ name: p, kind: greedy, hooks: [{hook}], capabilities: [append_labels] }}
"
            );
            let engine = engine(&yaml, hook, family, false);
            let extensions = request(SecurityExtension::default());
            let payload = Box::new(message());
            let (result, _) = engine.invoke_by_name(hook, payload, extensions, None).await;
            assert!(has_extra_label(&result), "{hook}");
        }

        let yaml = "
engine_settings: { dispatch: policy }
plugins:
  - { name: p, kind: greedy, hooks: [revocation.check], capabilities: [append_labels] }
global:
  revocation: [p]
routes:
  - tool: t
";
        let engine = engine(yaml, "revocation.check", RevocationHook::NAME, false);
        let sent = request(SecurityExtension {
            subject: Some(alice()),
            ..Default::default()
        });
        let (result, _) = engine
            .invoke_named::<CmfHook>(HOOK, message(), sent, None)
            .await;
        assert!(result.continue_processing, "{:?}", result.violation);
        assert!(!has_extra_label(&result));
    }

    #[tokio::test]
    async fn a_step_holds_what_the_policy_gives_its_plugin() {
        let identity = [
            "authentication: [p]",
            "authentication: [{ name: p, config: { limit: 1 } }]",
            "authentication: [{ first_applicable: { fills: subject, steps: [{ id: only, do: [p] }] } }]",
        ];
        let revocation = [
            "revocation: [p]",
            "revocation: [{ name: p, config: { limit: 1 } }]",
        ];
        for (capability, holds) in [("append_labels", true), ("read_labels", false)] {
            for steps in identity {
                let token = IdentityPayload::new("token", TokenSource::Bearer);
                let labelled =
                    step_list::<IdentityHook>("identity.resolve", capability, steps, token).await;
                assert_eq!(labelled, holds, "{steps}");
            }
            for steps in revocation {
                let check = RevocationCheck::new(CheckPoint::BeforeDispatch, []);
                let labelled =
                    step_list::<RevocationHook>("revocation.check", capability, steps, check).await;
                assert_eq!(labelled, holds, "{steps}");
            }
        }
    }
}

// =====================================================================
// Denials
// =====================================================================

mod denials {
    use super::*;

    #[tokio::test]
    async fn a_denied_request_keeps_its_credentials() {
        let mut plugin = Greedy::new(config("p", &[]), CmfHook::NAME);
        plugin.denies = true;
        let plugin = Arc::new(plugin);
        let engine = PolicyEngine::default();
        engine
            .register_raw::<CmfHook>(plugin.clone(), config("p", &[]), plugin)
            .unwrap();
        let inbound = RawInboundToken::new(
            "inbound",
            Credential::Header {
                name: "Authorization".to_owned(),
            },
            TokenKind::Jwt,
        );
        let key = DelegationKey::new(DelegationMode::OnBehalfOfUser, "backend", Vec::new());
        let minted =
            RawDelegatedToken::new("minted", "Authorization", "backend", Vec::new(), Utc::now());
        let sent = Extensions {
            raw_credentials: Some(Arc::new(RawCredentialsExtension {
                inbound_tokens: HashMap::from([(TokenRole::User, inbound)]),
                delegated_tokens: HashMap::from([(key.clone(), minted)]),
                delegation_unmet: true,
            })),
            ..request(SecurityExtension::default())
        };

        let (result, _) = engine.invoke::<CmfHook>(message(), sent, None).await;

        assert!(!result.continue_processing);
        let extensions = result.modified_extensions.expect("extensions");
        let raw = extensions.raw_credentials.expect("credentials");
        assert_eq!(*raw.inbound_tokens[&TokenRole::User].token, "inbound");
        assert_eq!(*raw.delegated_tokens[&key].token, "minted");
        assert!(raw.delegation_unmet);
    }
}
