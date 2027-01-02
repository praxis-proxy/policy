// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What a step of `global` denies stays denied, whatever the steps of a default,
//! a group or a route say.

#![allow(clippy::expect_used, reason = "tests")]

use std::sync::Arc;

use praxis_policy_apl_runtime::{AplOptions, register_apl};
use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{CmfHook, Message, MessagePayload};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::extensions::{
    Extensions, HttpExtension, MetaExtension, SecurityExtension, SubjectExtension,
};
use praxis_policy_core::http_hook::{HOOK_HTTP_REQUEST, HOOK_HTTP_RESPONSE, HttpHook, HttpPayload};

/// Entity type, the selector of a route for `pay`, others that match it too,
/// and the hooks before and after the call.
const ENTITIES: [(&str, &[&str], [&str; 2]); 5] = [
    (
        "tool",
        &["pay", "[other, pay]", "'pa*'", "'*'"],
        ["cmf.tool_pre_invoke", "cmf.tool_post_invoke"],
    ),
    (
        "prompt",
        &["pay", "[other, pay]", "'pa*'", "'*'"],
        ["cmf.prompt_pre_invoke", "cmf.prompt_post_invoke"],
    ),
    (
        "resource",
        &["pay", "[other, pay]", "'pa*'", "'*'"],
        ["cmf.resource_pre_fetch", "cmf.resource_post_fetch"],
    ),
    (
        "llm",
        &["pay", "[other, pay]", "'pa*'", "'*'"],
        ["cmf.llm_input", "cmf.llm_output"],
    ),
    (
        "http",
        &["/pay", "{ path_prefix: / }", "{ path: /pay, method: GET }"],
        [HOOK_HTTP_REQUEST, HOOK_HTTP_RESPONSE],
    ),
];

/// The reason a call by this subject is denied for, or `None` if it goes on.
async fn denied_for(
    engine: &PolicyEngine,
    entity: &str,
    hook: &str,
    scope: Option<&str>,
    subject: &str,
) -> Option<String> {
    let http = [HOOK_HTTP_REQUEST, HOOK_HTTP_RESPONSE].contains(&hook);
    let meta = MetaExtension {
        entity_type: Some(entity.to_owned()),
        entity_name: Some(if http { "*" } else { "pay" }.to_owned()),
        scope: scope.map(str::to_owned),
        ..MetaExtension::default()
    };
    let caller = SubjectExtension {
        id: Some(subject.to_owned()),
        ..SubjectExtension::default()
    };
    let extensions = Extensions {
        meta: Some(Arc::new(meta)),
        http: Some(Arc::new(HttpExtension {
            method: Some("GET".to_owned()),
            path: Some("/pay".to_owned()),
            ..HttpExtension::default()
        })),
        security: Some(Arc::new(SecurityExtension {
            subject: Some(caller),
            ..SecurityExtension::default()
        })),
        ..Extensions::default()
    };
    let result = if http {
        engine
            .invoke_named::<HttpHook>(hook, HttpPayload, extensions, None)
            .await
            .0
    } else {
        let payload = MessagePayload {
            message: Message::text(Role::User, "hi"),
        };
        engine
            .invoke_named::<CmfHook>(hook, payload, extensions, None)
            .await
            .0
    };
    (!result.continue_processing)
        .then(|| result.violation.expect("a denial has a violation").reason)
}

#[tokio::test]
async fn no_route_lifts_a_denial_of_the_global_policy() {
    for (entity, selectors, hooks) in ENTITIES {
        for (hook, phase) in hooks.into_iter().zip(["pre_invocation", "post_invocation"]) {
            let steps = |step: &str| format!("authorization: {{ {phase}: [\"{step}\"] }}");
            // The first two have no route at all.
            let mut requests = vec![
                (String::new(), None, false),
                (String::new(), Some("eu"), false),
            ];
            for selector in selectors {
                for (scope, groups) in [(None, "team"), (Some("eu"), "[idle, team]")] {
                    let meta = scope.map_or(String::new(), |s| format!("meta: {{ scope: {s} }}"));
                    let route =
                        format!("  - {entity}: {selector}\n    {meta}\n    groups: {groups}\n");
                    for asked in [None, Some("eu"), Some("us")] {
                        let matches = scope.is_none() || scope == asked;
                        requests.push((route.clone(), asked, matches));
                    }
                }
            }
            for (route, scope, matches) in &requests {
                // Where a more specific policy can stand, and what it says.
                for place in ["default", "group", "route"] {
                    for (step, own) in [("allow", None), ("deny('own')", Some("own"))] {
                        let own_steps = steps(step);
                        let at = |here: &str, or: &str| {
                            if place == here {
                                own_steps.clone()
                            } else {
                                or.to_owned()
                            }
                        };
                        let body = if place == "route" && !route.is_empty() {
                            format!("    {own_steps}\n")
                        } else {
                            String::new()
                        };
                        let yaml = format!(
                            "engine_settings: {{ dispatch: policy }}\nglobal:\n  {}\n  defaults:\n    \
                             {entity}:\n      {}\ngroups:\n  idle: {{}}\n  team:\n    {}\n{}{route}{body}",
                            steps("subject.id == 'mallory': deny('global')"),
                            at("default", &steps("allow")),
                            at("group", &steps("allow")),
                            if route.is_empty() { "" } else { "routes:\n" },
                        );
                        let engine = Arc::new(PolicyEngine::default());
                        register_apl(&engine, AplOptions::in_process());
                        engine
                            .load_config_yaml(&yaml)
                            .map_err(|e| format!("{e}\n{yaml}"))
                            .expect("it loads");
                        engine.initialize().await.expect("it starts");

                        let mallory = denied_for(&engine, entity, hook, *scope, "mallory").await;
                        assert_eq!(
                            mallory.as_deref(),
                            Some("global"),
                            "{hook} {scope:?}\n{yaml}"
                        );

                        // The more specific policy does run for a caller that
                        // `global` lets pass, so it had its chance above.
                        let applies = match place {
                            "route" | "group" => *matches,
                            _ => *matches || entity != "http",
                        };
                        let alice = denied_for(&engine, entity, hook, *scope, "alice").await;
                        let own = own.filter(|_| applies);
                        assert_eq!(alice.as_deref(), own, "{hook} {scope:?}\n{yaml}");
                    }
                }
            }
        }
    }
}

/// Every layer denies the callers of the layers before it as well as its own, so
/// the reason names the first layer that ran for each caller.
#[tokio::test]
async fn the_layers_of_a_policy_run_from_general_to_specific() {
    for (entity, selectors, hooks) in ENTITIES {
        for (hook, phase) in hooks.into_iter().zip(["pre_invocation", "post_invocation"]) {
            let layer = |callers: &[&str], reason: &str| {
                let steps: Vec<String> = callers
                    .iter()
                    .map(|caller| format!("\"subject.id == '{caller}': deny('{reason}')\""))
                    .collect();
                format!("authorization: {{ {phase}: [{}] }}", steps.join(", "))
            };
            let yaml = format!(
                "engine_settings: {{ dispatch: policy }}
global:
  {}
  defaults:
    {entity}:
      {}
groups:
  first:
    {}
  second:
    {}
routes:
  - {entity}: {}
    groups: [first, second]
    {}
",
                layer(&["a"], "global"),
                layer(&["a", "b"], "default"),
                layer(&["a", "b", "c"], "first group"),
                layer(&["a", "b", "c", "d"], "second group"),
                selectors.first().expect("a selector"),
                layer(&["a", "b", "c", "d", "e"], "route"),
            );
            let engine = Arc::new(PolicyEngine::default());
            register_apl(&engine, AplOptions::in_process());
            engine.load_config_yaml(&yaml).expect("it loads");
            engine.initialize().await.expect("it starts");
            for (caller, reason) in [
                ("a", Some("global")),
                ("b", Some("default")),
                ("c", Some("first group")),
                ("d", Some("second group")),
                ("e", Some("route")),
                ("f", None),
            ] {
                let denied = denied_for(&engine, entity, hook, None, caller).await;
                assert_eq!(denied.as_deref(), reason, "{caller} at {hook}\n{yaml}");
            }
        }
    }
}

/// `replace_inherited` drops steps that a route inherits in the block it stands
/// in, not the `authorization:` steps.
#[tokio::test]
async fn a_route_that_replaces_inherited_steps_keeps_the_policy_of_global() {
    for block in [
        "authentication",
        "rate_limits",
        "revocation",
        "credential_bind",
    ] {
        // One policy with steps in both phases, each with a reason of its own.
        let yaml = format!(
            "engine_settings: {{ dispatch: policy }}
global:
  authorization:
    pre_invocation: [\"subject.id == 'mallory': deny('before')\"]
    post_invocation: [\"subject.id == 'mallory': deny('after')\"]
routes:
  - tool: pay
    {block}: {{ steps: [], replace_inherited: true }}
    authorization: {{ pre_invocation: [allow], post_invocation: [allow] }}
"
        );
        let engine = Arc::new(PolicyEngine::default());
        register_apl(&engine, AplOptions::in_process());
        engine.load_config_yaml(&yaml).expect("it loads");
        engine.initialize().await.expect("it starts");
        for (hook, reason) in [
            ("cmf.tool_pre_invoke", "before"),
            ("cmf.tool_post_invoke", "after"),
        ] {
            let mallory = denied_for(&engine, "tool", hook, None, "mallory").await;
            assert_eq!(mallory.as_deref(), Some(reason), "{block} at {hook}");
            let alice = denied_for(&engine, "tool", hook, None, "alice").await;
            assert_eq!(alice, None, "{block} at {hook}");
        }
    }
}

/// `global` is installed for the types a route can name. Any other has no policy
/// of its own either, so the request must not go on.
#[tokio::test]
async fn an_entity_type_that_global_does_not_cover_is_denied() {
    let engine = Arc::new(PolicyEngine::default());
    register_apl(&engine, AplOptions::in_process());
    engine
        .load_config_yaml(
            "engine_settings: { dispatch: policy }\nglobal: { authorization: { pre_invocation: [allow] } }",
        )
        .expect("it loads");
    engine.initialize().await.expect("it starts");

    for (entity, _, [before, _]) in ENTITIES {
        let known = denied_for(&engine, entity, before, None, "alice").await;
        assert_eq!(known, None, "{entity}");
        for unknown in ["agent", &entity.to_uppercase()] {
            for hook in ENTITIES.iter().flat_map(|(.., hooks)| hooks) {
                let reason = denied_for(&engine, unknown, hook, None, "alice").await;
                assert!(
                    reason.is_some_and(|reason| reason.contains("entity_type")),
                    "{unknown} at {hook}"
                );
            }
        }
    }
}
