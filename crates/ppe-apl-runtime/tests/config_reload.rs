// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Loading a configuration on an engine that is serving requests. Each request
// has to meet one whole policy: the one in force, or the one that replaced it.

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "test and example code"
)]

use std::sync::{Arc, Mutex};

use praxis_policy_apl_runtime::{AplOptions, register_apl};

use praxis_policy_core::cmf::constants::HOOK_CMF_TOOL_PRE_INVOKE;
use praxis_policy_core::cmf::{CmfHook, Message, MessagePayload, Role};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::hooks::payload::{Extensions, MetaExtension};
use praxis_policy_core::visitor::{ConfigVisitor, VisitorError};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

const DENY_PAY: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - tool: pay
    authorization:
      pre_invocation: ["deny"]
"#;

const ALLOW_PAY: &str = r#"
engine_settings:
  dispatch: policy
routes:
  - tool: pay
    authorization:
      pre_invocation: ["allow"]
"#;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn a_request_during_a_reload_meets_the_policy_in_force() {
    let engine = Arc::new(PolicyEngine::default());
    let during = Arc::new(Mutex::new(Vec::new()));
    engine.register_visitor(Arc::new(CallsPay(Arc::clone(&during))));
    register_apl(&engine, AplOptions::in_process());
    engine.load_config_yaml(DENY_PAY).expect("it loads");
    during.lock().unwrap().clear();

    engine.load_config_yaml(DENY_PAY).expect("it reloads");

    assert_eq!(
        *during.lock().unwrap(),
        [false],
        "both policies deny the call, so no moment of the reload may allow it"
    );
    assert!(!is_allowed(&engine));
}

#[test]
fn a_reload_replaces_the_policy() {
    let engine = Arc::new(PolicyEngine::default());
    register_apl(&engine, AplOptions::in_process());
    engine.load_config_yaml(DENY_PAY).expect("it loads");
    assert!(!is_allowed(&engine));

    engine.load_config_yaml(ALLOW_PAY).expect("it reloads");

    assert!(is_allowed(&engine));
}

#[test]
fn a_reload_that_fails_keeps_the_policy_in_force() {
    let engine = Arc::new(PolicyEngine::default());
    register_apl(&engine, AplOptions::in_process());
    engine.load_config_yaml(DENY_PAY).expect("it loads");

    for broken in [
        DENY_PAY.replace("deny", "require(subject.id =="),
        format!(
            "{ALLOW_PAY}  - tool: refund\n    authorization:\n      pre_invocation: [\"require(\"]\n"
        ),
    ] {
        engine
            .load_config_yaml(&broken)
            .expect_err("the expression does not parse");

        assert!(!is_allowed(&engine), "still denied after loading {broken}");
    }

    engine
        .load_config_yaml(ALLOW_PAY)
        .expect("a later reload is not affected");
    assert!(is_allowed(&engine));
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Calls `pay` from another thread once a load has visited every section.
struct CallsPay(Arc<Mutex<Vec<bool>>>);

impl ConfigVisitor for CallsPay {
    fn name(&self) -> &str {
        "calls-pay"
    }

    fn visit_complete(&self, engine: &Arc<PolicyEngine>) -> Result<(), VisitorError> {
        let allowed = std::thread::scope(|scope| {
            scope
                .spawn(|| is_allowed(engine))
                .join()
                .expect("the call does not panic")
        });
        self.0.lock().unwrap().push(allowed);
        Ok(())
    }
}

fn is_allowed(engine: &PolicyEngine) -> bool {
    let extensions = Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_name: Some("pay".to_owned()),
            entity_type: Some("tool".to_owned()),
            ..Default::default()
        })),
        ..Default::default()
    };
    let payload = MessagePayload {
        message: Message::text(Role::User, "hi"),
    };
    let (result, _) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
        .block_on(engine.invoke_named::<CmfHook>(
            HOOK_CMF_TOOL_PRE_INVOKE,
            payload,
            extensions,
            None,
        ));
    result.continue_processing
}
