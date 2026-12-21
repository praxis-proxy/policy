// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `PluginFactory` impl for the quota plugin. Operators declare it in PPE
// YAML as:
//
//     plugins:
//       - name: token-quota
//         kind: quota/limitador
//         hooks: [cmf.llm_input, cmf.llm_output]
//         # All three are required. read_subject/read_claims: without them the
//         # identity is filtered to None, which now denies (see
//         # allow_unauthenticated). perform_http: the check and debit are
//         # outbound calls through the host transport; withholding it denies
//         # every metered request, regardless of on_error.
//         capabilities: [read_subject, read_claims, perform_http]
//         config:
//           endpoint: https://limitador.grid-system.svc:8443
//           namespace: grid-tokens
//           identity_claim: sub      # must be a verified, always-present claim
//           on_error: deny           # transport failures fail closed (the default)
//           allow_unauthenticated: false  # a request with no identity denies (the default)
//           # insecure_http: true    # only for a localhost/demo Limitador with no TLS
//
// The two hook points are registered from code, so the operator's `hooks:`
// list is documentation, not a lever.
//
// Deployment note: the check and debit run through the host HTTP transport,
// which enforces the host's egress policy. Limitador is usually an in-cluster
// Service on a private (RFC 1918) ClusterIP, and a transport that blocks
// private destinations by default refuses every call, which denies with
// `quota.egress_denied`. Ensure the host transport permits the Limitador
// address.

use std::sync::Arc;

use praxis_policy_core::cmf::CmfHook;
use praxis_policy_core::cmf::constants::{HOOK_CMF_LLM_INPUT, HOOK_CMF_LLM_OUTPUT};
use praxis_policy_core::error::PluginError;
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::TypedHandlerAdapter;
use praxis_policy_core::plugin::{OnError, PluginConfig, PluginMode};
use praxis_policy_core::registry::AnyHookHandler;

use super::handlers::{Quota, QuotaCheck, QuotaReport};

/// The `kind:` string operators write in PPE YAML. Namespaced (`quota/…`) so a
/// second quota backend can register its own kind alongside this Limitador one.
pub const KIND: &str = "quota/limitador";

/// Factory for `kind: quota/limitador`. Builds one shared [`Quota`] core and registers
/// the check on `cmf.llm_input` and the debit on `cmf.llm_output`.
pub struct QuotaFactory;

impl PluginFactory for QuotaFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        check_dispatch(config)?;
        let core = Arc::new(Quota::new(config.clone())?);

        let check: Arc<dyn AnyHookHandler> = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(
            Arc::new(QuotaCheck::new(Arc::clone(&core))),
        ));
        let report: Arc<dyn AnyHookHandler> = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(
            Arc::new(QuotaReport::new(Arc::clone(&core))),
        ));

        Ok(PluginInstance {
            plugin: core,
            handlers: vec![(HOOK_CMF_LLM_INPUT, check), (HOOK_CMF_LLM_OUTPUT, report)],
        })
    }
}

/// Refuse a `mode` or `on_error` that would admit a request the quota refused
/// or could not check, as the rate limiter does.
fn check_dispatch(config: &PluginConfig) -> Result<(), Box<PluginError>> {
    let refusal = if config.on_error != OnError::Fail {
        format!(
            "`on_error: {}` would admit a request the quota could not check; remove it or set \
             `on_error: fail`",
            config.on_error
        )
    } else if config.mode != PluginMode::Sequential {
        format!(
            "`mode: {}` cannot enforce a quota; remove it or set `mode: sequential`",
            config.mode
        )
    } else {
        return Ok(());
    };
    Err(PluginError::Config {
        message: format!("plugin '{}' (quota): {refusal}", config.name),
    }
    .boxed())
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "tests inspect factory output"
)]
mod tests {
    use super::*;

    fn cfg(config: serde_json::Value) -> PluginConfig {
        PluginConfig {
            name: "token-quota".into(),
            kind: KIND.into(),
            hooks: vec![
                HOOK_CMF_LLM_INPUT.to_owned(),
                HOOK_CMF_LLM_OUTPUT.to_owned(),
            ],
            config: Some(config),
            ..Default::default()
        }
    }

    fn valid_config() -> serde_json::Value {
        serde_json::json!({
            "endpoint": "http://limitador.grid-system.svc:8080",
            "namespace": "grid-tokens",
            "insecure_http": true,
        })
    }

    /// The two hook points are fixed in code, so this pins that a valid
    /// config lands exactly one handler on each of `cmf.llm_input` and
    /// `cmf.llm_output`.
    #[test]
    fn registers_the_check_on_input_and_the_report_on_output() {
        let inst = QuotaFactory
            .create(&cfg(valid_config()))
            .expect("a valid config must build");
        assert_eq!(inst.handlers.len(), 2, "one check, one report");
        assert_eq!(inst.handlers[0].0, HOOK_CMF_LLM_INPUT);
        assert_eq!(inst.handlers[1].0, HOOK_CMF_LLM_OUTPUT);
    }

    /// A config missing the required `endpoint` must fail the factory
    /// rather than load a plugin that cannot key a budget.
    #[test]
    fn a_config_without_an_endpoint_fails_the_factory() {
        let err = QuotaFactory
            .create(&cfg(serde_json::json!({ "namespace": "grid-tokens" })))
            .err()
            .expect("a config with no endpoint must not build");
        assert!(
            matches!(*err, PluginError::Config { .. }),
            "expected a config error, got {err:?}"
        );
    }

    /// An absent `config:` block is a config error, not a panic.
    #[test]
    fn an_absent_config_block_fails_the_factory() {
        let bare = PluginConfig {
            name: "token-quota".into(),
            kind: KIND.into(),
            hooks: vec![HOOK_CMF_LLM_INPUT.to_owned()],
            config: None,
            ..Default::default()
        };
        let err = QuotaFactory
            .create(&bare)
            .err()
            .expect("no config block must not build");
        assert!(matches!(*err, PluginError::Config { .. }));
    }

    /// Only `mode: sequential` acts on an over-budget deny, and only
    /// `on_error: fail` denies when the check itself fails, so any other value
    /// would admit a request the quota refused or could not check.
    #[test]
    fn a_mode_or_on_error_that_cannot_enforce_fails_the_factory() {
        for mode in [
            PluginMode::Audit,
            PluginMode::Transform,
            PluginMode::FireAndForget,
            PluginMode::Concurrent,
            PluginMode::Disabled,
        ] {
            let mut c = cfg(valid_config());
            c.mode = mode;
            let err = QuotaFactory
                .create(&c)
                .err()
                .expect("a non-sequential mode must not build");
            assert!(
                err.to_string().contains(&format!("`mode: {mode}`")),
                "{mode}: {err}"
            );
        }
        for on_error in [OnError::Ignore, OnError::Disable] {
            let mut c = cfg(valid_config());
            c.on_error = on_error;
            let err = QuotaFactory
                .create(&c)
                .err()
                .expect("a lenient on_error must not build");
            assert!(
                err.to_string().contains(&format!("`on_error: {on_error}`")),
                "{on_error}: {err}"
            );
        }
    }
}
