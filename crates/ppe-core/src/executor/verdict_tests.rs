// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Random pipelines, compared with the documented meaning of `mode` and
//! `on_error`.
//!
//! The expectation is worked out here from the plugins' scripts alone, so that
//! a change to how the executor rules on a plugin cannot change it too.

use std::any::Any;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use tokio_util::task::TaskTracker;

use super::{ErasedResultFields, Executor, ExecutorConfig, PipelineResult};
use crate::context::PluginContext;
use crate::decision::{PluginAction, Verdict};
use crate::error::{PluginError, PluginViolation};
use crate::hooks::adapter::TypedHandlerAdapter;
use crate::hooks::payload::{Extensions, PluginPayload};
use crate::hooks::trait_def::{HookHandler, PluginResult};
use crate::http_hook::{HttpHook, HttpPayload};
use crate::plugin::{OnError, Plugin, PluginConfig, PluginMode};
use crate::registry::{AnyHookHandler, HookEntry, PluginRef};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending {
    Allows,
    Denies {
        says_why: bool,
    },
    Fails {
        /// Whether the error says that the plugin denies, which must count as if
        /// a result had said it.
        says_it_denies: bool,
    },
    NeverEnds,
    Panics,
    ReturnsAnotherType,
}

#[derive(Clone, Debug)]
struct Scripted {
    /// What the plugin is registered with.
    config: PluginConfig,
    /// What the plugin says about itself, which must not count.
    claimed: PluginConfig,
    ending: Ending,
    /// Whether the result also carries a payload.
    rewrites: bool,
    /// Whether it also carries extensions.
    extends: bool,
}

impl Plugin for Scripted {
    #[allow(
        clippy::misnamed_getters,
        reason = "only what the plugin is registered with may count"
    )]
    fn config(&self) -> &PluginConfig {
        &self.claimed
    }
}

#[async_trait::async_trait]
impl AnyHookHandler for Scripted {
    async fn invoke(
        &self,
        _payload: &dyn PluginPayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> Result<Box<dyn Any + Send + Sync>, Box<PluginError>> {
        let violation = match self.ending {
            Ending::Allows => None,
            Ending::Denies { says_why } => {
                says_why.then(|| PluginViolation::new("scripted", "a reason"))
            },
            Ending::Fails { says_it_denies } => {
                let plugin_name = self.config.name.clone();
                return Err(Box::new(if says_it_denies {
                    PluginError::Violation {
                        plugin_name,
                        violation: PluginViolation::new("scripted", "a reason"),
                    }
                } else {
                    PluginError::Timeout {
                        plugin_name,
                        timeout_ms: 0,
                        proto_error_code: None,
                    }
                }));
            },
            Ending::NeverEnds => std::future::pending().await,
            Ending::Panics => panic!("the plugin panicked"),
            Ending::ReturnsAnotherType => return Ok(Box::new("not a result")),
        };
        Ok(Box::new(ErasedResultFields {
            continue_processing: self.ending == Ending::Allows,
            modified_payload: self
                .rewrites
                .then(|| -> Box<dyn PluginPayload> { Box::new(HttpPayload) }),
            modified_extensions: self.extends.then(|| extensions.cow_copy()),
            violation,
            published_session: None,
        }))
    }

    fn hook_type_name(&self) -> &'static str {
        "test_hook"
    }
}

fn pipeline() -> impl Strategy<Value = Vec<Scripted>> {
    const MODES: [PluginMode; 6] = [
        PluginMode::Sequential,
        PluginMode::Transform,
        PluginMode::Audit,
        PluginMode::Concurrent,
        PluginMode::FireAndForget,
        PluginMode::Disabled,
    ];
    const SETTINGS: [OnError; 3] = [OnError::Fail, OnError::Ignore, OnError::Disable];
    let ending = prop_oneof![
        4 => Just(Ending::Allows),
        1 => any::<bool>().prop_map(|says_why| Ending::Denies { says_why }),
        1 => any::<bool>().prop_map(|says_it_denies| Ending::Fails { says_it_denies }),
        1 => Just(Ending::NeverEnds),
        1 => Just(Ending::Panics),
        1 => Just(Ending::ReturnsAnotherType),
    ];
    let plugin = (
        proptest::sample::select(&MODES[..]),
        proptest::sample::select(&SETTINGS[..]),
        proptest::sample::select(&MODES[..]),
        proptest::sample::select(&SETTINGS[..]),
        ending,
        any::<bool>(),
        any::<bool>(),
    );
    proptest::collection::vec(plugin, 0..7).prop_map(|plugins| {
        plugins
            .into_iter()
            .enumerate()
            .map(
                |(index, (mode, on_error, says_mode, says_on_error, ending, rewrites, extends))| {
                    Scripted {
                        config: PluginConfig {
                            name: format!("p{index}"),
                            mode,
                            on_error,
                            ..Default::default()
                        },
                        claimed: PluginConfig {
                            name: format!("p{index}"),
                            mode: says_mode,
                            on_error: says_on_error,
                            ..Default::default()
                        },
                        ending,
                        rewrites,
                        extends,
                    }
                },
            )
            .collect()
    })
}

fn entries(plugins: &[Scripted]) -> Vec<HookEntry> {
    plugins
        .iter()
        .map(|plugin| {
            let handler = Arc::new(plugin.clone());
            HookEntry {
                plugin_ref: Arc::new(PluginRef::new(handler.clone(), plugin.config.clone())),
                handler,
            }
        })
        .collect()
}

/// What a caller can see of a pipeline's decision.
#[derive(Debug, Default, PartialEq, Eq)]
struct Seen {
    /// The plugin whose violation denies the request, and its code.
    denied_by: Option<(String, String)>,
    /// The plugins that are turned off afterwards.
    disabled: BTreeSet<String>,
    /// The plugins whose failure is reported although the pipeline went on.
    excused: Vec<String>,
    /// What the decision log says about each plugin that ran.
    steps: Vec<(String, &'static str)>,
}

impl Ending {
    /// Whether the plugin denies, and if so whether it says why.
    fn denies(self) -> Option<bool> {
        match self {
            Ending::Denies { says_why } => Some(says_why),
            Ending::Fails { says_it_denies } => says_it_denies.then_some(true),
            _ => None,
        }
    }
}

impl Scripted {
    fn has_failed(&self) -> bool {
        match self.ending {
            _ if self.ending.denies().is_some() => false,
            Ending::Allows | Ending::Denies { .. } => false,
            Ending::Fails { .. } | Ending::NeverEnds | Ending::Panics => true,
            // The audit phase asks a result only whether it denies, and takes one
            // of another type as an allow.
            Ending::ReturnsAnotherType => self.config.mode != PluginMode::Audit,
        }
    }
}

fn expected(plugins: &[Scripted]) -> Seen {
    let mut seen = Seen::default();
    for mode in [
        PluginMode::Sequential,
        PluginMode::Transform,
        PluginMode::Audit,
        PluginMode::Concurrent,
    ] {
        let blocks = matches!(mode, PluginMode::Sequential | PluginMode::Concurrent);
        for plugin in plugins.iter().filter(|p| p.config.mode == mode) {
            let name = plugin.config.name.clone();
            let on_error = plugin.config.on_error;
            let halts = blocks
                && (plugin.ending.denies().is_some()
                    || plugin.has_failed() && on_error == OnError::Fail);
            let step = match plugin.ending.denies() {
                Some(_) if blocks => "Denied",
                Some(_) => "DenyIgnored",
                _ if plugin.has_failed() => "Error",
                _ => "Allowed",
            };
            seen.steps.push((name.clone(), step));
            if halts && seen.denied_by.is_none() {
                let code = match plugin.ending {
                    ending if ending.denies() == Some(true) => "scripted",
                    Ending::Denies { .. } if mode == PluginMode::Concurrent => "concurrent_deny",
                    Ending::Denies { .. } => "plugin_deny",
                    Ending::NeverEnds => "plugin_timeout",
                    Ending::Panics => "plugin_panic",
                    _ => "plugin_error",
                };
                seen.denied_by = Some((name.clone(), code.to_owned()));
            }
            if plugin.has_failed() && !halts {
                seen.excused.push(name.clone());
                if on_error == OnError::Disable {
                    seen.disabled.insert(name);
                }
            }
            // The plugins of the concurrent phase have all started by now.
            if halts && mode == PluginMode::Sequential {
                return seen;
            }
        }
        if seen.denied_by.is_some() {
            break;
        }
    }
    seen
}

fn observed(plugins: &[Scripted], entries: &[HookEntry], result: &PipelineResult) -> Seen {
    let action = |action: &PluginAction| match action {
        PluginAction::Aborted => "Aborted",
        PluginAction::Allowed
        | PluginAction::ModifiedPayload
        | PluginAction::ModifiedExtensions => "Allowed",
        PluginAction::Denied(_) => "Denied",
        PluginAction::DenyIgnored(_) => "DenyIgnored",
        PluginAction::Error(_) => "Error",
    };
    Seen {
        denied_by: result
            .violation
            .as_ref()
            .map(|v| (v.plugin_name.clone().unwrap_or_default(), v.code.clone())),
        disabled: entries
            .iter()
            .zip(plugins)
            .filter(|(entry, plugin)| {
                entry.plugin_ref.mode() == PluginMode::Disabled
                    && plugin.config.mode != PluginMode::Disabled
            })
            .map(|(_, plugin)| plugin.config.name.clone())
            .collect(),
        excused: result
            .errors
            .iter()
            .map(|error| error.plugin_name.clone())
            .collect(),
        steps: result
            .decision_log
            .steps()
            .iter()
            .map(|step| (step.plugin_name.clone(), action(&step.action)))
            .collect(),
    }
}

/// Run random pipelines and let `compare` judge what was seen and expected.
fn run_pipelines(
    short_circuit_on_deny: bool,
    compare: impl Fn(&[Scripted], Seen, Seen) -> Result<(), TestCaseError>,
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("the runtime starts");
    let reached = RefCell::new(BTreeMap::<String, u32>::new());
    TestRunner::new(Config {
        cases: 4096,
        source_file: Some(file!()),
        ..Config::default()
    })
    .run(&pipeline(), |plugins| {
        let entries = entries(&plugins);
        let executor = Executor::new(ExecutorConfig {
            short_circuit_on_deny,
            ..Default::default()
        });
        let (result, tasks) = runtime.block_on(async {
            executor
                .execute(
                    &entries,
                    Box::new(HttpPayload),
                    Extensions::default(),
                    None,
                    &TaskTracker::new(),
                )
                .await
        });
        let expected = expected(&plugins);

        let is_denied = expected.denied_by.is_some();
        prop_assert_eq!(result.is_denied(), is_denied);
        let logged = result.decision_log.verdict().map(Verdict::is_deny);
        prop_assert_eq!(logged, Some(is_denied));
        let background = plugins
            .iter()
            .filter(|p| p.config.mode == PluginMode::FireAndForget)
            .count();
        prop_assert_eq!(tasks.len(), if is_denied { 0 } else { background });

        let code = expected.denied_by.as_ref().map(|(_, code)| code.clone());
        *reached
            .borrow_mut()
            .entry(code.unwrap_or_else(|| "allowed".to_owned()))
            .or_default() += 1;
        compare(&plugins, observed(&plugins, &entries, &result), expected)
    })
    .expect("the executor rules as documented");

    let reached = reached.into_inner();
    for outcome in [
        "allowed",
        "concurrent_deny",
        "plugin_deny",
        "plugin_error",
        "plugin_panic",
        "plugin_timeout",
        "scripted",
    ] {
        assert!(
            reached.get(outcome).copied().unwrap_or_default() > 20,
            "too few cases reach `{outcome}`: {reached:?}"
        );
    }
}

#[test]
fn a_pipeline_rules_as_mode_and_on_error_say() {
    run_pipelines(false, |_, seen, expected| {
        prop_assert_eq!(seen, expected);
        Ok(())
    });
}

/// Which concurrent plugins finish before the first denial is up to the
/// scheduler, so only what must hold for every order is compared.
#[test]
fn stopping_at_the_first_denial_changes_no_verdict() {
    run_pipelines(true, |plugins, seen, expected| {
        let names: Vec<_> = seen.steps.iter().map(|(name, _)| name).collect();
        let expected_names: Vec<_> = expected.steps.iter().map(|(name, _)| name).collect();
        prop_assert_eq!(names, expected_names);
        prop_assert!(
            seen.excused
                .iter()
                .all(|name| expected.excused.contains(name))
        );
        prop_assert!(
            seen.disabled
                .iter()
                .all(|name| expected.disabled.contains(name))
        );

        let mut cancelled = false;
        for ((name, step), (_, expected_step)) in seen.steps.iter().zip(&expected.steps) {
            cancelled |= *step == "Aborted";
            prop_assert!(
                step == expected_step || *step == "Aborted",
                "{}: {}",
                name,
                step
            );
        }
        prop_assert!(!cancelled || seen.steps.iter().any(|(_, step)| *step == "Denied"));
        if !cancelled {
            prop_assert_eq!(seen, expected);
        } else if let Some((name, _)) = seen.denied_by {
            let denier = plugins.iter().find(|p| p.config.name == name);
            let may_deny = denier.is_some_and(|p| {
                p.ending.denies().is_some()
                    || (p.has_failed() && p.config.on_error == OnError::Fail)
            });
            prop_assert!(may_deny, "{name} denied");
        }
        Ok(())
    });
}

#[derive(Clone, Debug)]
struct AnotherPayload;
crate::impl_plugin_payload!(AnotherPayload);

/// Refuses when asked a second time, and gives no reason.
#[derive(Default)]
struct RefusesLater {
    config: PluginConfig,
    asked: AtomicBool,
}

impl Plugin for RefusesLater {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

impl HookHandler<HttpHook> for RefusesLater {
    async fn handle(
        &self,
        _payload: &HttpPayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<HttpPayload> {
        PluginResult {
            continue_processing: !self.asked.swap(true, Ordering::Relaxed),
            ..PluginResult::allow()
        }
    }
}

/// How plugins are registered in practice: through the typed adapter, and
/// perhaps more than once for a hook.
#[tokio::test]
async fn a_registered_handler_denies_the_request() {
    for mode in [PluginMode::Sequential, PluginMode::Concurrent] {
        let run = async |payload: Box<dyn PluginPayload>, times: usize| {
            let config = PluginConfig {
                name: "refuses-later".to_owned(),
                mode,
                ..Default::default()
            };
            let plugin = Arc::new(RefusesLater::default());
            let entry = HookEntry {
                plugin_ref: Arc::new(PluginRef::new(plugin.clone(), config)),
                handler: Arc::new(TypedHandlerAdapter::<HttpHook, _>::new(plugin)),
            };
            let (result, _tasks) = Executor::new(ExecutorConfig::default())
                .execute(
                    &vec![entry; times],
                    payload,
                    Extensions::default(),
                    None,
                    &TaskTracker::new(),
                )
                .await;
            result.violation.map(|violation| violation.code)
        };
        assert_eq!(run(Box::new(HttpPayload), 1).await, None, "{mode:?}");
        let refused = run(Box::new(HttpPayload), 2).await;
        assert!(refused.is_some(), "a denial without a reason, {mode:?}");
        let unreadable = run(Box::new(AnotherPayload), 1).await;
        assert_eq!(unreadable.as_deref(), Some("plugin_error"), "{mode:?}");
    }
}
