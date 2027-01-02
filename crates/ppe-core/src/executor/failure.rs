// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A plugin that gave no usable result, as each phase reports it.

use std::collections::HashMap;
use std::time::Duration;

use super::ruling::Ending;
use crate::error::{PluginError, PluginViolation};

/// Why a plugin gave no usable result, and how that reads to a caller.
pub(super) struct Failure {
    /// The violation code when this halts the pipeline.
    code: &'static str,
    pub(super) ending: Ending,
    pub(super) error: Box<PluginError>,
    /// The violation reason when this halts the pipeline.
    reason: String,
    /// What the decision log says about the plugin.
    pub(super) record: String,
    /// What a plugin is disabled after.
    pub(super) what: &'static str,
}

impl Failure {
    /// The handler returned an error.
    pub(super) fn returned(plugin_name: &str, error: Box<PluginError>) -> Self {
        Self {
            code: "plugin_error",
            ending: Ending::Failed,
            reason: format!("Plugin '{plugin_name}' failed: {error}"),
            record: error.to_string(),
            what: "error",
            error,
        }
    }

    /// The handler returned a result that the executor cannot read, for the
    /// reason `why`.
    pub(super) fn unreadable(plugin_name: &str, why: &str) -> Self {
        let error = execution(plugin_name, format!("handler {why}"), None);
        Self::returned(plugin_name, error)
    }

    /// The handler used up its time.
    pub(super) fn timed_out(plugin_name: &str, budget: Duration) -> Self {
        Self {
            code: "plugin_timeout",
            ending: Ending::Failed,
            error: Box::new(PluginError::Timeout {
                plugin_name: plugin_name.to_owned(),
                timeout_ms: u64::try_from(budget.as_millis()).unwrap_or(u64::MAX),
                proto_error_code: None,
            }),
            reason: format!("Plugin '{plugin_name}' timed out"),
            record: "timed out".to_owned(),
            what: "timeout",
        }
    }

    /// The handler panicked.
    pub(super) fn panicked(plugin_name: &str, panic: &str) -> Self {
        Self {
            code: "plugin_panic",
            ending: Ending::Failed,
            error: execution(
                plugin_name,
                format!("task panicked: {panic}"),
                Some("panic"),
            ),
            reason: format!("Plugin '{plugin_name}' task panicked: {panic}"),
            record: format!("task panicked: {panic}"),
            what: "panic",
        }
    }

    /// The task ended and left nothing.
    pub(super) fn lost(plugin_name: &str) -> Self {
        let message = "task ended without a result".to_owned();
        Self {
            code: "executor_invariant",
            ending: Ending::Lost,
            error: execution(plugin_name, message.clone(), Some("lost")),
            reason: format!("Plugin '{plugin_name}' {message}; cannot attribute an allow"),
            record: message,
            what: "lost task",
        }
    }

    /// The violation that a caller sees when this halts the pipeline.
    pub(super) fn violation(&self, plugin_name: &str) -> PluginViolation {
        let mut violation = PluginViolation::new(self.code, self.reason.clone());
        violation.plugin_name = Some(plugin_name.to_owned());
        violation
    }
}

fn execution(plugin_name: &str, message: String, code: Option<&str>) -> Box<PluginError> {
    Box::new(PluginError::Execution {
        plugin_name: plugin_name.to_owned(),
        message,
        source: None,
        code: code.map(str::to_owned),
        details: HashMap::new(),
        proto_error_code: None,
    })
}
