// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::HashMap;
use std::sync::Arc;

use praxis_policy_apl_cmf::constants::DETAIL_HTTP_STATUS;
use praxis_policy_core::cmf::{CmfHook, MessagePayload};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::crypto::IntervalLog;
use praxis_policy_core::error::{PluginError, PluginViolation};
use praxis_policy_core::factory::PluginInstance;
use praxis_policy_core::hooks::{Extensions, HookHandler, PluginResult, TypedHandlerAdapter};
use praxis_policy_core::host::HostServices as _;
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use praxis_policy_core::ratelimit_hook::{HOOK_RATELIMIT_LLM_INPUT, HOOK_RATELIMIT_LLM_OUTPUT};
use serde::{Deserialize, Serialize};

use super::backend::{
    AdmissionBackend, AdmissionBackendError, AdmissionIdentity, AdmissionRead, AdmissionState,
    ResourceDimensions, Subject,
};
use super::config::{BudgetConfig, MissingDimensionMode, OnErrorMode};
use super::factory::config_error;
use super::subjects::{BindError, BoundSubjects, bind_resource, bind_subjects};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The read returned `deny`. HTTP 429.
pub const CODE_EXHAUSTED: &str = "budget.exhausted";

/// A permanent read failure, or a transient one under `on_error: deny`. HTTP 503.
pub const CODE_BACKEND_UNAVAILABLE: &str = "budget.backend_unavailable";

/// The request names no model (HTTP 400), or the gateway produced no
/// provider (HTTP 503).
pub const CODE_RESOURCE_MISSING: &str = "budget.resource_missing";

/// The identity carries more groups than the binding's `max`. HTTP 403.
pub const CODE_TOO_MANY_GROUPS: &str = "budget.too_many_groups";

/// A group value `normalize()` refuses. HTTP 403.
pub const CODE_GROUP_REJECTED: &str = "budget.group_rejected";

/// A group source holding something other than a string or a list of
/// strings. HTTP 403.
pub const CODE_GROUP_UNSUPPORTED: &str = "budget.group_unsupported";

const STATUS_BAD_REQUEST: i64 = 400;

const STATUS_FORBIDDEN: i64 = 403;

const STATUS_TOO_MANY_REQUESTS: i64 = 429;

const STATUS_SERVICE_UNAVAILABLE: i64 = 503;

/// Local-state key carrying the report from the input read to the output hook.
const REPORT_KEY: &str = "budget.report";

/// A misconfigured `IdP` or an outage repeats on every request, so each alarm
/// logs at most once per interval with a count of the ones held back.
const ALARM_INTERVAL_SECS: u64 = 60; // 1 minute

// -----------------------------------------------------------------------------
// Report
// -----------------------------------------------------------------------------

/// The values an admission read used, reported so the host stamps the usage
/// event from them rather than resolving identity again.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AdmissionReport {
    /// The resource the read was keyed on.
    pub resource: ResourceDimensions,
    /// The folded state, or `None` when a transient failure was admitted
    /// under `on_error: allow`.
    pub state: Option<AdmissionState>,
    /// The subjects the read was keyed on.
    pub subjects: Vec<Subject>,
    /// The tenant the read was keyed on.
    pub tenant: String,
}

// -----------------------------------------------------------------------------
// Admission
// -----------------------------------------------------------------------------

/// Builds the plugin instance, registering both hooks whatever `hooks:` says.
pub(super) fn instance(
    config: PluginConfig,
    settings: BudgetConfig,
    backend: Arc<dyn AdmissionBackend>,
) -> Result<PluginInstance, Box<PluginError>> {
    let tenant = settings
        .identity
        .tenant_value()
        .ok_or_else(|| config_error(&config.name, "budget: identity.tenant must be a `value:`"))?
        .to_owned();
    let core = Arc::new(Admission {
        alarms: Alarms::default(),
        backend,
        config,
        settings,
        tenant,
    });
    let plugin: Arc<dyn Plugin> = core.clone();
    Ok(PluginInstance {
        plugin,
        handlers: vec![
            (
                HOOK_RATELIMIT_LLM_INPUT,
                Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::new(
                    CheckHandler(Arc::clone(&core)),
                ))),
            ),
            (
                HOOK_RATELIMIT_LLM_OUTPUT,
                Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::new(
                    ReportHandler(core),
                ))),
            ),
        ],
    })
}

struct Admission {
    alarms: Alarms,
    backend: Arc<dyn AdmissionBackend>,
    config: PluginConfig,
    settings: BudgetConfig,
    tenant: String,
}

struct Alarms {
    all_keys_missed: IntervalLog,
    attribution_incomplete: IntervalLog,
    group_denied: IntervalLog,
    read_error: IntervalLog,
    resource_incomplete: IntervalLog,
}

impl Default for Alarms {
    fn default() -> Self {
        Self {
            all_keys_missed: IntervalLog::new(ALARM_INTERVAL_SECS),
            attribution_incomplete: IntervalLog::new(ALARM_INTERVAL_SECS),
            group_denied: IntervalLog::new(ALARM_INTERVAL_SECS),
            read_error: IntervalLog::new(ALARM_INTERVAL_SECS),
            resource_incomplete: IntervalLog::new(ALARM_INTERVAL_SECS),
        }
    }
}

impl Plugin for Admission {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

impl Admission {
    async fn admit(
        &self,
        extensions: &Extensions,
    ) -> Result<AdmissionReport, Box<PluginViolation>> {
        let resource = self.resource(extensions)?;
        let bound = self.subjects(extensions)?;
        let complete = bound.gaps.is_empty();
        let identity = AdmissionIdentity {
            subjects: bound.subjects,
            tenant: self.tenant.clone(),
        };

        let state = match self.read(&identity, &resource, extensions).await {
            Ok(read) => Some(self.decide(read, complete)?),
            Err(error) => self.on_read_error(&error)?,
        };

        Ok(AdmissionReport {
            resource,
            state,
            subjects: identity.subjects,
            tenant: identity.tenant,
        })
    }

    /// Bounds the read by the host's invocation deadline, when one is set: an
    /// expiry here is a transient failure that `on_error` decides. The
    /// executor's `plugin_timeout` is not visible here, so when it is shorter
    /// it fires first and denies with `plugin_timeout` regardless.
    async fn read(
        &self,
        identity: &AdmissionIdentity,
        resource: &ResourceDimensions,
        extensions: &Extensions,
    ) -> Result<AdmissionRead, AdmissionBackendError> {
        let check = self.backend.check(identity, resource);
        let Some(remaining) = extensions.remaining_invocation_time() else {
            return check.await;
        };
        tokio::time::timeout(remaining, check)
            .await
            .unwrap_or_else(|_elapsed| {
                Err(AdmissionBackendError::Transient(
                    "the invocation deadline expired before the read completed".to_owned(),
                ))
            })
    }

    fn resource(
        &self,
        extensions: &Extensions,
    ) -> Result<ResourceDimensions, Box<PluginViolation>> {
        let bound = bind_resource(extensions);
        if !bound.missing_model && !bound.missing_provider {
            return Ok(bound.dimensions);
        }

        if self.settings.on_missing_dimension == MissingDimensionMode::Deny {
            return Err(if bound.missing_model {
                violation(
                    CODE_RESOURCE_MISSING,
                    "the request names no model",
                    STATUS_BAD_REQUEST,
                )
            } else {
                violation(
                    CODE_RESOURCE_MISSING,
                    "the gateway has no provider for this route",
                    STATUS_SERVICE_UNAVAILABLE,
                )
            });
        }

        if let Some(suppressed) = self.alarms.resource_incomplete.admit() {
            tracing::warn!(
                plugin = %self.config.name,
                missing_model = bound.missing_model,
                missing_provider = bound.missing_provider,
                suppressed,
                "budget.resource_incomplete: reading without a resource dimension under \
                 on_missing_dimension: allow",
            );
        }
        Ok(bound.dimensions)
    }

    fn subjects(&self, extensions: &Extensions) -> Result<BoundSubjects, Box<PluginViolation>> {
        let bound = bind_subjects(&self.settings.identity.subjects, extensions).map_err(|error| {
            if let Some(suppressed) = self.alarms.group_denied.admit() {
                tracing::warn!(plugin = %self.config.name, ?error, suppressed, "budget: groups denied");
            }
            match error {
                BindError::GroupRejected(reason) => violation(
                    CODE_GROUP_REJECTED,
                    format!("a group value was refused: {reason}"),
                    STATUS_FORBIDDEN,
                ),
                BindError::GroupUnsupported => violation(
                    CODE_GROUP_UNSUPPORTED,
                    "the group source is not a string or a list of strings",
                    STATUS_FORBIDDEN,
                ),
                BindError::TooManyGroups { count, max } => violation(
                    CODE_TOO_MANY_GROUPS,
                    format!("the identity carries {count} groups; at most {max} are allowed"),
                    STATUS_FORBIDDEN,
                ),
            }
        })?;

        if !bound.gaps.is_empty()
            && let Some(suppressed) = self.alarms.attribution_incomplete.admit()
        {
            tracing::warn!(
                plugin = %self.config.name,
                gaps = ?bound.gaps,
                suppressed,
                "budget.attribution_incomplete: reading with incomplete attribution",
            );
        }
        Ok(bound)
    }

    fn decide(
        &self,
        read: AdmissionRead,
        complete: bool,
    ) -> Result<AdmissionState, Box<PluginViolation>> {
        if read.all_keys_missed
            && complete
            && let Some(suppressed) = self.alarms.all_keys_missed.admit()
        {
            tracing::warn!(
                plugin = %self.config.name,
                suppressed,
                "budget: a fully attributed read matched no admission flag; if this persists, \
                 the gateway and the Metering Service may disagree on key material",
            );
        }

        match read.state {
            AdmissionState::Denied => Err(violation(
                CODE_EXHAUSTED,
                "the budget for this request is exhausted",
                STATUS_TOO_MANY_REQUESTS,
            )),
            state @ (AdmissionState::Allowed | AdmissionState::Over) => Ok(state),
        }
    }

    fn on_read_error(
        &self,
        error: &AdmissionBackendError,
    ) -> Result<Option<AdmissionState>, Box<PluginViolation>> {
        if let Some(suppressed) = self.alarms.read_error.admit() {
            tracing::warn!(plugin = %self.config.name, %error, suppressed, "budget.read_error");
        }
        let admit = matches!(error, AdmissionBackendError::Transient(_))
            && self.settings.on_error == OnErrorMode::Allow;
        if admit {
            return Ok(None);
        }
        Err(violation(
            CODE_BACKEND_UNAVAILABLE,
            "the budget could not be checked",
            STATUS_SERVICE_UNAVAILABLE,
        ))
    }
}

/// `ratelimit.llm_input`: reads the admission state and saves the report for
/// the output hook on the allow path.
struct CheckHandler(Arc<Admission>);

impl Plugin for CheckHandler {
    fn config(&self) -> &PluginConfig {
        &self.0.config
    }
}

impl HookHandler<CmfHook> for CheckHandler {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        match self.0.admit(extensions).await {
            Ok(report) => {
                let value = serde_json::to_value(&report).unwrap_or_default();
                ctx.set_local(REPORT_KEY, value.clone());
                with_report(value)
            },
            Err(violation) => PluginResult::deny(*violation),
        }
    }
}

/// `ratelimit.llm_output`: reports the values the input read used. Taking the
/// report means a repeated dispatch finds none.
struct ReportHandler(Arc<Admission>);

impl Plugin for ReportHandler {
    fn config(&self) -> &PluginConfig {
        &self.0.config
    }
}

impl HookHandler<CmfHook> for ReportHandler {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _extensions: &Extensions,
        ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let Some(report) = ctx.local_state.remove(REPORT_KEY) else {
            tracing::debug!(plugin = %self.0.config.name, "budget: no admission report to hand off");
            return PluginResult::allow();
        };
        with_report(report)
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

fn violation(code: &str, reason: impl Into<String>, status: i64) -> Box<PluginViolation> {
    Box::new(
        PluginViolation::new(code, reason).with_details(HashMap::from([(
            DETAIL_HTTP_STATUS.to_owned(),
            serde_json::json!(status),
        )])),
    )
}

fn with_report(report: serde_json::Value) -> PluginResult<MessagePayload> {
    let mut result = PluginResult::allow();
    result.metadata = Some(report);
    result
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests assert admission outcomes")]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use praxis_policy_core::cmf::{Message, MessagePayload, Role};
    use praxis_policy_core::context::PluginContext;
    use praxis_policy_core::extensions::{
        Extensions, LLMExtension, SecurityExtension, SubjectExtension,
    };
    use praxis_policy_core::hooks::{HookHandler as _, PluginResult};
    use praxis_policy_core::plugin::PluginConfig;
    use serde_json::{Value, json};

    use super::{
        Admission, AdmissionReport, Alarms, CODE_BACKEND_UNAVAILABLE, CODE_EXHAUSTED,
        CODE_GROUP_REJECTED, CODE_GROUP_UNSUPPORTED, CODE_RESOURCE_MISSING, CODE_TOO_MANY_GROUPS,
        CheckHandler, REPORT_KEY, ReportHandler,
    };
    use crate::plugins::budget::backend::stub::{Level, StubBackend};
    use crate::plugins::budget::backend::{
        AdmissionBackendError, AdmissionState, Subject, SubjectKind,
    };
    use crate::plugins::budget::config::BudgetConfig;

    #[tokio::test]
    async fn allowed_read_admits_and_reports_the_values_used() {
        let (result, ctx, _) = check(StubBackend::default(), json!({}), &ext()).await;

        assert!(!result.is_denied(), "an absent flag allows");
        let report = reported(&result);
        assert_eq!(
            report.state,
            Some(AdmissionState::Allowed),
            "the state is reported"
        );
        assert_eq!(
            report.tenant, "team-alpha",
            "the tenant is the configured one"
        );
        assert_eq!(
            report.subjects.len(),
            3,
            "user, group and organization are read"
        );
        assert!(
            ctx.get_local(REPORT_KEY).is_some(),
            "the report is saved for llm_output"
        );
    }

    #[tokio::test]
    async fn over_admits_and_reports_over() {
        let backend = StubBackend::default()
            .with_flag(Level::Tenant("team-alpha".to_owned()), AdmissionState::Over);

        let (result, _, _) = check(backend, json!({}), &ext()).await;

        assert!(!result.is_denied(), "over is not a denial");
        assert_eq!(
            reported(&result).state,
            Some(AdmissionState::Over),
            "over is signalled"
        );
    }

    #[tokio::test]
    async fn denied_read_is_429_and_saves_nothing() {
        let backend =
            StubBackend::default().with_flag(Level::Subject(user()), AdmissionState::Denied);

        let (result, ctx, _) = check(backend, json!({}), &ext()).await;

        assert_denied(&result, CODE_EXHAUSTED, 429);
        assert!(
            ctx.get_local(REPORT_KEY).is_none(),
            "a denial writes no state"
        );
    }

    #[tokio::test]
    async fn transient_failure_follows_on_error() {
        let transient = || StubBackend::failing(AdmissionBackendError::Transient("timeout".into()));

        let (allowed, ctx, _) = check(transient(), json!({}), &ext()).await;
        let (denied, _, _) = check(transient(), json!({ "on_error": "deny" }), &ext()).await;

        assert!(
            !allowed.is_denied(),
            "on_error: allow admits a transient failure"
        );
        assert_eq!(reported(&allowed).state, None, "no state was read");
        assert!(
            ctx.get_local(REPORT_KEY).is_some(),
            "the admitted request still reports"
        );
        assert_denied(&denied, CODE_BACKEND_UNAVAILABLE, 503);
    }

    #[tokio::test]
    async fn permanent_failure_denies_under_both_modes() {
        for settings in [json!({}), json!({ "on_error": "deny" })] {
            let backend = StubBackend::failing(AdmissionBackendError::Permanent("NOAUTH".into()));

            let (result, _, _) = check(backend, settings.clone(), &ext()).await;

            assert_denied(&result, CODE_BACKEND_UNAVAILABLE, 503);
        }
    }

    #[tokio::test]
    async fn missing_model_is_400_and_missing_provider_is_503() {
        let (no_model, _, model_backend) = check(
            StubBackend::default(),
            json!({}),
            &with_llm(ext(), None, Some("openai")),
        )
        .await;
        let (no_provider, _, _) = check(
            StubBackend::default(),
            json!({}),
            &with_llm(ext(), Some("gpt-4o"), None),
        )
        .await;

        assert_denied(&no_model, CODE_RESOURCE_MISSING, 400);
        assert_denied(&no_provider, CODE_RESOURCE_MISSING, 503);
        assert!(
            model_backend.reads().is_empty(),
            "a refused request never reaches the store"
        );
    }

    #[tokio::test]
    async fn missing_dimension_allow_reads_without_it() {
        let (result, _, backend) = check(
            StubBackend::default(),
            json!({ "on_missing_dimension": "allow" }),
            &with_llm(ext(), Some("gpt-4o"), None),
        )
        .await;

        assert!(!result.is_denied(), "on_missing_dimension: allow admits");
        let reads = backend.reads();
        assert_eq!(reads.len(), 1, "the read still happens");
        assert!(
            reads
                .iter()
                .all(|(_, resource)| resource.provider.is_none()),
            "the missing provider is omitted"
        );
    }

    #[tokio::test]
    async fn group_denials_are_403() {
        let many: Vec<String> = (0..=50).map(|i| format!("g{i}")).collect();
        let (too_many, _, _) = check(StubBackend::default(), json!({}), &with_teams(&many)).await;
        let (rejected, _, _) = check(
            StubBackend::default(),
            json!({}),
            &with_teams(&["eng\u{1}".to_owned()]),
        )
        .await;

        assert_denied(&too_many, CODE_TOO_MANY_GROUPS, 403);
        assert_denied(&rejected, CODE_GROUP_REJECTED, 403);
    }

    #[tokio::test]
    async fn a_malformed_group_claim_is_403_and_reads_nothing() {
        let backend = StubBackend::default();
        let mut ext = with_teams(&[]);
        let mut security = (**ext.security.as_ref().expect("security")).clone();
        if let Some(subject) = security.subject.as_mut() {
            subject
                .claims
                .insert("groups".to_owned(), json!(["blocked-group", 42]));
        }
        ext.security = Some(Arc::new(security));
        let settings = json!({ "identity": {
            "tenant": { "value": "team-alpha" },
            "subjects": [{ "kind": "group", "from": "claim.groups" }],
        } });

        let (result, _, backend) = check(backend, settings, &ext).await;

        assert_denied(&result, CODE_GROUP_UNSUPPORTED, 403);
        assert!(backend.reads().is_empty(), "denied before the read");
    }

    #[tokio::test]
    async fn missing_subjects_still_read_the_tenant() {
        let (result, _, backend) = check(
            StubBackend::default(),
            json!({}),
            &with_llm(Extensions::default(), Some("m"), Some("p")),
        )
        .await;

        assert!(!result.is_denied(), "a missing subject never denies");
        let reads = backend.reads();
        assert!(
            reads.iter().all(
                |(identity, _)| identity.subjects.is_empty() && identity.tenant == "team-alpha"
            ),
            "the read is tenant-scoped: {reads:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_invocation_deadline_follows_on_error() {
        let deadline = |ext: Extensions| ext.with_invocation_deadline(Duration::from_millis(50));

        let (allowed, _, _) = check(StubBackend::stalled(), json!({}), &deadline(ext())).await;
        let (denied, _, _) = check(
            StubBackend::stalled(),
            json!({ "on_error": "deny" }),
            &deadline(ext()),
        )
        .await;

        assert!(
            !allowed.is_denied(),
            "on_error: allow admits a read cut off by the deadline"
        );
        assert_eq!(reported(&allowed).state, None, "no state was read");
        assert_denied(&denied, CODE_BACKEND_UNAVAILABLE, 503);
    }

    #[tokio::test]
    async fn output_reports_exactly_what_input_read_then_nothing() {
        let admission = admission(StubBackend::default(), json!({}));
        let (input, mut ctx) = run_check(&admission, &ext()).await;

        let first = ReportHandler(Arc::clone(&admission))
            .handle(&payload(), &Extensions::default(), &mut ctx)
            .await;
        let second = ReportHandler(Arc::clone(&admission))
            .handle(&payload(), &Extensions::default(), &mut ctx)
            .await;

        assert_eq!(
            reported(&first),
            reported(&input),
            "output hands off the input's values"
        );
        assert!(
            second.metadata.is_none(),
            "a second output dispatch finds no state"
        );
        assert!(
            !first.is_denied() && !second.is_denied(),
            "the output hook never denies"
        );
    }

    #[tokio::test]
    async fn output_after_a_denial_reports_nothing() {
        let backend =
            StubBackend::default().with_flag(Level::Subject(user()), AdmissionState::Denied);
        let admission = admission(backend, json!({}));
        let (_, mut ctx) = run_check(&admission, &ext()).await;

        let output = ReportHandler(admission)
            .handle(&payload(), &ext(), &mut ctx)
            .await;

        assert!(output.metadata.is_none(), "a denied request has no report");
    }

    #[test]
    fn instance_registers_both_hooks_whatever_hooks_says() -> Result<(), String> {
        let config = PluginConfig {
            hooks: vec!["ratelimit.llm_input".to_owned()],
            name: "budget".to_owned(),
            ..Default::default()
        };

        let instance = super::instance(
            config,
            settings(json!({})),
            Arc::new(StubBackend::default()),
        )
        .map_err(|e| e.to_string())?;

        let hooks: Vec<&str> = instance.handlers.iter().map(|(hook, _)| *hook).collect();
        assert_eq!(
            hooks,
            ["ratelimit.llm_input", "ratelimit.llm_output"],
            "both hooks register"
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    fn admission(backend: StubBackend, settings: Value) -> Arc<Admission> {
        Arc::new(Admission {
            alarms: Alarms::default(),
            backend: Arc::new(backend),
            config: PluginConfig {
                name: "budget".to_owned(),
                ..Default::default()
            },
            settings: self::settings(settings),
            tenant: "team-alpha".to_owned(),
        })
    }

    /// Parses `config` with the test tenant, unless it names its own identity.
    fn settings(mut config: Value) -> BudgetConfig {
        if let Some(root) = config.as_object_mut() {
            root.entry("identity")
                .or_insert_with(|| json!({ "tenant": { "value": "team-alpha" } }));
            root.insert(
                "connection".to_owned(),
                json!({ "endpoint": "localhost:6379" }),
            );
        }
        serde_json::from_value(config).expect("settings parse")
    }

    async fn check(
        backend: StubBackend,
        settings: Value,
        ext: &Extensions,
    ) -> (PluginResult<MessagePayload>, PluginContext, StubBackend) {
        let admission = admission(backend.clone(), settings);
        let (result, ctx) = run_check(&admission, ext).await;
        (result, ctx, backend)
    }

    async fn run_check(
        admission: &Arc<Admission>,
        ext: &Extensions,
    ) -> (PluginResult<MessagePayload>, PluginContext) {
        let mut ctx = PluginContext::new();
        let result = CheckHandler(Arc::clone(admission))
            .handle(&payload(), ext, &mut ctx)
            .await;
        (result, ctx)
    }

    fn assert_denied(result: &PluginResult<MessagePayload>, code: &str, status: i64) {
        let violation = result.violation.as_ref().expect("the request is denied");
        assert_eq!(violation.code, code, "violation code");
        assert_eq!(
            violation.details.get("http.status"),
            Some(&json!(status)),
            "{code} carries its status"
        );
        assert_eq!(
            violation.proto_error_code, None,
            "proto_error_code is reserved for approvals"
        );
    }

    fn reported(result: &PluginResult<MessagePayload>) -> AdmissionReport {
        let metadata = result.metadata.as_ref().expect("a report is attached");
        serde_json::from_value(metadata.clone()).expect("the report parses")
    }

    fn payload() -> MessagePayload {
        MessagePayload {
            message: Message::text(Role::User, "hello"),
        }
    }

    fn user() -> Subject {
        Subject {
            id: "alice".to_owned(),
            kind: SubjectKind::User,
        }
    }

    fn ext() -> Extensions {
        with_teams(&["eng".to_owned()])
    }

    fn with_teams(teams: &[String]) -> Extensions {
        let subject = SubjectExtension {
            claims: [("org_id".to_owned(), json!("acme"))].into(),
            id: Some("alice".to_owned()),
            teams: teams.iter().cloned().collect(),
            ..Default::default()
        };
        let ext = Extensions {
            security: Some(Arc::new(SecurityExtension {
                subject: Some(subject),
                ..Default::default()
            })),
            ..Default::default()
        };
        with_llm(ext, Some("gpt-4o"), Some("openai"))
    }

    fn with_llm(mut ext: Extensions, model: Option<&str>, provider: Option<&str>) -> Extensions {
        ext.llm = Some(Arc::new(LLMExtension {
            model_id: model.map(str::to_owned),
            provider: provider.map(str::to_owned),
            ..Default::default()
        }));
        ext
    }
}
