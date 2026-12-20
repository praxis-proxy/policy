// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `DelegationPluginInvoker` — `praxis-policy-apl-core::DelegationInvoker` impl
// bound to the `TokenDelegateHook` family. Drives dispatch off a
// pre-resolved [`RouteDispatchPlan::delegation_entries`] and forwards
// to `PolicyEngine::invoke_entries::<TokenDelegateHook>(...)`.
//
// # When this runs
//
// The praxis-policy-apl-core evaluator calls
// `DelegationInvoker::delegate(&DelegateStep)` once per `Step::Delegate`
// it encounters in a `pre_invocation:` / `post_invocation:` block. The invoker:
//
//   1. Looks up the resolved `token.delegate` entry for the step's
//      plugin name in the dispatch plan.
//   2. Constructs a `praxis_policy_core::delegation::DelegationPayload` from
//      the inbound bearer token (from
//      `Extensions.raw_credentials.inbound_tokens[User]`) plus the
//      step's `config_override` (target / audience / permissions /
//      attenuation). Each known key maps onto a typed payload builder;
//      an unknown key is refused, at load and here.
//   3. Calls `mgr.invoke_entries::<TokenDelegateHook>(&[entry], ...)`.
//   4. Pulls the resulting `DelegationPayload` from the
//      `PipelineResult`, applies it to the shared `Extensions` (via
//      `apply_to_extensions`), and returns a `DelegationOutcome` with
//      the granted_* fields extracted from the minted token. A result
//      with no minted token is an error, and any outcome but a minted
//      token sets `raw_credentials.delegation_unmet` for the host.
//
// # Shared extensions
//
// This invoker shares the same `Arc<Mutex<Extensions>>` as
// `CmfPluginInvoker` for the same request. That means when
// `delegate(...)` writes `raw_credentials.delegated_tokens.*`, the
// next CMF plugin in the chain (or downstream evaluator phases) sees
// it. Get the shared handle via `CmfPluginInvoker::extensions_arc()`.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::SecondsFormat;
use tokio::sync::Mutex;

use praxis_policy_core::delegation::{
    AttenuationConfig, DelegationPayload, DelegationSubject, TokenDelegateHook,
    payload::{AuthEnforcedBy, TargetType},
};
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::extensions::raw_credentials::TokenRole;
use praxis_policy_core::hooks::payload::Extensions;

use praxis_policy_apl_core::evaluator::Decision;
use praxis_policy_apl_core::step::{
    DelegateStep, DelegationError, DelegationInvoker, DelegationOutcome,
};

use crate::dispatch_plan::RouteDispatchPlan;

/// Bridges APL `delegate(...)` step dispatch to PPE
/// `TokenDelegateHook` plugins.
///
/// Carries the request's shared `Extensions` so mutations from a
/// `delegate(...)` step (minted token, updated delegation chain)
/// land in the same `Extensions` the CMF invoker is reading.
pub struct DelegationPluginInvoker {
    engine: Arc<PolicyEngine>,
    /// Same `Arc<Mutex<Extensions>>` as the CMF invoker for this
    /// request — sharing this handle is what makes minted tokens
    /// visible to downstream CMF plugins.
    extensions: Arc<Mutex<Extensions>>,
    /// Pre-resolved per-route delegation lineup. Built at request
    /// start by the host (or fetched from a shared `DispatchCache`).
    plan: Arc<RouteDispatchPlan>,
}

impl DelegationPluginInvoker {
    /// Construct an invoker bound to the request's shared extensions
    /// and the route's pre-resolved dispatch plan. Take the
    /// extensions Arc from `CmfPluginInvoker::extensions_arc()` so
    /// the two invokers see the same mutable Extensions.
    pub fn new(
        engine: Arc<PolicyEngine>,
        extensions: Arc<Mutex<Extensions>>,
        plan: Arc<RouteDispatchPlan>,
    ) -> Self {
        Self {
            engine,
            extensions,
            plan,
        }
    }
}

#[async_trait]
impl DelegationInvoker for DelegationPluginInvoker {
    /// Run one `delegate(...)` step. Any outcome but a minted credential
    /// sets `raw_credentials.delegation_unmet`, so the host never forwards
    /// the caller's credential in the delegated one's place.
    async fn delegate(&self, step: &DelegateStep) -> Result<DelegationOutcome, DelegationError> {
        let result = self.dispatch(step).await;
        if !matches!(&result, Ok(outcome) if outcome.decision == Decision::Allow) {
            let mut ext = self.extensions.lock().await;
            let mut raw = ext.raw_credentials.as_deref().cloned().unwrap_or_default();
            raw.delegation_unmet = true;
            ext.raw_credentials = Some(Arc::new(raw));
        }
        result
    }
}

impl DelegationPluginInvoker {
    /// Dispatch `step` to its delegator. Allows only when it minted a token.
    async fn dispatch(&self, step: &DelegateStep) -> Result<DelegationOutcome, DelegationError> {
        validate_delegate_step(step)?;

        // Resolve the plugin's token.delegate entry out of
        // `self.plan.delegation_entries`. Routes that don't reference this
        // plugin in `pre_invocation:` / `post_invocation:` at compile time
        // won't have an entry there — surface that as NotFound so the
        // evaluator's on_error semantics kick in.
        let entry = self
            .plan
            .delegation_entries
            .get(&step.plugin_name)
            .ok_or_else(|| DelegationError::NotFound(step.plugin_name.clone()))?
            .clone();

        // Snapshot extensions to construct the payload and pass into
        // invoke_entries. The canonical copy stays under the Mutex; this
        // snapshot is the per-call working copy. Acquired metadata is shared
        // read-only within the invocation and filtered on `read_metadata`.
        let current_extensions = self.extensions.lock().await.clone();

        // Read step args first — the subject / actor role selection below
        // reads from them. Step `config_override` is a yaml map per the IR;
        // each recognized key is lifted onto the typed DelegationPayload.
        // Recognized keys: `target` (required), `subject`, `actor`,
        // `audience`, `permissions`, `target_type`, `auth_enforced_by`, and
        // `attenuation`. Any other key was refused above: the payload has no
        // untyped input channel, so it would never reach the plugin.
        //
        // There is deliberately no `mode` key: the delegation mode is
        // *derived* from `subject` by the handler rather than declared, so a
        // route can't claim on-behalf-of-user while handing over a workload
        // SVID.
        //
        // Malformed attenuation fails closed rather than widening the credential.
        let cfg = step.config_override.as_ref().and_then(|v| v.as_mapping());

        // Resolve who the exchange is *for*. Defaults to the user
        // (on-behalf-of); `subject: caller_workload` selects the
        // caller's SVID for the no-user, agent-acting-autonomously
        // exchange, `subject: client` the OAuth client token, and
        // `subject: this_workload` means *we* are the principal.
        //
        // this_workload is the one subject with no inbound credential to
        // read — this instance proves who it is with its own
        // credentials, not with anything the caller sent. So
        // `inbound_role()` returns None and the bearer token stays
        // empty *by design*; the handler must not treat that as the
        // "missing credential" error it is for every other subject.
        let subject = subject_from_cfg(cfg)?;
        let bearer_token = subject
            .inbound_role()
            .and_then(|role| {
                current_extensions
                    .raw_credentials
                    .as_ref()
                    .and_then(|rc| rc.inbound_tokens.get(&role))
                    .map(|tok| (*tok.token).clone())
            })
            .unwrap_or_default();

        let target_name: String = cfg
            .and_then(|m| m.get(serde_yaml::Value::String("target".into())))
            .and_then(|v| v.as_str())
            .unwrap_or(&step.plugin_name)
            .to_owned();

        // Optional RFC 8693 actor. When the step opts in with e.g.
        // `actor: client`, attach that inbound credential as the
        // actor_token so the minted token records `act` = actor alongside
        // `sub` = subject. This is the on-behalf-of shape: `subject: user`
        // (or `client`) with the acting party recorded as `act`. An absent
        // credential leaves the exchange single-token. Parse + validate it
        // before `subject` is consumed by the payload below.
        let actor_role = role_from_cfg(cfg, "actor")?;
        reject_unsupported_actor_combo(&subject, actor_role.as_ref())?;

        // Carry the subject onto the payload. The delegator sees only
        // opaque token bytes, so this is the only way it can tell an
        // agent-acting-autonomously exchange from an on-behalf-of-user
        // one — and that decides how the minted token gets attributed.
        let mut payload = DelegationPayload::new(bearer_token, target_name)
            .with_subject(subject)
            .with_delegator_name(&step.plugin_name);

        if let Some(actor_role) = actor_role {
            let actor_token = current_extensions
                .raw_credentials
                .as_ref()
                .and_then(|rc| rc.inbound_tokens.get(&actor_role))
                .map(|tok| (*tok.token).clone())
                .unwrap_or_default();
            if !actor_token.is_empty() {
                payload = payload.with_actor(actor_role, actor_token);
            }
        }

        if let Some(audience) = cfg
            .and_then(|m| m.get(serde_yaml::Value::String("audience".into())))
            .and_then(|v| v.as_str())
        {
            payload = payload.with_target_audience(audience);
        }
        let perms = permissions_from_cfg(cfg)?;
        if !perms.is_empty() {
            payload = payload.with_required_permissions(perms);
        }
        if let Some(t_kind) = cfg
            .and_then(|m| m.get(serde_yaml::Value::String("target_type".into())))
            .and_then(|v| v.as_str())
        {
            payload = payload.with_target_type(target_type_from_str(t_kind));
        }
        if let Some(enforcer) = cfg
            .and_then(|m| m.get(serde_yaml::Value::String("auth_enforced_by".into())))
            .and_then(|v| v.as_str())
        {
            payload = payload.with_auth_enforced_by(auth_enforced_by_from_str(enforcer));
        }
        if let Some(attenuation) = attenuation_from_cfg(cfg)? {
            payload = payload.with_route_attenuation(attenuation);
        }

        // Dispatch. The plan's pre-resolved entry already has any
        // per-route config override merged into the plugin's
        // instance config; what we're passing on this call is the
        // typed payload (target / audience / permissions / etc.).
        let (result, _bg) = self
            .engine
            .invoke_entries::<TokenDelegateHook>(
                std::slice::from_ref(&entry),
                payload,
                current_extensions,
                None,
            )
            .await;

        // Translate the result.
        if !result.continue_processing {
            // Plugin denied (IdP refusal, validation failure, etc.).
            let decision = match result.violation {
                Some(v) => Decision::Deny {
                    reason: Some(v.reason),
                    rule_source: v.code,
                },
                None => Decision::Deny {
                    reason: Some(format!(
                        "delegate `{}` denied without violation detail",
                        step.plugin_name
                    )),
                    rule_source: step.source.clone(),
                },
            };
            return Ok(DelegationOutcome::deny(decision));
        }

        // Pull the resolved DelegationPayload and apply to shared
        // extensions so downstream code sees the minted token /
        // updated chain.
        let resolved = DelegationPayload::from_pipeline_result(&result).ok_or_else(|| {
            DelegationError::Dispatch(format!(
                "plugin `{}` returned allow but no DelegationPayload",
                step.plugin_name,
            ))
        })?;
        // A failure stepped over by a lenient `on_error`, or a delegator in a
        // mode that drops its output, hands back the payload unchanged.
        // Nothing was minted, so nothing may be granted or applied.
        let Some(tok) = resolved.delegated_token.clone() else {
            return Err(DelegationError::Dispatch(format!(
                "plugin `{}` minted no credential",
                step.plugin_name,
            )));
        };

        {
            let mut ext_lock = self.extensions.lock().await;
            let merged = resolved.apply_to_extensions(ext_lock.clone());
            *ext_lock = merged;
        }

        // Extract granted_* for the evaluator to surface into the bag.
        Ok(DelegationOutcome {
            decision: Decision::Allow,
            granted_permissions: tok.scopes,
            granted_audience: Some(tok.audience),
            granted_expires_at: Some(tok.expires_at.to_rfc3339_opts(SecondsFormat::Secs, true)),
        })
    }
}

/// Keys a `delegate(...)` step may carry.
const STEP_KEYS: &[&str] = &[
    "target",
    "subject",
    "actor",
    "audience",
    "permissions",
    "target_type",
    "auth_enforced_by",
    "attenuation",
];

/// Check a `delegate(...)` step's keys and values without dispatching it.
///
/// Run at config load and again before each dispatch. An unknown key is
/// refused rather than dropped, so a misspelled `permissions` cannot leave
/// the `IdP` to pick the scope.
pub(crate) fn validate_delegate_step(step: &DelegateStep) -> Result<(), DelegationError> {
    let cfg = match &step.config_override {
        None | Some(serde_yaml::Value::Null) => return Ok(()),
        Some(value) => value.as_mapping().ok_or_else(|| {
            DelegationError::InvalidConfig("`delegate` config must be a mapping".into())
        })?,
    };
    if let Some(key) = cfg
        .keys()
        .find(|key| !key.as_str().is_some_and(|k| STEP_KEYS.contains(&k)))
    {
        let key = key
            .as_str()
            .map_or_else(|| format!("{key:?}"), str::to_owned);
        return Err(DelegationError::InvalidConfig(format!(
            "unknown `delegate` key `{key}` (expected one of: {})",
            STEP_KEYS.join(", ")
        )));
    }
    let cfg = Some(cfg);
    let subject = subject_from_cfg(cfg)?;
    reject_unsupported_actor_combo(&subject, role_from_cfg(cfg, "actor")?.as_ref())?;
    permissions_from_cfg(cfg)?;
    attenuation_from_cfg(cfg)?;
    Ok(())
}

/// Resolve a `TokenRole` from the `actor` step-config key, whose
/// value names an *inbound* credential. Returns `None` when the key
/// is absent or unrecognized, so the actor is simply omitted and the
/// exchange stays single-token — never silently substituted for a
/// typo'd role.
///
/// Unlike `subject`, an actor is always an inbound credential: the
/// actor is by definition a party that presented itself to us. That's
/// why this returns `TokenRole` while the subject resolves to a
/// [`DelegationSubject`], which additionally admits `this_workload`.
///
/// `"workload"` is accepted as a legacy spelling of `caller_workload`.
/// Parse the `subject:` step key into a [`DelegationSubject`], on the
/// production path (`DelegationSubject::from_config_str`). Distinguishes:
/// - **absent** → the documented default (`user`);
/// - **present but not a string / unrecognized** → `Err` — a typo'd
///   subject must fail rather than silently exchange a different
///   credential shape.
fn subject_from_cfg(
    cfg: Option<&serde_yaml::Mapping>,
) -> Result<DelegationSubject, DelegationError> {
    let Some(v) = cfg.and_then(|m| m.get(serde_yaml::Value::String("subject".into()))) else {
        return Ok(DelegationSubject::default());
    };
    let s = v
        .as_str()
        .ok_or_else(|| DelegationError::InvalidConfig("`subject:` must be a string".into()))?;
    DelegationSubject::from_config_str(s).ok_or_else(|| {
        DelegationError::InvalidConfig(format!(
            "unknown `subject: {s}` (expected user | client | caller_workload | this_workload)"
        ))
    })
}

/// Parse an actor-style role key (`actor:`) into a [`TokenRole`].
/// - `Ok(None)` — key absent (documented default: no actor);
/// - `Ok(Some(role))` — present and recognized;
/// - `Err(..)` — present but invalid, which must fail rather than
///   silently drop the actor.
fn role_from_cfg(
    cfg: Option<&serde_yaml::Mapping>,
    key: &str,
) -> Result<Option<TokenRole>, DelegationError> {
    let Some(v) = cfg.and_then(|m| m.get(serde_yaml::Value::String(key.into()))) else {
        return Ok(None);
    };
    let s = v
        .as_str()
        .ok_or_else(|| DelegationError::InvalidConfig(format!("`{key}:` must be a string")))?;
    match s {
        "user" => Ok(Some(TokenRole::User)),
        "client" => Ok(Some(TokenRole::Client)),
        "caller_workload" | "workload" => Ok(Some(TokenRole::CallerWorkload)),
        other => Err(DelegationError::InvalidConfig(format!(
            "unknown `{key}: {other}` (expected user | client | caller_workload)"
        ))),
    }
}

/// Reject `actor:` combined with a subject the OAuth delegator can't attach
/// an actor to: `caller_workload` is itself the subject (via the leg-1 base
/// token — no separate actor slot), and `this_workload` uses a
/// `client_credentials` grant, where `actor_token` has no meaning (RFC 6749
/// §4.4). The delegator omits the actor in both cases, so accepting the key
/// would silently mislead — fail instead.
fn reject_unsupported_actor_combo(
    subject: &DelegationSubject,
    actor: Option<&TokenRole>,
) -> Result<(), DelegationError> {
    if actor.is_some()
        && matches!(
            subject,
            DelegationSubject::CallerWorkload | DelegationSubject::ThisWorkload
        )
    {
        return Err(DelegationError::InvalidConfig(
            "`actor:` is not supported with `subject: caller_workload` or \
             `subject: this_workload` — the actor would be silently ignored"
                .into(),
        ));
    }
    Ok(())
}

fn target_type_from_str(s: &str) -> TargetType {
    match s.to_ascii_lowercase().as_str() {
        "tool" => TargetType::Tool,
        "agent" => TargetType::Agent,
        "resource" => TargetType::Resource,
        "service" => TargetType::Service,
        other => TargetType::Custom(other.to_owned()),
    }
}

/// Parse the optional `attenuation:` block into a typed `AttenuationConfig`.
///
/// A malformed block returns `InvalidConfig`; an absent block returns `None`.
fn attenuation_from_cfg(
    cfg: Option<&serde_yaml::Mapping>,
) -> Result<Option<AttenuationConfig>, DelegationError> {
    let Some(att) = cfg.and_then(|m| m.get(serde_yaml::Value::String("attenuation".into()))) else {
        return Ok(None);
    };
    serde_yaml::from_value(att.clone())
        .map(Some)
        .map_err(|e| DelegationError::InvalidConfig(format!("invalid `attenuation:` block: {e}")))
}

/// Parse the optional `permissions:` list into a `Vec<String>`.
///
/// A non-string element returns `InvalidConfig` so that an all-malformed
/// sequence cannot silently become an empty list and bypass a downstream
/// permissions guard.
fn permissions_from_cfg(cfg: Option<&serde_yaml::Mapping>) -> Result<Vec<String>, DelegationError> {
    let Some(val) = cfg.and_then(|m| m.get(serde_yaml::Value::String("permissions".into()))) else {
        return Ok(Vec::new());
    };
    let perms = val.as_sequence().ok_or_else(|| {
        DelegationError::InvalidConfig("`permissions:` must be a sequence".into())
    })?;
    let mut list = Vec::with_capacity(perms.len());
    for (i, v) in perms.iter().enumerate() {
        list.push(v.as_str().map(str::to_owned).ok_or_else(|| {
            DelegationError::InvalidConfig(format!("`permissions[{i}]` must be a string"))
        })?);
    }
    Ok(list)
}

fn auth_enforced_by_from_str(s: &str) -> AuthEnforcedBy {
    match s.to_ascii_lowercase().as_str() {
        "caller" => AuthEnforcedBy::Caller,
        "target" => AuthEnforcedBy::Target,
        // Unknown values default to Caller — matches DelegationPayload::new's default.
        _ => AuthEnforcedBy::Caller,
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;

    /// Parse a YAML fragment into the step `config_override` mapping
    /// shape the invoker receives (`step.config_override.as_mapping()`).
    fn cfg(yaml: &str) -> serde_yaml::Mapping {
        serde_yaml::from_str::<serde_yaml::Value>(yaml)
            .expect("valid yaml")
            .as_mapping()
            .expect("yaml is a mapping")
            .clone()
    }

    // --- subject selection (production path: subject_from_cfg -> DelegationSubject) ---

    #[test]
    fn subject_variants_parse() {
        let s = |y| subject_from_cfg(Some(&cfg(y))).unwrap();
        assert_eq!(s("subject: user"), DelegationSubject::User);
        assert_eq!(s("subject: client"), DelegationSubject::Client);
        assert_eq!(
            s("subject: caller_workload"),
            DelegationSubject::CallerWorkload
        );
        assert_eq!(s("subject: workload"), DelegationSubject::CallerWorkload); // legacy alias
        assert_eq!(s("subject: this_workload"), DelegationSubject::ThisWorkload);
    }

    #[test]
    fn attenuation_block_parses_onto_typed_config() {
        let att = attenuation_from_cfg(Some(&cfg(
            "attenuation:\n  actions: [read]\n  ttl_seconds: 300\n  capabilities: [comp.read]",
        )))
        .expect("valid attenuation parses")
        .expect("attenuation present");
        assert_eq!(att.actions, vec!["read".to_owned()]);
        assert_eq!(att.ttl_seconds, Some(300));
        assert_eq!(att.capabilities, vec!["comp.read".to_owned()]);
    }

    #[test]
    fn attenuation_absent_is_none() {
        assert!(
            attenuation_from_cfg(Some(&cfg("target: hr-service")))
                .unwrap()
                .is_none()
        );
        assert!(attenuation_from_cfg(None).unwrap().is_none());
    }

    #[test]
    fn malformed_attenuation_fails_closed() {
        let err = attenuation_from_cfg(Some(&cfg("attenuation:\n  ttl_seconds: not-a-number")))
            .expect_err("malformed attenuation must fail closed");
        assert!(matches!(err, DelegationError::InvalidConfig(_)));
    }

    #[test]
    fn attenuation_typo_key_fails_closed() {
        let err = attenuation_from_cfg(Some(&cfg("attenuation:\n  actionss: [read]")))
            .expect_err("unknown attenuation key must fail closed");
        assert!(matches!(err, DelegationError::InvalidConfig(_)));
    }

    // --- permissions parsing (production path: permissions_from_cfg) ---

    #[test]
    fn permissions_string_entries_parse() {
        let list = permissions_from_cfg(Some(&cfg("permissions:\n  - read:comp\n  - write:comp")))
            .unwrap();
        assert_eq!(list, vec!["read:comp", "write:comp"]);
    }

    #[test]
    fn permissions_absent_is_empty() {
        assert!(
            permissions_from_cfg(Some(&cfg("target: svc")))
                .unwrap()
                .is_empty()
        );
        assert!(permissions_from_cfg(None).unwrap().is_empty());
    }

    #[test]
    fn non_string_permission_is_rejected() {
        let err = permissions_from_cfg(Some(&cfg("permissions:\n  - 42")))
            .expect_err("non-string permission must fail closed");
        assert!(matches!(err, DelegationError::InvalidConfig(_)), "{err:?}");
    }

    #[test]
    fn mixed_string_and_non_string_permissions_rejected() {
        let err = permissions_from_cfg(Some(&cfg("permissions:\n  - read:comp\n  - true")))
            .expect_err("mixed types must fail closed");
        assert!(matches!(err, DelegationError::InvalidConfig(_)), "{err:?}");
    }

    #[test]
    fn scalar_permissions_value_is_rejected() {
        let err = permissions_from_cfg(Some(&cfg("permissions: read:comp")))
            .expect_err("scalar permissions must fail closed");
        assert!(matches!(err, DelegationError::InvalidConfig(_)), "{err:?}");
    }

    #[test]
    fn subject_absent_defaults_to_user() {
        // An absent `subject:` is the documented default (on-behalf-of user).
        assert_eq!(
            subject_from_cfg(Some(&cfg("target: hr-service"))).unwrap(),
            DelegationSubject::User
        );
        assert_eq!(subject_from_cfg(None).unwrap(), DelegationSubject::User);
    }

    #[test]
    fn subject_typo_is_rejected_not_defaulted_to_user() {
        // A present-but-invalid subject must FAIL, not silently become user
        // (which would exchange a different credential than the author asked).
        let err = subject_from_cfg(Some(&cfg("subject: workloadd"))).unwrap_err();
        assert!(matches!(err, DelegationError::InvalidConfig(_)), "{err:?}");
    }

    #[test]
    fn subject_non_string_is_rejected() {
        let err = subject_from_cfg(Some(&cfg("subject: [a, b]"))).unwrap_err();
        assert!(matches!(err, DelegationError::InvalidConfig(_)), "{err:?}");
    }

    // --- actor selection (production path: role_from_cfg -> Result<Option<TokenRole>>) ---

    #[test]
    fn actor_variants_parse() {
        let a = |y| role_from_cfg(Some(&cfg(y)), "actor").unwrap();
        assert_eq!(a("actor: user"), Some(TokenRole::User));
        assert_eq!(a("actor: client"), Some(TokenRole::Client));
        assert_eq!(a("actor: workload"), Some(TokenRole::CallerWorkload));
    }

    #[test]
    fn actor_absent_is_ok_none() {
        // Absent actor → single-token exchange (no error).
        assert_eq!(
            role_from_cfg(Some(&cfg("subject: user")), "actor").unwrap(),
            None
        );
        assert_eq!(role_from_cfg(None, "actor").unwrap(), None);
    }

    #[test]
    fn actor_typo_is_rejected_not_silently_dropped() {
        // A present-but-invalid actor must FAIL, not silently drop the actor.
        let err = role_from_cfg(Some(&cfg("actor: workloadd")), "actor").unwrap_err();
        assert!(matches!(err, DelegationError::InvalidConfig(_)), "{err:?}");
    }

    // --- both keys coexist (user subject + workload actor) ---

    #[test]
    fn subject_and_actor_resolve_independently() {
        let m = cfg("subject: user\nactor: workload");
        assert_eq!(subject_from_cfg(Some(&m)).unwrap(), DelegationSubject::User);
        assert_eq!(
            role_from_cfg(Some(&m), "actor").unwrap(),
            Some(TokenRole::CallerWorkload)
        );
    }

    // --- actor is rejected with subjects that have no actor slot ---

    #[test]
    fn actor_with_user_or_client_subject_is_allowed() {
        for s in [DelegationSubject::User, DelegationSubject::Client] {
            reject_unsupported_actor_combo(&s, Some(&TokenRole::Client)).unwrap();
        }
        // No actor at all is always fine.
        reject_unsupported_actor_combo(&DelegationSubject::CallerWorkload, None).unwrap();
    }

    #[test]
    fn actor_with_workload_or_this_workload_subject_is_rejected() {
        // These subjects have no actor slot — the delegator would silently
        // drop the actor, so the combo must fail rather than mislead.
        for s in [
            DelegationSubject::CallerWorkload,
            DelegationSubject::ThisWorkload,
        ] {
            let err =
                reject_unsupported_actor_combo(&s, Some(&TokenRole::CallerWorkload)).unwrap_err();
            assert!(matches!(err, DelegationError::InvalidConfig(_)), "{err:?}");
        }
    }

    // --- config string to enum ---------------------------------------------
    //
    // Both mappers read operator-written YAML values. Neither had a test, so a
    // mapping that silently fell through to the catch-all would go unnoticed
    // while changing what the delegation payload claims about the target.

    #[test]
    fn known_target_types_map_to_their_variants() {
        assert_eq!(target_type_from_str("tool"), TargetType::Tool);
        assert_eq!(target_type_from_str("agent"), TargetType::Agent);
        assert_eq!(target_type_from_str("resource"), TargetType::Resource);
        assert_eq!(target_type_from_str("service"), TargetType::Service);
    }

    /// Matching is case-insensitive, so `Tool` from YAML is the same as `tool`
    /// and does not fall through to `Custom("Tool")`.
    #[test]
    fn target_type_matching_ignores_case() {
        assert_eq!(target_type_from_str("Tool"), TargetType::Tool);
        assert_eq!(target_type_from_str("SERVICE"), TargetType::Service);
    }

    /// An unrecognized value is preserved as `Custom` rather than dropped, so a
    /// host with its own target taxonomy still gets its value through. It is
    /// lowercased, which is the observable consequence of the case-insensitive
    /// match above.
    #[test]
    fn an_unknown_target_type_is_kept_as_custom() {
        assert_eq!(
            target_type_from_str("Webhook"),
            TargetType::Custom("webhook".to_owned())
        );
    }

    #[test]
    fn auth_enforced_by_maps_both_known_values_case_insensitively() {
        assert_eq!(auth_enforced_by_from_str("caller"), AuthEnforcedBy::Caller);
        assert_eq!(auth_enforced_by_from_str("target"), AuthEnforcedBy::Target);
        assert_eq!(auth_enforced_by_from_str("TARGET"), AuthEnforcedBy::Target);
    }

    /// Unknown values fall back to `Caller`, matching `DelegationPayload::new`'s
    /// default. That is the safer of the two: it keeps enforcement on this side
    /// rather than assuming the target will do it.
    #[test]
    fn an_unknown_auth_enforced_by_falls_back_to_caller() {
        assert_eq!(
            auth_enforced_by_from_str("nonsense"),
            AuthEnforcedBy::Caller
        );
        assert_eq!(auth_enforced_by_from_str(""), AuthEnforcedBy::Caller);
    }
}
