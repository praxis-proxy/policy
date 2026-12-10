// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `CibaApprover` — `HookHandler<ElicitationHook>` that reaches a human
// through OIDC CIBA. One `handle` entry point dispatches on
// `ElicitationPayload::operation` to the three short, synchronous
// round-trips:
//
//   * dispatch → backchannel auth POST (`login_hint` / `binding_message`
//                / `scope`) → `auth_req_id` (used as the elicitation id).
//   * check    → token-endpoint poll (`grant_type=...:ciba` +
//                `auth_req_id`) → pending / approved / denied / expired. On
//                approval, extract the approver claim from the OP token and
//                store *that* (never the token — see store.rs).
//   * validate → cross-check the resolved approver (stored at check)
//                against the expected `login_hint`.
//
// # Error handling
//
// Construction errors → `Box<PluginError>` (`PluginError::Config`).
// Runtime *failures* (network, OP rejection, malformed response) →
// `PluginResult::deny(PluginViolation::new(code, reason))`, which the
// praxis-policy-apl-runtime bridge maps to an `ElicitationError` and the praxis-policy-apl-core
// evaluator then routes through the step's `on_error`. Normal lifecycle
// *states* (pending / approved / denied / expired) are NOT failures —
// they're returned as data on the payload via `modify_payload`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use chrono::Utc;
use serde::Deserialize;
use zeroize::Zeroizing;

use praxis_policy_core::context::PluginContext;
use praxis_policy_core::elicitation::{
    ElicitationHook, ElicitationOp, ElicitationOutcomeKind, ElicitationPayload,
    ElicitationStatusKind,
};
use praxis_policy_core::error::{PluginError, PluginViolation};
use praxis_policy_core::factory::FactoryContext;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::host::{HostServices as _, HttpRequestError};
use praxis_policy_core::http::{HttpRequest, HttpTransportError, form_urlencode};
use praxis_policy_core::http_retry::RetryPolicy;
use praxis_policy_core::plugin::{Plugin, PluginConfig};

use crate::plugins::elicitation_ciba::KIND;
use crate::plugins::elicitation_ciba::config::{CibaConfig, StoreConfig, require_https};
use crate::plugins::elicitation_ciba::store::{
    Correlation, CorrelationStore, InMemoryCorrelationStore, PollClaim, StoreError, TakeResult,
};

/// OIDC CIBA grant type for the token-endpoint poll.
const GRANT_TYPE_CIBA: &str = "urn:openid:params:grant-type:ciba";

/// CIBA `ElicitationHook` handler.
pub struct CibaApprover {
    cfg: PluginConfig,
    typed: CibaConfig,
    client_secret: Zeroizing<String>,
    /// Overall deadline for one OP call, from config. The transport
    /// itself is the host's and arrives per request.
    http_timeout: std::time::Duration,
    store: Arc<dyn CorrelationStore>,
}

impl std::fmt::Debug for CibaApprover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CibaApprover")
            .field("plugin", &self.cfg.name)
            .field("backchannel_endpoint", &self.typed.backchannel_endpoint)
            .field("client_id", &self.typed.client_id)
            .field("client_secret", &"<elided>")
            .finish()
    }
}

/// Ceiling on a CIBA response body.
///
/// Both `OP` responses are small JSON objects — an `auth_req_id` and an
/// expiry, or a token set. `64 KiB` is far above any legitimate one, and
/// the bound exists because a compromised or broken endpoint would
/// otherwise stream until the process died. `reqwest` applied no limit.
const OP_RESPONSE_MAX_BYTES: usize = 64 * 1024;

impl CibaApprover {
    /// Build from a `PluginConfig`: parse `cfg.config` into [`CibaConfig`],
    /// validate endpoints (https unless `insecure_http`), resolve the
    /// client secret, and build the shared HTTP client.
    /// # Errors
    ///
    /// Returns `PluginError::Config` when the `config:` block is absent or does
    /// not deserialize into this plugin's settings, and when a validated field
    /// is out of range.
    pub fn new(cfg: PluginConfig) -> Result<Self, Box<PluginError>> {
        Self::with_context(cfg, &FactoryContext::default())
    }

    /// Build an approver with document-level settings for a CIBA `store` that
    /// references `global.session_store`.
    ///
    /// # Errors
    ///
    /// As [`Self::new`], and when the `store` block cannot be built.
    ///
    /// [`Self::new`]: CibaApprover::new
    pub fn with_context(
        cfg: PluginConfig,
        context: &FactoryContext,
    ) -> Result<Self, Box<PluginError>> {
        let raw = cfg
            .config
            .as_ref()
            .ok_or_else(|| cfg_err(&cfg.name, "requires a `config:` block".to_owned()))?;
        let typed: CibaConfig = serde_json::from_value(raw.clone())
            .map_err(|e| cfg_err(&cfg.name, format!("config parse failed: {e}")))?;

        for (field, url) in [
            ("backchannel_endpoint", &typed.backchannel_endpoint),
            ("token_endpoint", &typed.token_endpoint),
        ] {
            if url.trim().is_empty() {
                return Err(cfg_err(&cfg.name, format!("{field} must be non-empty")));
            }
            if let Err(e) = require_https(url, typed.insecure_http) {
                return Err(cfg_err(&cfg.name, format!("{field} {e}")));
            }
        }
        if typed.client_id.trim().is_empty() {
            return Err(cfg_err(&cfg.name, "client_id must be non-empty".to_owned()));
        }

        let secret = typed
            .client_secret_source
            .resolve()
            .map_err(|e| cfg_err(&cfg.name, format!("client secret resolve failed: {e}")))?;

        let http_timeout = typed.http_timeout();
        let store = build_store(&cfg.name, &typed.store, context)?;

        Ok(Self {
            cfg,
            typed,
            client_secret: Zeroizing::new(secret),
            http_timeout,
            store,
        })
    }

    /// Log a store failure for operators, then deny.
    fn store_unavailable(&self, op: &str, err: &StoreError) -> PluginResult<ElicitationPayload> {
        tracing::error!(
            alarm = "ciba_store_unavailable",
            plugin = %self.cfg.name,
            op,
            error = %err,
            "CIBA correlation store failed"
        );
        store_unavailable()
    }

    /// Build a form POST to `endpoint`, carrying our client credentials.
    ///
    /// Encoding lives in `praxis_policy_core::http::form_urlencode` rather
    /// than in a transport, so every transport sends identical bytes to
    /// the `OP`.
    fn op_request(
        &self,
        endpoint: &str,
        form: &[(&str, &str)],
    ) -> Result<HttpRequest, Box<PluginViolation>> {
        use base64::Engine as _;
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!(
                "{}:{}",
                self.typed.client_id,
                self.client_secret.as_str()
            ))
        );

        HttpRequest::post(endpoint, form_urlencode(form))
            .timeout(self.http_timeout)
            // A CIBA response is a small JSON object. The ceiling stops a
            // compromised or broken `OP` streaming without end; reqwest
            // applied none.
            .max_response_bytes(OP_RESPONSE_MAX_BYTES)
            .header("content-type", "application/x-www-form-urlencoded")
            .and_then(|r| r.header("accept", "application/json"))
            .and_then(|r| r.header("authorization", basic))
            .map_err(|e| {
                Box::new(PluginViolation::new(
                    "elicitation.bad_request",
                    format!("could not build the {endpoint} request: {e}"),
                ))
            })
    }

    /// Turn a transport failure into the right violation.
    ///
    /// A timeout may mean the call *landed* and only the reply was lost,
    /// which for CIBA is never harmless: a dispatch that landed has
    /// already asked a human, and a poll that landed has already spent
    /// the single-use `auth_req_id`. Both must read as indeterminate
    /// rather than as "did not happen".
    fn op_violation(&self, what: &str, err: &HttpRequestError) -> PluginViolation {
        let err = match err {
            // No transport at all, or this plugin may not use one. A
            // config or wiring problem, not the OP's.
            HttpRequestError::Unavailable(e) => {
                return PluginViolation::new(
                    "elicitation.no_transport",
                    format!("plugin '{}' {e}", self.cfg.name),
                );
            },
            HttpRequestError::Transport(e)
            | HttpRequestError::TransportWithAttempts { error: e, .. } => e,
        };
        match err {
            // The host declined to make the call: an egress policy, an
            // SSRF guard, an open circuit. Its own code, because "we
            // declined to try" and "we tried and failed" send an
            // operator to different places.
            HttpTransportError::Rejected(_) => PluginViolation::new(
                "elicitation.egress_denied",
                format!("{what} was refused before it left the process: {err}"),
            ),
            e if e.may_have_reached_peer() => PluginViolation::new(
                "elicitation.op_timeout",
                format!("{what} did not complete: {err}"),
            ),
            _ => PluginViolation::new(
                "elicitation.op_unreachable",
                format!("{what} never reached the OP: {err}"),
            ),
        }
    }

    /// Replace the correlation store.
    ///
    /// The store is already a trait object, but [`new`] fixes it to the
    /// in-process implementation, which leaves the lookup paths reachable only
    /// by driving a full dispatch, poll and validate sequence over HTTP. A
    /// caller that wants to seed or inspect correlation state supplies its own.
    ///
    /// [`new`]: CibaApprover::new
    #[must_use]
    pub fn with_store(mut self, store: Arc<dyn CorrelationStore>) -> Self {
        self.store = store;
        self
    }

    async fn do_dispatch(
        &self,
        payload: &ElicitationPayload,
        ext: &Extensions,
    ) -> PluginResult<ElicitationPayload> {
        let login_hint = payload.from();
        if login_hint.is_empty() {
            return deny(
                "elicitation.bad_request",
                "CIBA dispatch requires a resolved approver (login_hint) — `from` \
                 resolved to empty",
            );
        }

        // `requested_expiry` from the step timeout (e.g. "24h"), else the
        // configured default. CIBA wants seconds.
        let requested_expiry = payload
            .timeout()
            .and_then(parse_duration_secs)
            .unwrap_or(self.typed.default_requested_expiry_seconds);
        let requested_expiry = requested_expiry.to_string();

        // Keycloak constrains `binding_message`: ≤50 chars, no spaces,
        // basic plain-text only (verified against Keycloak 26 — a raw
        // purpose with spaces/`$`/punctuation is rejected
        // `invalid_binding_message`). CIBA's binding_message is an
        // anti-phishing correlation code shown on both devices, not the
        // full transaction text — the canonical, human-readable `purpose`
        // is recorded upstream (praxis-policy-apl-core audit). So derive a valid code
        // from it.
        let binding_message = payload.purpose().map(sanitize_binding_message);

        let mut form: Vec<(&str, &str)> = vec![
            ("scope", &self.typed.scope),
            ("login_hint", login_hint),
            ("requested_expiry", &requested_expiry),
        ];
        if let Some(bm) = &binding_message
            && !bm.is_empty()
        {
            form.push(("binding_message", bm));
        }

        // Registering an approval request is not idempotent: repeat one
        // that already landed and a human is asked to approve the same
        // thing twice, from one policy decision. So retry only failures
        // that provably never reached the `OP`.
        let request = match self.op_request(&self.typed.backchannel_endpoint, &form) {
            Ok(r) => r,
            Err(v) => return PluginResult::deny(*v),
        };
        let response = match ext
            .http_request(request, RetryPolicy::undelivered_only())
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return PluginResult::deny(self.op_violation("CIBA backchannel POST", &e));
            },
        };

        if !response.is_success() {
            let status = response.status;
            return deny(
                "elicitation.op_rejected",
                format!("CIBA backchannel rejected ({status})"),
            );
        }

        let parsed = match serde_json::from_slice::<BackchannelResponse>(&response.body) {
            Ok(p) => p,
            Err(e) => {
                return deny(
                    "elicitation.bad_response",
                    format!("CIBA backchannel response wasn't valid JSON: {e}"),
                );
            },
        };

        // The `auth_req_id` IS the elicitation id the agent echoes on
        // retry — opaque and unique, no separate id to generate.
        let id = parsed.auth_req_id;
        let ttl = parsed
            .expires_in
            .filter(|seconds| *seconds > 0)
            .unwrap_or_else(|| requested_expiry.parse::<i64>().unwrap_or(0));
        if ttl <= 0 {
            return deny(
                "elicitation.bad_response",
                "CIBA backchannel expiry must be positive",
            );
        }
        let now = Utc::now();
        let Some(expires_at) = chrono::Duration::try_seconds(ttl)
            .and_then(|duration| now.checked_add_signed(duration))
        else {
            return deny(
                "elicitation.bad_response",
                "CIBA backchannel expiry is out of range",
            );
        };
        let correlation = Correlation {
            expected_approver: login_hint.to_owned(),
            resolved_approver: None,
            route_key: payload.route_key().to_owned(),
            tool: payload.tool().to_owned(),
            requester: payload.requester().to_owned(),
            expires_at,
        };
        if let Err(e) = self.store.put(&id, correlation).await {
            // The OP already prompted the human, so this id is the only link
            // between that prompt and the lost correlation.
            tracing::error!(
                alarm = "ciba_store_unavailable",
                plugin = %self.cfg.name,
                route = payload.route_key(),
                auth_req_id = %id,
                error = %e,
                "CIBA dispatch reached the OP but its correlation was not stored"
            );
            return store_unavailable();
        }

        let mut out = payload.clone();
        out.id = Some(id);
        out.status = Some(ElicitationStatusKind::Pending);
        out.approver = Some(login_hint.to_owned());
        out.expires_at = Some(expires_at.to_rfc3339());
        PluginResult::modify_payload(out)
    }

    async fn do_check(
        &self,
        payload: &ElicitationPayload,
        ext: &Extensions,
    ) -> PluginResult<ElicitationPayload> {
        let id = match payload.elicitation_id() {
            Some(id) => id,
            None => {
                return deny(
                    "elicitation.bad_request",
                    "CIBA check requires an elicitation id",
                );
            },
        };

        let correlation = match self.store.get(id).await {
            Ok(Some(c)) => c,
            Ok(None) => return deny("elicitation.unknown_id", "unknown elicitation id"),
            Err(e) => return self.store_unavailable("check", &e),
        };
        if correlation.route_key != payload.route_key()
            || correlation.tool != payload.tool()
            || correlation.requester != payload.requester()
        {
            return deny(
                "elicitation.binding_mismatch",
                "approval belongs to another route, tool, or requester",
            );
        }

        // Cache short-circuit. The OP's `auth_req_id` is single-use: once a
        // poll succeeds we exchange it for tokens (consuming it) and cache
        // just the approver. A later check — e.g. the confirm-then-apply
        // retry after a `peek` already resolved approval — must NOT re-poll
        // (the spent id would come back `invalid_grant`). Replay the cached
        // approved result instead; `validate` re-compares the approver.
        if correlation.resolved_approver.is_some() {
            return approved_check(payload);
        }

        let form: Vec<(&str, &str)> = vec![("grant_type", GRANT_TYPE_CIBA), ("auth_req_id", id)];

        // The poll looks idempotent and is not: a successful one spends
        // the single-use `auth_req_id`. Repeat a timed-out poll and the
        // spent id comes back `invalid_grant`, turning an approval the
        // human already gave into a denial. Same rule as the dispatch —
        // retry only what provably never arrived.
        let request = match self.op_request(&self.typed.token_endpoint, &form) {
            Ok(r) => r,
            Err(v) => return PluginResult::deny(*v),
        };
        let owner = uuid::Uuid::new_v4().to_string();
        let retry = RetryPolicy::undelivered_only();
        // An undelivered connect failure can consume nearly a full request
        // timeout. Keep the claim through every attempt and backoff so another
        // checker cannot mark an active poll uncertain before it completes.
        let lease = self
            .http_timeout
            .saturating_mul(retry.max_attempts)
            .saturating_add(
                retry
                    .max_backoff
                    .saturating_mul(retry.max_attempts.saturating_sub(1)),
            )
            .saturating_add(Duration::from_secs(5));
        match self
            .store
            .claim_poll(
                id,
                &owner,
                lease,
                payload.route_key(),
                payload.tool(),
                payload.requester(),
            )
            .await
        {
            Ok(PollClaim::Acquired) => {},
            Ok(PollClaim::Busy) => {
                let mut out = payload.clone();
                out.status = Some(ElicitationStatusKind::Pending);
                return PluginResult::modify_payload(out);
            },
            Ok(PollClaim::Resolved) => return approved_check(payload),
            Ok(PollClaim::Missing) => {
                return deny("elicitation.unknown_id", "unknown elicitation id");
            },
            Ok(PollClaim::BindingMismatch) => {
                return deny(
                    "elicitation.binding_mismatch",
                    "approval belongs to another route, tool, or requester",
                );
            },
            Ok(PollClaim::Uncertain) => {
                return self.store_unavailable(
                    "check",
                    &StoreError::new("an earlier OP poll may have spent the approval"),
                );
            },
            Err(e) => return self.store_unavailable("check", &e),
        }
        let response = match ext.http_request(request, retry).await {
            Ok(r) => r,
            Err(e) => {
                let uncertain = matches!(
                    &e,
                    HttpRequestError::Transport(error)
                        | HttpRequestError::TransportWithAttempts { error, .. }
                        if error.may_have_reached_peer()
                );
                let stored = if uncertain {
                    self.store.abandon_poll(id, &owner).await
                } else {
                    self.store.release_poll(id, &owner).await
                };
                if let Err(error) = stored {
                    return self.store_unavailable("check", &error);
                }
                return PluginResult::deny(self.op_violation("CIBA token poll", &e));
            },
        };

        let status = response.status;
        let body = String::from_utf8_lossy(&response.body).into_owned();

        if response.is_success() {
            // Approved — the OP handed back tokens (once). Extract the
            // approver claim NOW and store just that string; we never keep
            // the token at rest (see store.rs). `validate` then compares
            // the stored expected vs resolved approver.
            let parsed: TokenResponse = match serde_json::from_str(&body) {
                Ok(p) => p,
                Err(e) => {
                    if let Err(error) = self.store.abandon_poll(id, &owner).await {
                        return self.store_unavailable("check", &error);
                    }
                    return deny(
                        "elicitation.bad_response",
                        format!("CIBA token response wasn't valid JSON: {e}"),
                    );
                },
            };
            // Prefer the id_token (carries user claims); fall back to the
            // access_token. Extract the approver claim and drop the token.
            let approver = parsed
                .id_token
                .or(parsed.access_token)
                .and_then(|token| decode_jwt_claim(&token, &self.typed.approver_claim));
            let Some(approver) = approver else {
                if let Err(error) = self.store.abandon_poll(id, &owner).await {
                    return self.store_unavailable("check", &error);
                }
                return deny(
                    "elicitation.bad_response",
                    "CIBA token response lacks approver claim",
                );
            };
            if let Err(e) = self.store.complete_poll(id, &owner, approver).await {
                // The OP has spent this auth_req_id. If the store did not
                // commit the write, only a new elicitation can recover it.
                return self.store_unavailable("check", &e);
            }
            // token dropped here — never persisted.
            return approved_check(payload);
        }

        // Non-2xx: a standard OAuth error body drives the lifecycle.
        let err_code = serde_json::from_str::<OAuthError>(&body)
            .map(|e| e.error)
            .unwrap_or_default();

        if err_code == "invalid_grant" {
            match self.store.get(id).await {
                Ok(Some(c)) if c.resolved_approver.is_some() => {
                    if let Err(error) = self.store.release_poll(id, &owner).await {
                        return self.store_unavailable("check", &error);
                    }
                    return approved_check(payload);
                },
                Ok(_) => {},
                Err(error) => return self.store_unavailable("check", &error),
            }
        }

        let (status_kind, outcome) = match err_code.as_str() {
            // Still waiting — both mean "keep polling".
            "authorization_pending" | "slow_down" => (ElicitationStatusKind::Pending, None),
            "expired_token" => (ElicitationStatusKind::Expired, None),
            "access_denied" => (
                ElicitationStatusKind::Resolved,
                Some(ElicitationOutcomeKind::Denied),
            ),
            // Anything else is a genuine failure, not a lifecycle state.
            _ => {
                if let Err(error) = self.store.abandon_poll(id, &owner).await {
                    return self.store_unavailable("check", &error);
                }
                return deny(
                    "elicitation.op_rejected",
                    format!("CIBA token poll failed ({status})"),
                );
            },
        };

        if let Err(error) = self.store.release_poll(id, &owner).await {
            return self.store_unavailable("check", &error);
        }

        let mut out = payload.clone();
        out.status = Some(status_kind);
        out.outcome = outcome;
        PluginResult::modify_payload(out)
    }

    async fn do_validate(&self, payload: &ElicitationPayload) -> PluginResult<ElicitationPayload> {
        let id = match payload.elicitation_id() {
            Some(id) => id,
            None => {
                return deny(
                    "elicitation.bad_request",
                    "CIBA validate requires an elicitation id",
                );
            },
        };

        let correlation = if payload.peek() {
            match self.store.get(id).await {
                Err(e) => return self.store_unavailable("validate", &e),
                Ok(Some(c))
                    if c.route_key == payload.route_key()
                        && c.tool == payload.tool()
                        && c.requester == payload.requester() =>
                {
                    c
                },
                Ok(Some(_)) => {
                    return deny(
                        "elicitation.binding_mismatch",
                        "approval belongs to another route, tool, or requester",
                    );
                },
                Ok(None) => return deny("elicitation.unknown_id", "unknown elicitation id"),
            }
        } else {
            let taken = self
                .store
                .take_if_ready(id, payload.route_key(), payload.tool(), payload.requester())
                .await;
            match taken {
                Err(e) => return self.store_unavailable("validate", &e),
                Ok(TakeResult::Ready(c)) => c,
                Ok(TakeResult::Missing) => {
                    return deny("elicitation.unknown_id", "unknown elicitation id");
                },
                Ok(TakeResult::BindingMismatch) => {
                    return deny(
                        "elicitation.binding_mismatch",
                        "approval belongs to another route, tool, or requester",
                    );
                },
                Ok(TakeResult::Pending) => {
                    return invalid(payload, "elicitation has no resolved approver");
                },
            }
        };
        // Both sides of this comparison are values already stored from the
        // OP's authenticated TLS response, not a token read at rest — this
        // check only asks whether the approver who resolved matches the
        // approver who was asked.
        let resolved = match &correlation.resolved_approver {
            Some(a) => a,
            None => {
                return invalid(
                    payload,
                    &format!(
                        "elicitation has no resolved approver (no `{}` claim was \
                         extracted at check, or it hasn't resolved)",
                        self.typed.approver_claim
                    ),
                );
            },
        };

        let mut out = payload.clone();
        out.approver = Some(resolved.clone());
        if *resolved == correlation.expected_approver {
            out.valid = Some(true);
        } else {
            out.valid = Some(false);
            out.reason = Some(format!(
                "approver mismatch: token names `{resolved}`, expected `{}`",
                correlation.expected_approver
            ));
        }
        PluginResult::modify_payload(out)
    }
}

fn approved_check(payload: &ElicitationPayload) -> PluginResult<ElicitationPayload> {
    let mut out = payload.clone();
    out.status = Some(ElicitationStatusKind::Resolved);
    out.outcome = Some(ElicitationOutcomeKind::Approved);
    PluginResult::modify_payload(out)
}

#[async_trait]
impl Plugin for CibaApprover {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<ElicitationHook> for CibaApprover {
    async fn handle(
        &self,
        payload: &ElicitationPayload,
        ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<ElicitationPayload> {
        if payload.route_key().trim().is_empty() {
            return deny(
                "elicitation.bad_request",
                "CIBA approval requires a non-empty policy route",
            );
        }
        if payload.requester().trim().is_empty() {
            return deny(
                "elicitation.bad_request",
                "CIBA approval requires a non-empty requester subject id",
            );
        }
        // Each operation resolves the transport itself, *after* checking
        // its own arguments, and `validate` never does — it compares a
        // stored approver and touches no network.
        //
        // Order matters: resolving up front would answer a payload with a
        // missing `login_hint` by complaining about a missing capability,
        // sending an operator to fix the wrong file. A malformed request
        // is rejected on its own terms.
        match payload.operation() {
            ElicitationOp::Dispatch => self.do_dispatch(payload, ext).await,
            ElicitationOp::Check => self.do_check(payload, ext).await,
            ElicitationOp::Validate => self.do_validate(payload).await,
        }
    }
}

/// CIBA backchannel auth response (OIDC CIBA core §7.3).
#[derive(Debug, Deserialize)]
struct BackchannelResponse {
    auth_req_id: String,
    #[serde(default)]
    expires_in: Option<i64>,
}

/// Token-endpoint success body (the slice we need).
#[derive(Debug, Deserialize)]
struct TokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
}

/// Standard OAuth error body — `error` is the machine code
/// (`authorization_pending`, `access_denied`, …).
#[derive(Debug, Deserialize, Default)]
struct OAuthError {
    #[serde(default)]
    error: String,
}

/// Build the configured correlation store.
fn build_store(
    plugin: &str,
    store: &StoreConfig,
    context: &FactoryContext,
) -> Result<Arc<dyn CorrelationStore>, Box<PluginError>> {
    match store {
        StoreConfig::Memory(_) => Ok(Arc::new(InMemoryCorrelationStore::new())),
        StoreConfig::Valkey(settings) => valkey_store(plugin, settings, context),
    }
}

#[cfg(feature = "valkey")]
fn valkey_store(
    plugin: &str,
    settings: &serde_json::Map<String, serde_json::Value>,
    context: &FactoryContext,
) -> Result<Arc<dyn CorrelationStore>, Box<PluginError>> {
    let store =
        crate::plugins::elicitation_ciba::valkey_store::ValkeyCorrelationStore::from_settings(
            plugin,
            settings,
            context.session_store(),
        )
        .map_err(|e| cfg_err(plugin, format!("store: {e}")))?;
    Ok(Arc::new(store))
}

#[cfg(not(feature = "valkey"))]
fn valkey_store(
    plugin: &str,
    _settings: &serde_json::Map<String, serde_json::Value>,
    _context: &FactoryContext,
) -> Result<Arc<dyn CorrelationStore>, Box<PluginError>> {
    Err(cfg_err(
        plugin,
        "store kind `valkey` needs the `valkey` feature, which this build does not include"
            .to_owned(),
    ))
}

fn cfg_err(plugin: &str, msg: String) -> Box<PluginError> {
    Box::new(PluginError::Config {
        message: format!("plugin '{plugin}' ({KIND}): {msg}"),
    })
}

fn deny(code: &str, reason: impl Into<String>) -> PluginResult<ElicitationPayload> {
    PluginResult::deny(PluginViolation::new(code, reason.into()))
}

/// A store failure leaves the approval's state unknown, so it denies with its
/// own code rather than reading as a missing id. The backend detail goes to
/// the log only: it can carry server names or ACL text.
fn store_unavailable() -> PluginResult<ElicitationPayload> {
    deny(
        praxis_policy_core::elicitation::STORE_UNAVAILABLE_CODE,
        "approval state is unavailable (fail-closed)",
    )
}

/// `validate` failure that is a *verdict*, not a transport error: the
/// payload comes back with `valid = false` and a reason, and the bridge
/// reads that — the runtime then denies. (A `deny` here would instead be
/// an `on_error` failure path.)
fn invalid(payload: &ElicitationPayload, reason: &str) -> PluginResult<ElicitationPayload> {
    let mut out = payload.clone();
    out.valid = Some(false);
    out.reason = Some(reason.to_owned());
    PluginResult::modify_payload(out)
}

/// Derive a Keycloak-valid CIBA `binding_message` *cue* from a free-text
/// purpose. Keycloak requires ≤50 chars, no spaces, basic plain-text.
///
/// `binding_message` is NOT the approver-facing description — by CIBA
/// design it is a short anti-phishing **correlation cue** shown on both
/// the requester's and the approver's devices so the human can confirm
/// they're approving the same transaction. The full, canonical
/// human-readable context is the step's `purpose` (kept verbatim in the
/// praxis-policy-apl-core audit record) and is delivered to the approver's device by
/// the Authentication Channel + intent registry.
///
/// To keep the cue readable rather than mangled, **whitespace runs become
/// a single `-`** and every *other* disallowed character (`$`, `,`, `'`,
/// non-ASCII) is **dropped**, not dashed. So "Approve Bob's $25,000 raise
/// for Jane Smith" → "Approve-Bobs-25000-raise-for-Jane-Smith". Capped at
/// 50, trailing `-` trimmed.
fn sanitize_binding_message(purpose: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in purpose.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if ch.is_whitespace() && !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        // Any other disallowed char is dropped (keeps the cue readable).
    }
    let capped: String = out.chars().take(50).collect();
    capped.trim_end_matches('-').to_owned()
}

/// Parse a duration string (`"30"`, `"30s"`, `"5m"`, `"24h"`, `"2d"`)
/// into seconds. Bare numbers are seconds. Returns `None` on anything
/// unparseable so the caller can fall back to a default.
fn parse_duration_secs(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = if let Some(rest) = s.strip_suffix('s') {
        (rest, 1)
    } else if let Some(rest) = s.strip_suffix('m') {
        (rest, 60)
    } else if let Some(rest) = s.strip_suffix('h') {
        (rest, 3600)
    } else if let Some(rest) = s.strip_suffix('d') {
        (rest, 86_400)
    } else if s.chars().last().is_some_and(|c| c.is_ascii_digit()) {
        (s, 1)
    } else {
        return None;
    };
    num.trim().parse::<u64>().ok().map(|n| n * mult)
}

/// Decode a single string claim from a JWT's payload segment. Claims
/// extraction only — does NOT verify the signature (see the validate
/// notes). Returns `None` if the token is malformed or the claim is
/// absent / non-string.
fn decode_jwt_claim(token: &str, claim: &str) -> Option<String> {
    let payload_b64 = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    let json: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    json.get(claim)?.as_str().map(str::to_owned)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_units() {
        assert_eq!(parse_duration_secs("30"), Some(30));
        assert_eq!(parse_duration_secs("30s"), Some(30));
        assert_eq!(parse_duration_secs("5m"), Some(300));
        assert_eq!(parse_duration_secs("24h"), Some(86_400));
        assert_eq!(parse_duration_secs("2d"), Some(172_800));
        assert_eq!(parse_duration_secs("nonsense"), None);
        assert_eq!(parse_duration_secs(""), None);
    }

    #[test]
    fn binding_message_is_keycloak_valid() {
        // The real-world purpose that Keycloak rejected raw.
        let bm = sanitize_binding_message("Approve Bob's $25,000 raise for Jane Smith");
        assert!(bm.len() <= 50);
        assert!(!bm.contains(' '));
        assert!(bm.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
        // Whitespace → single `-`; `'`, `$`, `,` dropped (not dashed).
        assert_eq!(bm, "Approve-Bobs-25000-raise-for-Jane-Smith");
        // Caps at 50 and trims a trailing separator.
        let long = sanitize_binding_message(&"x ".repeat(60));
        assert!(long.len() <= 50);
        assert!(!long.ends_with('-'));
        // Empty / all-punctuation collapses to empty (no binding_message sent).
        assert_eq!(sanitize_binding_message("   —   "), "");
    }

    #[test]
    fn decode_claim_from_jwt() {
        // Build a fake JWT: header.payload.sig, payload carries
        // preferred_username. Signature is irrelevant to claim extraction.
        let payload = serde_json::json!({ "preferred_username": "alice", "sub": "u-1" });
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&payload).unwrap());
        let token = format!("aaa.{b64}.bbb");
        assert_eq!(
            decode_jwt_claim(&token, "preferred_username").as_deref(),
            Some("alice")
        );
        assert_eq!(decode_jwt_claim(&token, "sub").as_deref(), Some("u-1"));
        assert!(decode_jwt_claim(&token, "missing").is_none());
        assert!(decode_jwt_claim("not-a-jwt", "sub").is_none());
    }

    // ---- validate ---------------------------------------------------------
    //
    // Validate answers one question: did the party who approved match the party
    // who was asked. Reaching it used to require driving a full dispatch, poll
    // and validate sequence over a mock server, so only the two happy shapes
    // were covered. With an injected store the decision is testable directly,
    // which is what these do.

    fn approver_with(correlations: &[(&str, &str, Option<&str>)]) -> CibaApprover {
        let store = InMemoryCorrelationStore::new();
        for (id, expected, resolved) in correlations {
            store.insert(
                id,
                Correlation {
                    expected_approver: (*expected).to_owned(),
                    resolved_approver: resolved.map(str::to_owned),
                    route_key: "tool:adjust@sandbox".into(),
                    tool: "adjust".into(),
                    requester: "bob".into(),
                    expires_at: Utc::now() + chrono::Duration::hours(1),
                },
            );
        }
        let cfg = PluginConfig {
            name: "manager-approver".into(),
            kind: "elicitation/ciba".into(),
            hooks: vec!["elicit".into()],
            config: Some(serde_json::json!({
                "backchannel_endpoint": "https://idp.example/ciba/auth",
                "token_endpoint": "https://idp.example/token",
                "client_id": "praxis-policy-gateway",
                "client_secret_source": { "kind": "literal", "secret": "shh" },
                "store": { "kind": "memory" },
            })),
            ..Default::default()
        };
        CibaApprover::new(cfg).unwrap().with_store(Arc::new(store))
    }

    fn validate_payload(id: Option<&str>) -> ElicitationPayload {
        let p = ElicitationPayload::new(ElicitationOp::Validate, "approval", "").with_binding(
            "tool:adjust@sandbox",
            "adjust",
            "bob",
        );
        match id {
            Some(id) => p.with_elicitation_id(id),
            None => p,
        }
    }

    #[tokio::test]
    async fn validate_accepts_when_the_resolved_approver_is_the_expected_one() {
        let a = approver_with(&[("REQ-1", "alice", Some("alice"))]);
        let out = a
            .handle(
                &validate_payload(Some("REQ-1")),
                &Extensions::default(),
                &mut PluginContext::new(),
            )
            .await
            .modified_payload
            .expect("validate returns a payload");
        assert_eq!(out.valid, Some(true));
        assert_eq!(out.approver.as_deref(), Some("alice"));
        assert!(out.reason.is_none(), "an accepted validate needs no reason");
    }

    /// The load-bearing case. If someone other than the named approver consents,
    /// the elicitation must come back invalid, and the reason has to name both
    /// parties so the mismatch is visible in an audit trail rather than just
    /// "invalid".
    #[tokio::test]
    async fn validate_rejects_when_a_different_party_approved() {
        let a = approver_with(&[("REQ-1", "alice", Some("bob"))]);
        let out = a
            .handle(
                &validate_payload(Some("REQ-1")),
                &Extensions::default(),
                &mut PluginContext::new(),
            )
            .await
            .modified_payload
            .expect("validate returns a payload");
        assert_eq!(out.valid, Some(false));
        assert_eq!(
            out.approver.as_deref(),
            Some("bob"),
            "the payload reports who actually approved"
        );
        let reason = out.reason.unwrap_or_default();
        assert!(
            reason.contains("bob") && reason.contains("alice"),
            "{reason}"
        );
    }

    /// An id the store has never seen must deny with the plugin code. This is
    /// the replay and guess case: a fabricated correlation id must not pass.
    #[tokio::test]
    async fn validate_rejects_an_unknown_elicitation_id() {
        let a = approver_with(&[]);
        let result = a
            .handle(
                &validate_payload(Some("REQ-does-not-exist")),
                &Extensions::default(),
                &mut PluginContext::new(),
            )
            .await;
        assert!(!result.continue_processing);
        let violation = result.violation.expect("unknown id violation");
        assert_eq!(violation.code, "elicitation.unknown_id");
        assert!(violation.reason.contains("unknown elicitation id"));
    }

    /// A correlation that exists but has not resolved must be invalid, not
    /// accepted-by-default. Treating "nobody has approved yet" as valid would
    /// let a caller skip the approval entirely.
    #[tokio::test]
    async fn validate_rejects_a_correlation_with_no_resolved_approver() {
        let a = approver_with(&[("REQ-1", "alice", None)]);
        let out = a
            .handle(
                &validate_payload(Some("REQ-1")),
                &Extensions::default(),
                &mut PluginContext::new(),
            )
            .await
            .modified_payload
            .expect("validate returns a payload");
        assert_eq!(out.valid, Some(false));
        let reason = out.reason.unwrap_or_default();
        assert!(
            reason.contains("no resolved approver"),
            "the reason must distinguish this from a mismatch: {reason}"
        );
    }

    /// Without an id there is nothing to validate against, so this is a request
    /// error rather than an invalid approval.
    #[tokio::test]
    async fn validate_without_an_elicitation_id_is_a_bad_request() {
        let a = approver_with(&[]);
        let r = a
            .handle(
                &validate_payload(None),
                &Extensions::default(),
                &mut PluginContext::new(),
            )
            .await;
        assert!(!r.continue_processing, "a validate with no id must deny");
        let v = r.violation.expect("violation present");
        assert_eq!(v.code, "elicitation.bad_request");
    }

    #[tokio::test]
    async fn check_without_an_elicitation_id_is_a_bad_request() {
        let a = approver_with(&[]);
        let payload = ElicitationPayload::new(ElicitationOp::Check, "approval", "").with_binding(
            "tool:adjust@sandbox",
            "adjust",
            "bob",
        );
        let r = a
            .handle(&payload, &Extensions::default(), &mut PluginContext::new())
            .await;
        assert!(!r.continue_processing, "a check with no id must deny");
        assert_eq!(
            r.violation.expect("violation present").code,
            "elicitation.bad_request"
        );
    }

    /// Dispatch names the approver via `login_hint`, so an empty one means
    /// there is nobody to ask. It must fail before any backchannel call.
    #[tokio::test]
    async fn dispatch_without_a_login_hint_is_a_bad_request() {
        let a = approver_with(&[]);
        let payload = ElicitationPayload::new(ElicitationOp::Dispatch, "approval", "")
            .with_binding("tool:adjust@sandbox", "adjust", "bob");
        let r = a
            .handle(&payload, &Extensions::default(), &mut PluginContext::new())
            .await;
        assert!(!r.continue_processing, "no approver named must deny");
        assert_eq!(
            r.violation.expect("violation present").code,
            "elicitation.bad_request"
        );
    }

    /// The `Debug` impl exists so an approver can be logged without leaking the
    /// client secret, which is a security property rather than a formatting one.
    #[test]
    fn debug_elides_the_client_secret() {
        let s = format!("{:?}", approver_with(&[]));
        assert!(s.contains("https://idp.example/ciba/auth"), "{s}");
        assert!(s.contains("<elided>"), "{s}");
        assert!(!s.contains("shh"), "the secret must never be printed: {s}");
    }
}
