// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Steps of [`super::read`] that look into JSON and tell the time.
//!
//! Verus believes the contracts here and does not read the code behind them.
//! Each contract has a test in `super::tests` that must fail when the code
//! breaks it. A step that decides who is in the chain belongs in [`super`],
//! where it is proved.

use chrono::{DateTime, Utc};
use praxis_policy_core::extensions::DelegationHop;
use praxis_policy_core::identity::mapping::ClaimMap;
use serde_json::Value;
#[cfg(verus)]
use vstd::prelude::*;

use super::ActorChainError;
#[cfg(verus)]
use super::proofs::{act_claim, actor_in, earlier_act, levels};

/// The `act` claim. A JSON null names no actor, the same as an absent claim.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(act =>
    ensures
        act is Some <==> act_claim(*claims) is Some,
        act is Some ==> *act->0 == act_claim(*claims)->0,
))]
pub(super) fn act(claims: &ClaimMap) -> Option<&Value> {
    claims.get("act").filter(|act| !act.is_null())
}

/// The non-empty string `sub` of an `act` object.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(sub =>
    ensures
        sub is Some <==> actor_in(*act) is Some,
        sub is Some ==> sub->0@ == actor_in(*act)->0,
))]
pub(super) fn subject(act: &Value) -> Option<&str> {
    act.get("sub")
        .and_then(Value::as_str)
        .filter(|sub| !sub.is_empty())
}

/// Why an `act` names no actor.
#[cfg_attr(verus, verus_verify(external_body))]
pub(super) fn unnamed(act: &Value) -> ActorChainError {
    if act.is_object() {
        ActorChainError::MissingSubject
    } else {
        ActorChainError::NotAnObject
    }
}

/// The `act` inside an `act` object, which is the earlier actor.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(earlier =>
    ensures
        earlier is Some <==> earlier_act(*act) is Some,
        earlier is Some ==> *earlier->0 == earlier_act(*act)->0,
        earlier is Some ==> levels(*earlier->0) < levels(*act),
))]
pub(super) fn earlier(act: &Value) -> Option<&Value> {
    act.get("act").filter(|earlier| !earlier.is_null())
}

/// The hop that records who delegated.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(hop =>
    ensures
        hop.subject_id@ == delegator@,
))]
pub(super) fn hop(delegator: &str, timestamp: DateTime<Utc>) -> DelegationHop {
    DelegationHop {
        subject_id: delegator.to_owned(),
        timestamp,
        ..DelegationHop::default()
    }
}

/// The token's `iat`, or `now` when it has none, is not a number, or lies
/// ahead of the clock by skew. `iat` is a `NumericDate`, so it may carry a
/// fraction, which is kept.
#[cfg_attr(verus, verus_verify(external_body))]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    reason = "the value is clamped to the clock, so it fits in i64, and epoch milliseconds stay far below 2^53"
)]
pub(super) fn issued_at(claims: &ClaimMap, now: DateTime<Utc>) -> DateTime<Utc> {
    let Some(iat) = claims.get("iat").and_then(Value::as_f64) else {
        return now;
    };
    let millis = (iat * 1000.0).floor();
    if !millis.is_finite() || millis > now.timestamp_millis() as f64 {
        return now;
    }
    DateTime::from_timestamp_millis(millis as i64).unwrap_or(now)
}

/// Seconds from `issued_at` to `now`.
#[cfg_attr(verus, verus_verify(external_body))]
#[allow(
    clippy::cast_precision_loss,
    reason = "epoch milliseconds stay far below 2^53"
)]
pub(super) fn age_seconds(issued_at: DateTime<Utc>, now: DateTime<Utc>) -> f64 {
    (now.timestamp_millis() - issued_at.timestamp_millis()) as f64 / 1000.0
}
