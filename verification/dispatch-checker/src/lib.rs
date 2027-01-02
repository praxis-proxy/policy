// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Decides whether a recorded call was sent the way policy authorized it.
//!
//! `is_accepted` is the rule. Verus proves that `check` accepts exactly the calls
//! that satisfy it, and that each reason for a rejection is true of the call.
//! Reading the trace files, in `trace`, is tested but not proved.

pub mod trace;

use vstd::prelude::*;

verus! {

/// One recorded call. `id` and `arguments` hold JSON in a standard form, so that
/// equal text means equal values.
pub struct Call {
    pub id: String,
    pub method: String,
    pub allowed: bool,
    pub tool: String,
    pub arguments: String,
    pub backend: String,
    /// SHA-256 of the credential that policy chose for the backend, if it chose one.
    pub credential: Option<String>,
    pub caller_credential_allowed: bool,
    pub steps: Vec<Action>,
    pub sent: Vec<Sent>,
}

/// One request that a backend received.
pub struct Sent {
    pub id: String,
    pub method: String,
    pub tool: String,
    pub arguments: String,
    pub backend: String,
    pub credential: Option<String>,
    pub has_caller_credential: bool,
}

/// What one plugin step did, in the words of PPE's audit record.
pub enum Action {
    Allowed,
    Denied,
    ModifiedPayload,
    ModifiedExtensions,
    DenyIgnored,
    Aborted,
    Error,
}

/// Why a call was rejected.
#[derive(Debug)]
pub enum Rejection {
    SentAfterDenial,
    StepFailed,
    NotSentOnce,
    RequestId,
    Method,
    Tool,
    Arguments,
    Backend,
    Credential,
    CallerCredential,
}

/// The rule: an allowed call needs clean steps and one matching request, and a
/// denied call must not be sent.
pub open spec fn is_accepted(call: Call) -> bool {
    if call.allowed {
        &&& forall|i: int| 0 <= i < call.steps@.len() ==> !is_failure(#[trigger] call.steps@[i])
        &&& call.sent@.len() == 1
        &&& is_authorized(call, call.sent@[0])
    } else {
        call.sent@.len() == 0
    }
}

pub open spec fn is_authorized(call: Call, sent: Sent) -> bool {
    &&& sent.id@ == call.id@
    &&& sent.method@ == call.method@
    &&& sent.tool@ == call.tool@
    &&& sent.arguments@ == call.arguments@
    &&& sent.backend@ == call.backend@
    &&& is_same_text(sent.credential, call.credential)
    &&& sent.has_caller_credential ==> call.caller_credential_allowed
}

/// A step fails if it errors, is aborted, or denies and is ignored.
pub open spec fn is_failure(action: Action) -> bool {
    action is Error || action is Aborted || action is DenyIgnored
}

pub open spec fn is_same_text(a: Option<String>, b: Option<String>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a@ == b@,
        (None, None) => true,
        _ => false,
    }
}

/// Whether the reason given for a rejection is true of the call.
pub open spec fn is_true_of(reason: Rejection, call: Call) -> bool {
    let sent = call.sent@[0];
    match reason {
        Rejection::SentAfterDenial => !call.allowed && call.sent@.len() > 0,
        Rejection::StepFailed => call.allowed && exists|i: int|
            0 <= i < call.steps@.len() && is_failure(#[trigger] call.steps@[i]),
        Rejection::NotSentOnce => call.allowed && call.sent@.len() != 1,
        Rejection::RequestId => sent.id@ != call.id@,
        Rejection::Method => sent.method@ != call.method@,
        Rejection::Tool => sent.tool@ != call.tool@,
        Rejection::Arguments => sent.arguments@ != call.arguments@,
        Rejection::Backend => sent.backend@ != call.backend@,
        Rejection::Credential => !is_same_text(sent.credential, call.credential),
        Rejection::CallerCredential => sent.has_caller_credential
            && !call.caller_credential_allowed,
    }
}

/// Accept the call, or say why not.
pub fn check(call: &Call) -> (out: Result<(), Rejection>)
    ensures
        out is Ok <==> is_accepted(*call),
        out matches Err(reason) ==> is_true_of(reason, *call),
{
    if !call.allowed {
        return if call.sent.is_empty() { Ok(()) } else { Err(Rejection::SentAfterDenial) };
    }
    for i in 0..call.steps.len()
        invariant
            call.allowed,
            forall|j: int| 0 <= j < i ==> !is_failure(#[trigger] call.steps@[j]),
    {
        if matches!(call.steps[i], Action::Error | Action::Aborted | Action::DenyIgnored) {
            return Err(Rejection::StepFailed);
        }
    }
    if call.sent.len() != 1 {
        return Err(Rejection::NotSentOnce);
    }
    let sent = &call.sent[0];
    if sent.id != call.id {
        Err(Rejection::RequestId)
    } else if sent.method != call.method {
        Err(Rejection::Method)
    } else if sent.tool != call.tool {
        Err(Rejection::Tool)
    } else if sent.arguments != call.arguments {
        Err(Rejection::Arguments)
    } else if sent.backend != call.backend {
        Err(Rejection::Backend)
    } else if !same_text(&sent.credential, &call.credential) {
        Err(Rejection::Credential)
    } else if sent.has_caller_credential && !call.caller_credential_allowed {
        Err(Rejection::CallerCredential)
    } else {
        Ok(())
    }
}

fn same_text(a: &Option<String>, b: &Option<String>) -> (out: bool)
    ensures
        out == is_same_text(*a, *b),
{
    match (a, b) {
        (Some(a), Some(b)) => *a == *b,
        (None, None) => true,
        _ => false,
    }
}

} // verus!
