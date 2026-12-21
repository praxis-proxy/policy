// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Elicitation hook family — human-in-the-loop dispatch (approval,
// confirmation, step-up, attestation, …).
//
// Mirrors the delegation/ module layout: the hook marker (via the
// generic hooks layer) plus the hook-specific payload + enums. No
// executor wiring needed — dispatch is free via
// `mgr.invoke_entries::<ElicitationHook>`. The praxis-policy-apl-runtime bridge fills the
// payload and maps the result back to praxis-policy-apl-core's `ElicitationInvoker`
// return types.

/// The elicitation hook.
pub mod hook;
/// The payload carrying the prompt, its state, and the response.
pub mod payload;

pub use hook::{ElicitationHook, HOOK_ELICIT};
pub use payload::{
    ElicitationOp, ElicitationOutcomeKind, ElicitationPayload, ElicitationStatusKind,
};

/// Stable violation code for approval state that could not be read or written.
pub const STORE_UNAVAILABLE_CODE: &str = "elicitation.store_unavailable";

/// Stable violation code for an elicitation id the channel does not hold.
/// The runtime denies it whatever the step's `on_error` says.
pub const UNKNOWN_ID_CODE: &str = "elicitation.unknown_id";

/// Stable violation code for an elicitation id opened by another route, tool,
/// or requester. The runtime denies it whatever the step's `on_error` says.
pub const BINDING_MISMATCH_CODE: &str = "elicitation.binding_mismatch";

/// Violation codes for a channel that could not be reached. On a check or
/// validate these are the only failures that follow the step's `on_error`;
/// any other violation denies, because the approval was not shown to hold.
pub const CHANNEL_FAILURE_CODES: [&str; 4] = [
    "elicitation.no_transport",
    "elicitation.egress_denied",
    "elicitation.op_timeout",
    "elicitation.op_unreachable",
];
