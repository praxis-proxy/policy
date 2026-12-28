// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Whether a call that failed is made again.

#[cfg(verus)]
mod proofs;

#[cfg(verus)]
use vstd::prelude::*;

use crate::http::HttpTransportError;
#[cfg(verus)]
use proofs::*;

/// Whether a repeat is safe and could end differently.
///
/// `repeats_delivered` is [`super::RetryPolicy::retry_delivered`].
#[cfg_attr(verus, verus_spec(result =>
    ensures
        result <==> may_be_repeated(repeats_delivered, *error),
))]
pub(super) fn is_worth_repeating(repeats_delivered: bool, error: &HttpTransportError) -> bool {
    match error {
        // Safe to repeat, but it will fail identically and each attempt feeds
        // the host's circuit breaker.
        HttpTransportError::Rejected(_) => false,
        // A malformed request is deterministic. Repeating it is a busy loop
        // against a bug.
        HttpTransportError::InvalidRequest(_) => false,
        // The peer answered; we declined the answer. A repeat gets the same
        // oversized body.
        HttpTransportError::ResponseTooLarge { .. } => false,
        // A refusal: the same credential is refused again.
        HttpTransportError::UnauthorizedIo(_)
        | HttpTransportError::UnauthorizedResponseTooLarge { .. } => false,
        HttpTransportError::Timeout
        | HttpTransportError::Connect(_)
        | HttpTransportError::Io(_) => repeats_delivered || !error.may_have_reached_peer(),
    }
}

/// Whether to make the call again after `attempts` of at most `max_attempts`,
/// the last of which ended in `error`.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        result <==> attempts < max_attempts && may_be_repeated(repeats_delivered, *error),
))]
pub(super) fn goes_again(
    attempts: u32,
    max_attempts: u32,
    repeats_delivered: bool,
    error: &HttpTransportError,
) -> bool {
    attempts < max_attempts && is_worth_repeating(repeats_delivered, error)
}
