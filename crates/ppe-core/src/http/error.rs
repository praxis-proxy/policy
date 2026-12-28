// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Why an outbound call has no answer, and what that says about the server.

#[cfg(verus)]
pub(crate) mod proofs;

use std::fmt;

#[cfg(verus)]
use proofs::*;
#[cfg(verus)]
use vstd::prelude::*;

/// Why an outbound request did not produce a response.
///
/// Transport-level only. A response with a discouraging status code is
/// an `Ok(HttpResponse)`, because only the caller knows what a given
/// status means for its own protocol.
///
/// `#[non_exhaustive]` because a host may distinguish failures this
/// crate has no vocabulary for yet; a caller matching exhaustively today
/// should not break when one is added.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub enum HttpTransportError {
    /// The request exceeded its deadline.
    ///
    /// Distinct from [`Self::Connect`] and [`Self::Io`] because callers
    /// act on it differently. `identity-jwt` treats a timed-out JWKS
    /// fetch as soft-fail-at-boot rather than a configuration error, and
    /// a delegation timeout must map to "unknown" rather than
    /// "rejected", since a token may still have been minted.
    Timeout,

    /// The connection could not be established.
    Connect(String),

    /// The connection was established but the exchange failed.
    Io(String),

    /// A `401` arrived but its body failed to read.
    ///
    /// Kept apart from [`Self::Io`] so a caller still sees the refusal and
    /// can retire the credential it sent.
    UnauthorizedIo(String),

    /// The request could not be formed — an unparseable URL, an illegal
    /// header. Always a bug or a configuration error, never transient.
    InvalidRequest(String),

    /// The response body exceeded the request's ceiling. The body is
    /// discarded rather than truncated.
    ResponseTooLarge {
        /// Bytes seen before the read was abandoned.
        actual: usize,
        /// The ceiling that was exceeded.
        limit: usize,
    },

    /// A `401` arrived with a body over the request's ceiling.
    ///
    /// Kept apart from [`Self::ResponseTooLarge`] so a caller still sees the
    /// refusal and can retire the credential it sent.
    UnauthorizedResponseTooLarge {
        /// Bytes seen before the read was abandoned.
        actual: usize,
        /// The ceiling that was exceeded.
        limit: usize,
    },

    /// The host declined to make the request at all.
    ///
    /// Egress policy, an SSRF guard, admission control, or an open
    /// circuit. Deliberately distinct from [`Self::Connect`]: "we
    /// declined to try" and "we tried and failed" send an operator to
    /// different places, and collapsing them turns a blocked destination
    /// into a phantom network problem.
    Rejected(String),
}

#[cfg_attr(verus, verus_verify)]
impl HttpTransportError {
    /// Whether the peer may have received and acted on the request.
    ///
    /// This is the question a caller actually needs, and it is not the
    /// same as "should I retry". Retry safety is idempotency plus this;
    /// only the caller knows the first half. A JWKS `GET` is safe to
    /// repeat regardless. An RFC 8693 token exchange is not: repeat one
    /// that already landed and the `IdP` mints a second credential
    /// nobody is tracking.
    ///
    /// `true` means *unknown*, not *certain*. A timeout cannot
    /// distinguish "never arrived" from "arrived, and the response was
    /// lost on the way back", so it answers `true` and the caller must
    /// treat the outcome as indeterminate rather than failed.
    ///
    /// This maps onto the effect-log triad a delegating plugin records:
    /// `false` is a clean `rejected`, `true` is `unknown` and wants
    /// reconciliation rather than an assumption.
    #[cfg_attr(verus, verus_spec(result =>
        ensures
            result == may_have_arrived(*self),
    ))]
    pub fn may_have_reached_peer(&self) -> bool {
        match self {
            // Nothing was ever sent.
            Self::Connect(_) | Self::InvalidRequest(_) | Self::Rejected(_) => false,
            // Sent, and the outcome is genuinely unknown.
            Self::Timeout | Self::Io(_) => true,
            // Definitely delivered and answered — we just refused to
            // buffer the answer.
            Self::ResponseTooLarge { .. }
            | Self::UnauthorizedIo(_)
            | Self::UnauthorizedResponseTooLarge { .. } => true,
        }
    }
}

impl fmt::Display for HttpTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => write!(f, "request timed out"),
            Self::Connect(m) => write!(f, "connection failed: {m}"),
            Self::Io(m) => write!(f, "transport error: {m}"),
            Self::UnauthorizedIo(m) => write!(f, "transport error after a 401: {m}"),
            Self::InvalidRequest(m) => write!(f, "malformed request: {m}"),
            Self::ResponseTooLarge { actual, limit } => write!(
                f,
                "response body exceeded the {limit}-byte ceiling (saw at least {actual} bytes)"
            ),
            Self::UnauthorizedResponseTooLarge { actual, limit } => write!(
                f,
                "401 response body exceeded the {limit}-byte ceiling (saw at least {actual} bytes)"
            ),
            Self::Rejected(m) => write!(f, "request refused by the host: {m}"),
        }
    }
}

impl std::error::Error for HttpTransportError {}
