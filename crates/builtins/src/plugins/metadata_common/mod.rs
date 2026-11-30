// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Private mechanics shared by HTTP-backed builtin adapters.

pub(crate) mod auth;
pub(crate) mod cache;
mod media_type;
pub(crate) mod request;
pub(crate) mod response;
mod template;

use praxis_policy_core::extensions::{AcquiredFacts, MetadataCacheDisposition};
use praxis_policy_core::metadata_callout::{
    CalloutObserver, MetadataCalloutAuditEvent, MetadataCalloutErrorCode,
};

/// Structure observed in a response, without its values.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ResponseCounts {
    pub(crate) nodes: u32,
    pub(crate) rejected_keys: u32,
}

/// One successful callout, before any evaluation is stamped on it.
#[derive(Clone, Debug)]
pub(crate) struct Fetched {
    pub(crate) accepted_status: http::StatusCode,
    pub(crate) response: response::ParsedResponse,
}

/// A normalized runtime failure with no source-controlled detail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CalloutFailure {
    code: MetadataCalloutErrorCode,
    counts: ResponseCounts,
    credential_refused: bool,
}

impl CalloutFailure {
    pub(crate) const fn new(code: MetadataCalloutErrorCode) -> Self {
        Self {
            code,
            counts: ResponseCounts {
                nodes: 0,
                rejected_keys: 0,
            },
            credential_refused: false,
        }
    }

    /// Whether the source refused the credential attached to the call.
    pub(crate) const fn credential_refused(&self) -> bool {
        self.credential_refused
    }

    /// Note a status that refuses the credential attached to the call.
    pub(crate) fn with_status(mut self, status: u16) -> Self {
        self.credential_refused |= status == http::StatusCode::UNAUTHORIZED.as_u16();
        self
    }

    #[cfg(all(test, feature = "crypto-rustcrypto"))]
    pub(crate) const fn with_credential_refused(mut self) -> Self {
        self.credential_refused = true;
        self
    }

    pub(crate) const fn with_counts(mut self, counts: ResponseCounts) -> Self {
        self.counts = counts;
        self
    }

    pub(crate) const fn counts(&self) -> ResponseCounts {
        self.counts
    }

    pub(crate) fn facts(self, cache: MetadataCacheDisposition) -> AcquiredFacts {
        AcquiredFacts::error(self.code, cache)
    }

    pub(crate) const fn code(&self) -> MetadataCalloutErrorCode {
        self.code
    }
}

#[derive(Debug)]
pub(crate) struct TracingCalloutObserver;

impl CalloutObserver for TracingCalloutObserver {
    fn observe(&self, event: &MetadataCalloutAuditEvent) {
        match serde_json::to_string(event) {
            Ok(serialized) if event.cache_key_exemptions() > 0 => tracing::warn!(
                target: "praxis_policy::metadata_callout",
                audit_event = %serialized,
                "metadata callout relied on an incomplete cache key"
            ),
            Ok(event) => tracing::info!(
                target: "praxis_policy::metadata_callout",
                audit_event = %event,
                "metadata callout completed"
            ),
            Err(error) => tracing::warn!(
                target: "praxis_policy::metadata_callout",
                error = %error,
                "metadata callout audit serialization failed"
            ),
        }
    }
}
