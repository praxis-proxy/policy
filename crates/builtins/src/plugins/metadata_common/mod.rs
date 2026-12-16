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
use serde::{Deserialize, Serialize};

/// Structure observed in a response, without its values.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct ResponseCounts {
    pub(crate) nodes: u32,
    pub(crate) rejected_keys: u32,
}

/// One successful callout, before any evaluation is stamped on it.
#[derive(Clone, Debug)]
pub(crate) struct Fetched {
    pub(crate) accepted_status: http::StatusCode,
    pub(crate) response: response::ParsedResponse,
    pub(crate) etag: Option<String>,
    pub(crate) max_age: Option<std::time::Duration>,
    pub(crate) attempts: u32,
    pub(crate) cache: MetadataCacheDisposition,
    pub(crate) breaker_transition:
        Option<praxis_policy_core::metadata_callout::MetadataCircuitBreakerTransition>,
}

/// A normalized runtime failure with no source-controlled detail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CalloutFailure {
    code: MetadataCalloutErrorCode,
    counts: ResponseCounts,
    credential_refused: bool,
    status: Option<u16>,
    transient_source_failure: bool,
    cache_disposition: Option<MetadataCacheDisposition>,
    breaker_transition:
        Option<praxis_policy_core::metadata_callout::MetadataCircuitBreakerTransition>,
    attempts: u32,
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
            status: None,
            transient_source_failure: matches!(
                code,
                MetadataCalloutErrorCode::Timeout | MetadataCalloutErrorCode::UpstreamError
            ),
            cache_disposition: None,
            breaker_transition: None,
            attempts: 0,
        }
    }

    /// Whether the source refused the credential attached to the call.
    pub(crate) const fn credential_refused(&self) -> bool {
        self.credential_refused
    }

    /// Note a status that refuses the credential attached to the call.
    pub(crate) fn with_status(mut self, status: u16) -> Self {
        self.credential_refused |= status == http::StatusCode::UNAUTHORIZED.as_u16();
        self.status = Some(status);
        self
    }

    pub(crate) const fn status(&self) -> Option<u16> {
        self.status
    }

    pub(crate) const fn non_transient(mut self) -> Self {
        self.transient_source_failure = false;
        self
    }

    pub(crate) const fn is_transient_source_failure(&self) -> bool {
        self.transient_source_failure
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

    pub(crate) const fn with_cache_disposition(
        mut self,
        disposition: MetadataCacheDisposition,
    ) -> Self {
        self.cache_disposition = Some(disposition);
        self
    }

    pub(crate) const fn cache_disposition(&self) -> Option<MetadataCacheDisposition> {
        self.cache_disposition
    }

    pub(crate) const fn counts(&self) -> ResponseCounts {
        self.counts
    }

    pub(crate) const fn with_breaker_transition(
        mut self,
        transition: praxis_policy_core::metadata_callout::MetadataCircuitBreakerTransition,
    ) -> Self {
        self.breaker_transition = Some(transition);
        self
    }

    pub(crate) const fn breaker_transition(
        &self,
    ) -> Option<praxis_policy_core::metadata_callout::MetadataCircuitBreakerTransition> {
        self.breaker_transition
    }

    pub(crate) fn facts(self, cache: MetadataCacheDisposition) -> AcquiredFacts {
        AcquiredFacts::error(self.code, cache)
    }

    pub(crate) const fn code(&self) -> MetadataCalloutErrorCode {
        self.code
    }

    pub(crate) const fn with_attempts(mut self, attempts: u32) -> Self {
        self.attempts = attempts;
        self
    }

    pub(crate) const fn attempts(&self) -> u32 {
        self.attempts
    }
}

#[derive(Debug, Default)]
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
