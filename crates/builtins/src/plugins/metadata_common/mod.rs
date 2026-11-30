// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Private mechanics shared by HTTP-backed builtin adapters.

pub(crate) mod auth;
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

/// A normalized runtime failure with no source-controlled detail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CalloutFailure {
    code: MetadataCalloutErrorCode,
    counts: ResponseCounts,
}

impl CalloutFailure {
    pub(crate) const fn new(code: MetadataCalloutErrorCode) -> Self {
        Self {
            code,
            counts: ResponseCounts {
                nodes: 0,
                rejected_keys: 0,
            },
        }
    }

    pub(crate) const fn with_counts(mut self, counts: ResponseCounts) -> Self {
        self.counts = counts;
        self
    }

    pub(crate) const fn counts(&self) -> ResponseCounts {
        self.counts
    }

    pub(crate) fn facts(self) -> AcquiredFacts {
        AcquiredFacts::error(self.code, MetadataCacheDisposition::Disabled)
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
