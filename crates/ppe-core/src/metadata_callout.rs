// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Stable failure and observation contracts for metadata callouts.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use http::{StatusCode, uri::Authority};
use serde::Serialize;

use crate::extensions::{MetadataCacheDisposition, MetadataOutcome};

/// Current serialized schema version for [`MetadataCalloutAuditEvent`].
pub const METADATA_CALLOUT_AUDIT_SCHEMA_VERSION: u16 = 1;

/// Whether a metadata source failure may succeed on a later attempt.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataCalloutErrorClass {
    /// A later attempt may succeed without configuration changes.
    Recoverable,
    /// Operator, policy, authentication, or response correction is required.
    Fatal,
}

/// Stable source-owned failure codes for HTTP metadata acquisition.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum MetadataCalloutErrorCode {
    /// No authenticated subject was available.
    #[serde(rename = "metadata.subject_required")]
    SubjectRequired,
    /// The connect, attempt, or invocation deadline expired.
    #[serde(rename = "metadata.timeout")]
    Timeout,
    /// The transport failed or the source returned a server error.
    #[serde(rename = "metadata.upstream_error")]
    UpstreamError,
    /// The source's concurrency limit was full.
    #[serde(rename = "metadata.overloaded")]
    Overloaded,
    /// The source circuit breaker refused the call.
    #[serde(rename = "metadata.circuit_open")]
    CircuitOpen,
    /// Source authentication or credential acquisition failed.
    #[serde(rename = "metadata.auth_failed")]
    AuthFailed,
    /// The response exceeded its configured byte ceiling.
    #[serde(rename = "metadata.response_too_large")]
    ResponseTooLarge,
    /// The status, media type, shape, bounds, or projection was invalid.
    #[serde(rename = "metadata.bad_response")]
    BadResponse,
    /// Host egress policy rejected the destination.
    #[serde(rename = "metadata.rejected_destination")]
    RejectedDestination,
}

impl MetadataCalloutErrorCode {
    /// Stable serialized policy spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SubjectRequired => "metadata.subject_required",
            Self::Timeout => "metadata.timeout",
            Self::UpstreamError => "metadata.upstream_error",
            Self::Overloaded => "metadata.overloaded",
            Self::CircuitOpen => "metadata.circuit_open",
            Self::AuthFailed => "metadata.auth_failed",
            Self::ResponseTooLarge => "metadata.response_too_large",
            Self::BadResponse => "metadata.bad_response",
            Self::RejectedDestination => "metadata.rejected_destination",
        }
    }

    /// Operational recovery class defined by the metadata callout contract.
    #[must_use]
    pub const fn class(self) -> MetadataCalloutErrorClass {
        match self {
            Self::Timeout | Self::UpstreamError | Self::Overloaded | Self::CircuitOpen => {
                MetadataCalloutErrorClass::Recoverable
            },
            Self::SubjectRequired
            | Self::AuthFailed
            | Self::ResponseTooLarge
            | Self::BadResponse
            | Self::RejectedDestination => MetadataCalloutErrorClass::Fatal,
        }
    }
}

impl fmt::Display for MetadataCalloutErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<MetadataCalloutErrorCode> for String {
    fn from(code: MetadataCalloutErrorCode) -> Self {
        code.as_str().to_owned()
    }
}

/// One circuit-breaker state change associated with a callout.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataCircuitBreakerTransition {
    /// Counted failures opened a closed breaker.
    ClosedToOpen,
    /// The recovery interval admitted probes.
    OpenToHalfOpen,
    /// A successful probe restored normal operation.
    HalfOpenToClosed,
    /// A failed probe reopened the breaker.
    HalfOpenToOpen,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "outcome")]
enum MetadataCalloutAuditResult {
    Success,
    Error {
        error_code: MetadataCalloutErrorCode,
    },
}

/// Versioned, value-free audit record for one metadata source operation.
///
/// The closed schema intentionally has no URL, header, body, secret, response
/// value, or raw-error field. `authority` is constructed from HTTP's parsed
/// [`Authority`] type, so query data cannot enter through it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MetadataCalloutAuditEvent {
    #[serde(skip_serializing_if = "Option::is_none")]
    accepted_status: Option<u16>,
    authority: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    breaker_transition: Option<MetadataCircuitBreakerTransition>,
    cache: MetadataCacheDisposition,
    cache_key_exemptions: u32,
    credential_interpolation: bool,
    instance: String,
    latency_milliseconds: u64,
    method: String,
    rejected_key_count: u32,
    response_node_count: u32,
    retry_count: u32,
    #[serde(flatten)]
    result: MetadataCalloutAuditResult,
    schema_version: u16,
    stale: bool,
}

impl MetadataCalloutAuditEvent {
    /// Create an audit record for a successful source operation.
    #[must_use]
    pub fn success(
        instance: impl Into<String>,
        authority: &Authority,
        cache: MetadataCacheDisposition,
    ) -> Self {
        Self::new(
            instance,
            authority,
            cache,
            MetadataCalloutAuditResult::Success,
        )
    }

    /// Create an audit record for a successful source operation with its accepted status.
    #[must_use]
    pub fn success_with_accepted_status(
        instance: impl Into<String>,
        authority: &Authority,
        cache: MetadataCacheDisposition,
        status: StatusCode,
    ) -> Self {
        let mut event = Self::success(instance, authority, cache);
        event.accepted_status = Some(status.as_u16());
        event
    }

    /// Create an audit record for a normalized source failure.
    #[must_use]
    pub fn error(
        instance: impl Into<String>,
        authority: &Authority,
        cache: MetadataCacheDisposition,
        error_code: MetadataCalloutErrorCode,
    ) -> Self {
        Self::new(
            instance,
            authority,
            cache,
            MetadataCalloutAuditResult::Error { error_code },
        )
    }

    /// Attach a circuit-breaker transition caused by this operation.
    #[must_use]
    pub const fn with_breaker_transition(
        mut self,
        transition: MetadataCircuitBreakerTransition,
    ) -> Self {
        self.breaker_transition = Some(transition);
        self
    }

    /// Record that an explicitly permitted credential field was interpolated.
    #[must_use]
    pub const fn with_credential_interpolation(mut self) -> Self {
        self.credential_interpolation = true;
        self
    }

    /// Record how many template references this evaluation's cache key does not
    /// cover.
    #[must_use]
    pub const fn with_cache_key_exemptions(mut self, exemptions: u32) -> Self {
        self.cache_key_exemptions = exemptions;
        self
    }

    /// Attach bounded structural response counts, never response values.
    #[must_use]
    pub const fn with_response_counts(mut self, nodes: u32, rejected_keys: u32) -> Self {
        self.response_node_count = nodes;
        self.rejected_key_count = rejected_keys;
        self
    }

    /// Attach bounded operation telemetry. `retries` excludes the first attempt.
    #[must_use]
    pub fn with_operation(
        mut self,
        method: impl Into<String>,
        latency_milliseconds: u64,
        retries: u32,
    ) -> Self {
        self.method = method.into();
        self.latency_milliseconds = latency_milliseconds;
        self.retry_count = retries;
        self
    }

    /// Parsed source authority without path or query data.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Cache disposition for this evaluation.
    #[must_use]
    pub const fn cache(&self) -> MetadataCacheDisposition {
        self.cache
    }

    /// Recorded operation latency in milliseconds.
    #[must_use]
    pub const fn latency_milliseconds(&self) -> u64 {
        self.latency_milliseconds
    }

    /// Number of retries after the initial attempt.
    #[must_use]
    pub const fn retry_count(&self) -> u32 {
        self.retry_count
    }

    /// How many template references the cache key does not cover.
    #[must_use]
    pub const fn cache_key_exemptions(&self) -> u32 {
        self.cache_key_exemptions
    }

    /// Normalized source error code, when the operation failed.
    #[must_use]
    pub const fn error_code(&self) -> Option<MetadataCalloutErrorCode> {
        match self.result {
            MetadataCalloutAuditResult::Success => None,
            MetadataCalloutAuditResult::Error { error_code } => Some(error_code),
        }
    }

    /// Configured metadata source instance.
    #[must_use]
    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// Source-owned acquisition outcome.
    #[must_use]
    pub const fn outcome(&self) -> MetadataOutcome {
        match self.result {
            MetadataCalloutAuditResult::Success => MetadataOutcome::Success,
            MetadataCalloutAuditResult::Error { .. } => MetadataOutcome::Error,
        }
    }

    fn new(
        instance: impl Into<String>,
        authority: &Authority,
        cache: MetadataCacheDisposition,
        result: MetadataCalloutAuditResult,
    ) -> Self {
        let authority = authority
            .as_str()
            .rsplit_once('@')
            .map_or_else(|| authority.as_str(), |(_, host)| host)
            .to_owned();
        Self {
            accepted_status: None,
            authority,
            breaker_transition: None,
            cache,
            cache_key_exemptions: 0,
            credential_interpolation: false,
            instance: instance.into(),
            latency_milliseconds: 0,
            method: String::new(),
            rejected_key_count: 0,
            response_node_count: 0,
            retry_count: 0,
            result,
            schema_version: METADATA_CALLOUT_AUDIT_SCHEMA_VERSION,
            stale: cache == MetadataCacheDisposition::Stale,
        }
    }
}

/// Consumer of value-free metadata callout observations.
pub trait CalloutObserver: Send + Sync {
    /// Observe one completed source operation.
    fn observe(&self, event: &MetadataCalloutAuditEvent);
}

/// Bounded, process-local metrics for metadata callouts.
///
/// The observer records aggregate values only. It deliberately has no URL,
/// tenant, principal, credential, response, or raw-error labels, so adding a
/// new source cannot create an unbounded metrics-cardinality problem.
#[derive(Debug)]
pub struct CalloutMetrics {
    enabled: bool,
    instances: Mutex<HashMap<String, Arc<CalloutMetricCounters>>>,
}

#[derive(Debug, Default)]
struct CalloutMetricCounters {
    instance_label: String,
    total: AtomicU64,
    successes: AtomicU64,
    errors: AtomicU64,
    duration_millis: AtomicU64,
    retries: AtomicU64,
    cache_hit: AtomicU64,
    cache_miss: AtomicU64,
    cache_disabled: AtomicU64,
    cache_revalidated: AtomicU64,
    cache_stale: AtomicU64,
    cache_oversize: AtomicU64,
    duration_le_10ms: AtomicU64,
    duration_le_50ms: AtomicU64,
    duration_le_100ms: AtomicU64,
    duration_le_250ms: AtomicU64,
    duration_le_500ms: AtomicU64,
    duration_le_1000ms: AtomicU64,
    duration_over_1000ms: AtomicU64,
}

impl Default for CalloutMetrics {
    fn default() -> Self {
        Self {
            enabled: true,
            instances: Mutex::new(HashMap::new()),
        }
    }
}

/// Snapshot of [`CalloutMetrics`] counters.
///
/// `#[non_exhaustive]` so a counter can be added without breaking hosts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct CalloutMetricsSnapshot {
    /// Number of completed callouts.
    pub total: u64,
    /// Number of completed callouts with successful outcomes.
    pub successes: u64,
    /// Number of completed callouts with normalized errors.
    pub errors: u64,
    /// Sum of observed callout latency in milliseconds.
    pub duration_millis: u64,
    /// Sum of retry attempts after each initial call.
    pub retries: u64,
    /// Number of cache hits.
    pub cache_hit: u64,
    /// Number of cache misses.
    pub cache_miss: u64,
    /// Number of cache bypasses.
    pub cache_disabled: u64,
    /// Number of cache revalidations.
    pub cache_revalidated: u64,
    /// Number of stale cache serves.
    pub cache_stale: u64,
    /// Number of complete responses bypassed because they exceeded the cache entry bound.
    pub cache_oversize: u64,
    /// Callouts completed within each latency bucket, in milliseconds.
    pub duration_le_10ms: u64,
    /// Callouts completed in at most 50 milliseconds.
    pub duration_le_50ms: u64,
    /// Callouts completed in at most 100 milliseconds.
    pub duration_le_100ms: u64,
    /// Callouts completed in at most 250 milliseconds.
    pub duration_le_250ms: u64,
    /// Callouts completed in at most 500 milliseconds.
    pub duration_le_500ms: u64,
    /// Callouts completed in at most 1000 milliseconds.
    pub duration_le_1000ms: u64,
    /// Callouts exceeding 1000 milliseconds.
    pub duration_over_1000ms: u64,
}

impl CalloutMetrics {
    /// Construct a zero-cost observer for hosts that disable metrics.
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            instances: Mutex::new(HashMap::new()),
        }
    }

    /// Read a consistent-enough aggregate snapshot across configured sources.
    #[must_use]
    pub fn snapshot(&self) -> CalloutMetricsSnapshot {
        if !self.enabled {
            return CalloutMetricsSnapshot::default();
        }
        self.instances
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .fold(CalloutMetricsSnapshot::default(), |mut sum, counters| {
                sum.add_assign(counters.snapshot());
                sum
            })
    }

    /// Read one configured source's counters.
    #[must_use]
    pub fn snapshot_for(&self, instance: &str) -> CalloutMetricsSnapshot {
        if !self.enabled {
            return CalloutMetricsSnapshot::default();
        }
        self.instances
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(instance)
            .map_or_else(CalloutMetricsSnapshot::default, |counters| {
                counters.snapshot()
            })
    }

    /// Render the stable metric names defined by the metadata callout
    /// contract for one instance, in Prometheus text format with `# HELP`
    /// and `# TYPE` lines. `instance` is escaped as a label value; no request
    /// or response data is accepted here.
    #[must_use]
    pub fn prometheus(&self, instance: &str) -> String {
        let (instance_label, snapshot) = self
            .instances
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(instance)
            .map_or_else(
                || {
                    (
                        bounded_instance(instance),
                        CalloutMetricsSnapshot::default(),
                    )
                },
                |counters| (counters.instance_label.clone(), counters.snapshot()),
            );
        render_families(&[(instance_label, snapshot)])
    }

    /// Render all configured source instances in Prometheus text format.
    ///
    /// Each metric family appears once, with its `# HELP` and `# TYPE` lines
    /// followed by the samples of every instance.
    #[must_use]
    pub fn prometheus_all(&self) -> String {
        let mut instances: Vec<_> = self
            .instances
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(|counters| (counters.instance_label.clone(), counters.snapshot()))
            .collect();
        instances.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        render_families(&instances)
    }

    fn counters_for(&self, instance: &str) -> Option<Arc<CalloutMetricCounters>> {
        if !self.enabled {
            return None;
        }
        let mut instances = self
            .instances
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(counters) = instances.get(instance) {
            return Some(Arc::clone(counters));
        }
        let counters = Arc::new(CalloutMetricCounters {
            instance_label: bounded_instance(instance),
            ..CalloutMetricCounters::default()
        });
        instances.insert(instance.to_owned(), Arc::clone(&counters));
        Some(counters)
    }
}

/// Render the three metric families, each grouped across `instances`.
fn render_families(instances: &[(String, CalloutMetricsSnapshot)]) -> String {
    let mut output = String::from(
        "# HELP ppe_metadata_callout_total Completed metadata callouts by outcome.\n\
         # TYPE ppe_metadata_callout_total counter\n",
    );
    for (label, snapshot) in instances {
        output.push_str(&format!(
            "ppe_metadata_callout_total{{instance=\"{label}\",outcome=\"success\"}} {}\n\
             ppe_metadata_callout_total{{instance=\"{label}\",outcome=\"error\"}} {}\n",
            snapshot.successes, snapshot.errors,
        ));
    }
    output.push_str(
        "# HELP ppe_metadata_callout_duration_seconds Metadata callout latency.\n\
         # TYPE ppe_metadata_callout_duration_seconds histogram\n",
    );
    for (label, snapshot) in instances {
        // From the buckets, not `total`, which a concurrent observation may
        // have left behind them.
        let observed = snapshot
            .duration_le_1000ms
            .saturating_add(snapshot.duration_over_1000ms);
        for (bound, count) in [
            ("0.01", snapshot.duration_le_10ms),
            ("0.05", snapshot.duration_le_50ms),
            ("0.1", snapshot.duration_le_100ms),
            ("0.25", snapshot.duration_le_250ms),
            ("0.5", snapshot.duration_le_500ms),
            ("1", snapshot.duration_le_1000ms),
            ("+Inf", observed),
        ] {
            output.push_str(&format!(
                "ppe_metadata_callout_duration_seconds_bucket{{instance=\"{label}\",le=\"{bound}\"}} {count}\n"
            ));
        }
        output.push_str(&format!(
            "ppe_metadata_callout_duration_seconds_sum{{instance=\"{label}\"}} {}.{:03}\n\
             ppe_metadata_callout_duration_seconds_count{{instance=\"{label}\"}} {}\n",
            snapshot.duration_millis / 1_000,
            snapshot.duration_millis % 1_000,
            observed,
        ));
    }
    output.push_str(
        "# HELP ppe_metadata_cache_total Metadata cache results.\n\
         # TYPE ppe_metadata_cache_total counter\n",
    );
    for (label, snapshot) in instances {
        for (result, count) in [
            ("hit", snapshot.cache_hit),
            ("miss", snapshot.cache_miss),
            ("disabled", snapshot.cache_disabled),
            ("revalidated", snapshot.cache_revalidated),
            ("stale", snapshot.cache_stale),
            ("oversize", snapshot.cache_oversize),
        ] {
            output.push_str(&format!(
                "ppe_metadata_cache_total{{instance=\"{label}\",result=\"{result}\"}} {count}\n"
            ));
        }
    }
    output
}

fn bounded_instance(instance: &str) -> String {
    // FNV-1a keeps the label stable across restarts without a crypto feature.
    let hash = instance
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
    let suffix = format!("_{hash:016x}");
    let prefix_limit = 64 - suffix.len();
    let mut bounded = String::with_capacity(prefix_limit);
    for character in instance.chars() {
        if bounded.len() == prefix_limit {
            break;
        }
        bounded.push(
            if character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.') {
                character
            } else {
                '_'
            },
        );
    }
    if bounded.is_empty() {
        bounded.push('_');
    }
    bounded.push_str(&suffix);
    bounded
}

impl CalloutObserver for CalloutMetrics {
    fn observe(&self, event: &MetadataCalloutAuditEvent) {
        let Some(counters) = self.counters_for(event.instance()) else {
            return;
        };
        counters.total.fetch_add(1, Ordering::Relaxed);
        counters
            .duration_millis
            .fetch_add(event.latency_milliseconds(), Ordering::Relaxed);
        counters
            .retries
            .fetch_add(u64::from(event.retry_count()), Ordering::Relaxed);
        if event.outcome() == MetadataOutcome::Error {
            counters.errors.fetch_add(1, Ordering::Relaxed);
        } else {
            counters.successes.fetch_add(1, Ordering::Relaxed);
        }
        let latency = event.latency_milliseconds();
        // Widest bucket first, while `snapshot` reads narrowest first, so a
        // concurrent snapshot never sees a narrower bucket above a wider one.
        if latency > 1_000 {
            counters
                .duration_over_1000ms
                .fetch_add(1, Ordering::Relaxed);
        }
        for bucket in [
            (1_000, &counters.duration_le_1000ms),
            (500, &counters.duration_le_500ms),
            (250, &counters.duration_le_250ms),
            (100, &counters.duration_le_100ms),
            (50, &counters.duration_le_50ms),
            (10, &counters.duration_le_10ms),
        ] {
            if latency <= bucket.0 {
                bucket.1.fetch_add(1, Ordering::Relaxed);
            }
        }
        match event.cache() {
            MetadataCacheDisposition::Hit => counters.cache_hit.fetch_add(1, Ordering::Relaxed),
            MetadataCacheDisposition::Miss => counters.cache_miss.fetch_add(1, Ordering::Relaxed),
            MetadataCacheDisposition::Disabled => {
                counters.cache_disabled.fetch_add(1, Ordering::Relaxed)
            },
            MetadataCacheDisposition::Revalidated => {
                counters.cache_revalidated.fetch_add(1, Ordering::Relaxed)
            },
            MetadataCacheDisposition::Stale => counters.cache_stale.fetch_add(1, Ordering::Relaxed),
            MetadataCacheDisposition::Oversize => {
                counters.cache_oversize.fetch_add(1, Ordering::Relaxed)
            },
        };
    }
}

impl CalloutMetricCounters {
    fn snapshot(&self) -> CalloutMetricsSnapshot {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        CalloutMetricsSnapshot {
            total: load(&self.total),
            successes: load(&self.successes),
            errors: load(&self.errors),
            duration_millis: load(&self.duration_millis),
            retries: load(&self.retries),
            cache_hit: load(&self.cache_hit),
            cache_miss: load(&self.cache_miss),
            cache_disabled: load(&self.cache_disabled),
            cache_revalidated: load(&self.cache_revalidated),
            cache_stale: load(&self.cache_stale),
            cache_oversize: load(&self.cache_oversize),
            duration_le_10ms: load(&self.duration_le_10ms),
            duration_le_50ms: load(&self.duration_le_50ms),
            duration_le_100ms: load(&self.duration_le_100ms),
            duration_le_250ms: load(&self.duration_le_250ms),
            duration_le_500ms: load(&self.duration_le_500ms),
            duration_le_1000ms: load(&self.duration_le_1000ms),
            duration_over_1000ms: load(&self.duration_over_1000ms),
        }
    }
}

impl CalloutMetricsSnapshot {
    fn add_assign(&mut self, other: Self) {
        self.total += other.total;
        self.successes += other.successes;
        self.errors += other.errors;
        self.duration_millis += other.duration_millis;
        self.retries += other.retries;
        self.cache_hit += other.cache_hit;
        self.cache_miss += other.cache_miss;
        self.cache_disabled += other.cache_disabled;
        self.cache_revalidated += other.cache_revalidated;
        self.cache_stale += other.cache_stale;
        self.cache_oversize += other.cache_oversize;
        self.duration_le_10ms += other.duration_le_10ms;
        self.duration_le_50ms += other.duration_le_50ms;
        self.duration_le_100ms += other.duration_le_100ms;
        self.duration_le_250ms += other.duration_le_250ms;
        self.duration_le_500ms += other.duration_le_500ms;
        self.duration_le_1000ms += other.duration_le_1000ms;
        self.duration_over_1000ms += other.duration_over_1000ms;
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::extensions::AcquiredFacts;

    #[test]
    fn metrics_are_aggregate_and_count_each_observation_once() {
        let metrics = CalloutMetrics::default();
        let authority: Authority = "metadata.example".parse().expect("authority");
        let success =
            MetadataCalloutAuditEvent::success("source", &authority, MetadataCacheDisposition::Hit)
                .with_operation("GET", 12, 2);
        let error = MetadataCalloutAuditEvent::error(
            "source",
            &authority,
            MetadataCacheDisposition::Miss,
            MetadataCalloutErrorCode::Timeout,
        )
        .with_operation("GET", 8, 1);
        let breaker_fast_fail = MetadataCalloutAuditEvent::error(
            "source",
            &authority,
            MetadataCacheDisposition::Stale,
            MetadataCalloutErrorCode::CircuitOpen,
        )
        .with_breaker_transition(MetadataCircuitBreakerTransition::ClosedToOpen)
        .with_operation("GET", 1, 0);
        let slow = MetadataCalloutAuditEvent::success(
            "source",
            &authority,
            MetadataCacheDisposition::Disabled,
        )
        .with_operation("GET", 1_001, 0);
        let oversize = MetadataCalloutAuditEvent::success(
            "source",
            &authority,
            MetadataCacheDisposition::Oversize,
        )
        .with_operation("GET", 5, 0);
        metrics.observe(&success);
        metrics.observe(&error);
        metrics.observe(&breaker_fast_fail);
        metrics.observe(&slow);
        metrics.observe(&oversize);
        assert_eq!(
            metrics.snapshot(),
            CalloutMetricsSnapshot {
                total: 5,
                successes: 3,
                errors: 2,
                duration_millis: 1_027,
                retries: 3,
                cache_hit: 1,
                cache_miss: 1,
                cache_disabled: 1,
                cache_revalidated: 0,
                cache_stale: 1,
                cache_oversize: 1,
                duration_le_10ms: 3,
                duration_le_50ms: 4,
                duration_le_100ms: 4,
                duration_le_250ms: 4,
                duration_le_500ms: 4,
                duration_le_1000ms: 4,
                duration_over_1000ms: 1,
            }
        );
        let source_label = bounded_instance("source");
        let exposition = metrics.prometheus("source");
        assert!(exposition.contains(&format!(
            "ppe_metadata_callout_total{{instance=\"{source_label}\",outcome=\"success\"}} 3"
        )));
        assert!(exposition.contains(&format!(
            "ppe_metadata_cache_total{{instance=\"{source_label}\",result=\"hit\"}} 1"
        )));
        assert!(exposition.contains(&format!(
            "ppe_metadata_cache_total{{instance=\"{source_label}\",result=\"oversize\"}} 1"
        )));
        assert!(exposition.contains("ppe_metadata_callout_duration_seconds_bucket"));
        assert!(exposition.contains("le=\"+Inf\"} 5"));
        let other =
            MetadataCalloutAuditEvent::success("other", &authority, MetadataCacheDisposition::Miss)
                .with_operation("GET", 4, 0);
        metrics.observe(&other);
        assert_eq!(metrics.snapshot_for("source").total, 5);
        assert_eq!(metrics.snapshot_for("other").total, 1);
        let bounded = metrics.prometheus("tenant/with unsafe label and a very long suffix");
        let label = bounded
            .split("instance=\"")
            .nth(1)
            .and_then(|tail| tail.split('"').next())
            .expect("bounded metric label");
        assert!(label.len() <= 64);
        assert!(!label.contains('/'));
    }

    #[test]
    fn long_and_sanitized_instance_names_keep_distinct_counters_and_labels() {
        let metrics = CalloutMetrics::default();
        let authority: Authority = "metadata.example".parse().expect("authority");
        let prefix = "a".repeat(64);
        let first = format!("{prefix}x");
        let second = format!("{prefix}y");
        let unsafe_name = String::from("source/name");
        let safe_name = String::from("source_name");
        let names = [&first, &second, &unsafe_name, &safe_name];
        for instance in names {
            metrics.observe(
                &MetadataCalloutAuditEvent::success(
                    instance,
                    &authority,
                    MetadataCacheDisposition::Miss,
                )
                .with_operation("GET", 1, 0),
            );
        }
        assert_eq!(metrics.snapshot_for(&first).total, 1);
        assert_eq!(metrics.snapshot_for(&second).total, 1);
        assert_eq!(metrics.snapshot_for("a").total, 0);
        assert_eq!(metrics.snapshot_for(&unsafe_name).total, 1);
        assert_eq!(metrics.snapshot_for(&safe_name).total, 1);
        let first_label = metrics.prometheus(&first);
        let second_label = metrics.prometheus(&second);
        assert_ne!(first_label, second_label);
        assert!(!first_label.contains(&first));
        assert!(!second_label.contains(&second));
        assert_ne!(
            metrics.prometheus(&unsafe_name),
            metrics.prometheus(&safe_name)
        );

        let reversed = CalloutMetrics::default();
        for instance in [&safe_name, &unsafe_name, &second, &first] {
            reversed.observe(
                &MetadataCalloutAuditEvent::success(
                    instance,
                    &authority,
                    MetadataCacheDisposition::Miss,
                )
                .with_operation("GET", 1, 0),
            );
        }
        for instance in names {
            assert_eq!(metrics.prometheus(instance), reversed.prometheus(instance));
        }
        assert_eq!(
            metrics.prometheus("unobserved/source"),
            reversed.prometheus("unobserved/source")
        );
    }

    #[test]
    fn disabled_metrics_do_not_record_observations() {
        let metrics = CalloutMetrics::disabled();
        let authority: Authority = "metadata.example".parse().expect("authority");
        let event = MetadataCalloutAuditEvent::success(
            "source",
            &authority,
            MetadataCacheDisposition::Miss,
        )
        .with_operation("GET", 10, 1);
        metrics.observe(&event);
        assert_eq!(metrics.snapshot(), CalloutMetricsSnapshot::default());
    }

    #[test]
    fn every_error_code_has_a_stable_spelling_and_class() {
        let cases = [
            (
                MetadataCalloutErrorCode::SubjectRequired,
                "metadata.subject_required",
                MetadataCalloutErrorClass::Fatal,
            ),
            (
                MetadataCalloutErrorCode::Timeout,
                "metadata.timeout",
                MetadataCalloutErrorClass::Recoverable,
            ),
            (
                MetadataCalloutErrorCode::UpstreamError,
                "metadata.upstream_error",
                MetadataCalloutErrorClass::Recoverable,
            ),
            (
                MetadataCalloutErrorCode::Overloaded,
                "metadata.overloaded",
                MetadataCalloutErrorClass::Recoverable,
            ),
            (
                MetadataCalloutErrorCode::CircuitOpen,
                "metadata.circuit_open",
                MetadataCalloutErrorClass::Recoverable,
            ),
            (
                MetadataCalloutErrorCode::AuthFailed,
                "metadata.auth_failed",
                MetadataCalloutErrorClass::Fatal,
            ),
            (
                MetadataCalloutErrorCode::ResponseTooLarge,
                "metadata.response_too_large",
                MetadataCalloutErrorClass::Fatal,
            ),
            (
                MetadataCalloutErrorCode::BadResponse,
                "metadata.bad_response",
                MetadataCalloutErrorClass::Fatal,
            ),
            (
                MetadataCalloutErrorCode::RejectedDestination,
                "metadata.rejected_destination",
                MetadataCalloutErrorClass::Fatal,
            ),
        ];

        for (code, spelling, class) in cases {
            assert_eq!(code.as_str(), spelling);
            assert_eq!(code.class(), class);
            assert_eq!(
                serde_json::to_value(code).expect("error code should serialize"),
                json!(spelling)
            );
        }
    }

    #[test]
    fn typed_source_code_builds_the_same_acquired_facts_record() {
        let facts = AcquiredFacts::error(
            MetadataCalloutErrorCode::UpstreamError,
            MetadataCacheDisposition::Disabled,
        );

        assert_eq!(facts.error_code(), Some("metadata.upstream_error"));
        assert_eq!(facts.outcome(), MetadataOutcome::Error);
    }

    #[test]
    fn successful_audit_serialization_is_versioned_and_value_free() {
        let authority: Authority = "metadata.example:8443"
            .parse()
            .expect("authority should parse");
        let event = MetadataCalloutAuditEvent::success_with_accepted_status(
            "account",
            &authority,
            MetadataCacheDisposition::Miss,
            StatusCode::OK,
        )
        .with_breaker_transition(MetadataCircuitBreakerTransition::ClosedToOpen)
        .with_cache_key_exemptions(3)
        .with_credential_interpolation()
        .with_response_counts(17, 2)
        .with_operation("GET", 12, 1);

        let value = serde_json::to_value(event).expect("audit event should serialize");

        assert_eq!(
            value,
            json!({
                "accepted_status": 200,
                "authority": "metadata.example:8443",
                "breaker_transition": "closed_to_open",
                "cache": "miss",
                "cache_key_exemptions": 3,
                "credential_interpolation": true,
                "instance": "account",
                "latency_milliseconds": 12,
                "method": "GET",
                "outcome": "success",
                "rejected_key_count": 2,
                "response_node_count": 17,
                "retry_count": 1,
                "schema_version": 1,
                "stale": false
            }),
            "successful audit schema should expose only bounded operational metadata"
        );
        let encoded = value.to_string();
        for forbidden in [
            "url",
            "query",
            "header",
            "body",
            "secret",
            "response_value",
            "upstream_text",
        ] {
            assert!(!encoded.contains(forbidden), "forbidden field: {forbidden}");
        }
    }

    #[test]
    fn failed_audit_serialization_has_error_code_without_accepted_status() {
        let authority: Authority = "metadata.example:8443"
            .parse()
            .expect("authority should parse");
        let event = MetadataCalloutAuditEvent::error(
            "account",
            &authority,
            MetadataCacheDisposition::Miss,
            MetadataCalloutErrorCode::Timeout,
        );

        assert_eq!(
            serde_json::to_value(event).expect("audit event should serialize"),
            json!({
                "authority": "metadata.example:8443",
                "cache": "miss",
                "cache_key_exemptions": 0,
                "credential_interpolation": false,
                "error_code": "metadata.timeout",
                "instance": "account",
                "latency_milliseconds": 0,
                "method": "",
                "outcome": "error",
                "rejected_key_count": 0,
                "response_node_count": 0,
                "retry_count": 0,
                "schema_version": 1,
                "stale": false
            }),
            "failed audits must not claim that an upstream status was accepted"
        );
    }

    #[test]
    fn prometheus_all_groups_each_family_once_across_instances() {
        let metrics = CalloutMetrics::default();
        let authority: Authority = "metadata.example".parse().expect("authority");
        for name in ["beta", "alpha"] {
            metrics.observe(
                &MetadataCalloutAuditEvent::success(
                    name,
                    &authority,
                    MetadataCacheDisposition::Miss,
                )
                .with_operation("GET", 4, 0),
            );
        }
        let exposition = metrics.prometheus_all();
        let families: Vec<&str> = exposition
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let name = line.split('{').next().expect("sample name");
                name.strip_suffix("_bucket")
                    .or_else(|| name.strip_suffix("_sum"))
                    .or_else(|| name.strip_suffix("_count"))
                    .unwrap_or(name)
            })
            .collect();
        let mut seen: Vec<&str> = families.clone();
        seen.dedup();
        assert_eq!(
            seen,
            [
                "ppe_metadata_callout_total",
                "ppe_metadata_callout_duration_seconds",
                "ppe_metadata_cache_total",
            ],
            "each family must be contiguous:\n{exposition}"
        );
        for (family, kind) in [
            ("ppe_metadata_callout_total", "counter"),
            ("ppe_metadata_callout_duration_seconds", "histogram"),
            ("ppe_metadata_cache_total", "counter"),
        ] {
            assert_eq!(
                exposition
                    .matches(&format!("# TYPE {family} {kind}\n"))
                    .count(),
                1,
                "one TYPE line for {family}"
            );
            assert_eq!(
                exposition.matches(&format!("# HELP {family} ")).count(),
                1,
                "one HELP line for {family}"
            );
        }
        let alpha = exposition.find(&bounded_instance("alpha")).expect("alpha");
        let beta = exposition.find(&bounded_instance("beta")).expect("beta");
        assert!(alpha < beta, "instances are sorted by label");
    }

    #[test]
    fn histogram_count_comes_from_the_buckets_read() {
        let snapshot = CalloutMetricsSnapshot {
            total: 1,
            duration_le_10ms: 2,
            duration_le_50ms: 2,
            duration_le_100ms: 2,
            duration_le_250ms: 2,
            duration_le_500ms: 2,
            duration_le_1000ms: 2,
            duration_over_1000ms: 1,
            ..CalloutMetricsSnapshot::default()
        };
        let exposition = render_families(&[("source".to_owned(), snapshot)]);
        assert!(
            exposition.contains(
                "ppe_metadata_callout_duration_seconds_bucket{instance=\"source\",le=\"+Inf\"} 3\n"
            ),
            "+Inf covers every finite bucket even when total lags:\n{exposition}"
        );
        assert!(
            exposition
                .contains("ppe_metadata_callout_duration_seconds_count{instance=\"source\"} 3\n"),
            "_count equals +Inf:\n{exposition}"
        );
    }

    #[test]
    fn audit_authority_strips_userinfo_and_rejects_path_or_query_data() {
        let authority: Authority = "user:password@metadata.example:8443"
            .parse()
            .expect("RFC 3986 authority with userinfo should parse");
        let event = MetadataCalloutAuditEvent::success(
            "account",
            &authority,
            MetadataCacheDisposition::Disabled,
        );

        assert_eq!(
            event.authority(),
            "metadata.example:8443",
            "audit authority must not retain credential-bearing userinfo"
        );
        assert!(
            "metadata.example/path".parse::<Authority>().is_err(),
            "a path must not enter the audit record through Authority"
        );
        assert!(
            "metadata.example?token=secret"
                .parse::<Authority>()
                .is_err(),
            "a query must not enter the audit record through Authority"
        );
    }
}
