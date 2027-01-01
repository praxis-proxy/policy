// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::{Duration, Instant as StdInstant};

use async_trait::async_trait;
use http::StatusCode;
use praxis_policy_apl_core::AttributeBag;
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::error::PluginError;
use praxis_policy_core::extensions::{Extensions, MetadataCacheDisposition};
use praxis_policy_core::hooks::{HookHandler, PluginResult};
use praxis_policy_core::host::{HostServices as _, HttpRequestError, InitExtensions};
use praxis_policy_core::http::{HttpRequest, HttpResponse, HttpTransportError, form_urlencode};
use praxis_policy_core::http_retry::RetryPolicy;
use praxis_policy_core::metadata::{MetadataFetchHook, MetadataFetchRequest, MetadataFetchResult};
use praxis_policy_core::metadata_callout::{
    CalloutObserver, MetadataCalloutAuditEvent, MetadataCalloutErrorCode,
    MetadataCircuitBreakerTransition,
};
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use praxis_policy_core::secrets::{SecretRef, SecretRotationObserver, SecretSnapshot};
use tokio::sync::{Notify, Semaphore};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::plugins::metadata_common::auth::{AuthConfig, SharedSecretAuth};
use crate::plugins::metadata_common::cache::{
    CacheKey, CacheLookup, FlightClaim, MetadataCache, RefreshCandidate,
};
use crate::plugins::metadata_common::request::{CompiledRequest, RequestMethod};
use crate::plugins::metadata_common::{CalloutFailure, Fetched, TracingCalloutObserver};

use super::config::CompiledConfig;

pub(super) struct MetadataHttp {
    config: PluginConfig,
    compiled: Arc<CompiledConfig>,
    observer: Arc<dyn CalloutObserver>,
    host_observer: OnceLock<Arc<dyn CalloutObserver>>,
    oauth_secret: OnceLock<SecretRef>,
    cache_hmac_secret: OnceLock<SecretRef>,
    concurrency: Arc<Semaphore>,
    breaker: Arc<StdMutex<Breaker>>,
    oauth: Arc<StdMutex<OAuthState>>,
    oauth_generation: AtomicU64,
}

#[derive(Clone)]
struct CachedToken {
    value: Zeroizing<String>,
    expires_at: StdInstant,
    generation: u64,
    secret_generation: u64,
}

#[derive(Default)]
struct OAuthState {
    token: Option<CachedToken>,
    flight: Option<Arc<OAuthFlight>>,
}

struct OAuthFlight {
    result: StdMutex<Option<Result<CachedToken, CalloutFailure>>>,
    notify: Notify,
    secret_generation: u64,
}

struct OAuthFlightLeader {
    flight: Arc<OAuthFlight>,
    state: Arc<StdMutex<OAuthState>>,
    finished: bool,
}

enum OAuthTokenClaim {
    Ready(CachedToken),
    Follower(Arc<OAuthFlight>),
    Leader(OAuthFlightLeader),
}

impl std::fmt::Debug for CachedToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CachedToken")
            .field("value", &"<redacted>")
            .field("generation", &self.generation)
            .field("secret_generation", &self.secret_generation)
            .finish_non_exhaustive()
    }
}

impl OAuthFlight {
    async fn wait(&self) -> Result<CachedToken, CalloutFailure> {
        loop {
            let notified = self.notify.notified();
            let result = self
                .result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(result) = result {
                return result;
            }
            notified.await;
        }
    }
}

impl OAuthFlightLeader {
    fn complete(
        mut self,
        result: Result<CachedToken, CalloutFailure>,
        cacheable: bool,
    ) -> Result<CachedToken, CalloutFailure> {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state
                .flight
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &self.flight))
            {
                if cacheable && let Ok(token) = &result {
                    state.token = Some(token.clone());
                }
                state.flight = None;
            }
        }
        *self
            .flight
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result.clone());
        self.flight.notify.notify_waiters();
        self.finished = true;
        result
    }
}

impl Drop for OAuthFlightLeader {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let failure = Err(auth_failed());
        *self
            .flight
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(failure);
        self.flight.notify.notify_waiters();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state
            .flight
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &self.flight))
        {
            state.flight = None;
        }
    }
}

struct Breaker {
    calls: VecDeque<(StdInstant, bool)>,
    epoch: u64,
    opened_at: Option<StdInstant>,
    probe_in_flight: bool,
    minimum_calls: usize,
    failure_percentage: u8,
    window: Duration,
    cooldown: Duration,
}

#[derive(Clone, Copy)]
enum BreakerPermit {
    Closed(u64),
    Probe(u64),
}

#[derive(Clone, Copy)]
enum BreakerOutcome {
    Success,
    CountedFailure,
    Ignored,
}

struct BreakerLease {
    breaker: Arc<StdMutex<Breaker>>,
    permit: BreakerPermit,
    finished: bool,
}

impl Breaker {
    fn new(
        minimum_calls: usize,
        failure_percentage: u8,
        window: Duration,
        cooldown: Duration,
    ) -> Self {
        Self {
            calls: VecDeque::new(),
            epoch: 0,
            opened_at: None,
            probe_in_flight: false,
            minimum_calls,
            failure_percentage,
            window,
            cooldown,
        }
    }

    fn before(
        &mut self,
        now: StdInstant,
    ) -> Option<(BreakerPermit, Option<MetadataCircuitBreakerTransition>)> {
        let Some(opened_at) = self.opened_at else {
            return Some((BreakerPermit::Closed(self.epoch), None));
        };
        if now.saturating_duration_since(opened_at) < self.cooldown || self.probe_in_flight {
            return None;
        }
        self.probe_in_flight = true;
        Some((
            BreakerPermit::Probe(self.epoch),
            Some(MetadataCircuitBreakerTransition::OpenToHalfOpen),
        ))
    }

    fn after(
        &mut self,
        now: StdInstant,
        outcome: BreakerOutcome,
        permit: BreakerPermit,
    ) -> Option<MetadataCircuitBreakerTransition> {
        if let BreakerPermit::Probe(epoch) = permit {
            if epoch != self.epoch || self.opened_at.is_none() {
                return None;
            }
            self.probe_in_flight = false;
            return match outcome {
                BreakerOutcome::Success => {
                    self.opened_at = None;
                    self.calls.clear();
                    self.epoch = self.epoch.wrapping_add(1);
                    Some(MetadataCircuitBreakerTransition::HalfOpenToClosed)
                },
                BreakerOutcome::CountedFailure => {
                    self.opened_at = Some(now);
                    self.epoch = self.epoch.wrapping_add(1);
                    Some(MetadataCircuitBreakerTransition::HalfOpenToOpen)
                },
                BreakerOutcome::Ignored => None,
            };
        }
        let BreakerPermit::Closed(epoch) = permit else {
            return None;
        };
        if epoch != self.epoch || self.opened_at.is_some() {
            return None;
        }
        if matches!(outcome, BreakerOutcome::Ignored) {
            return None;
        }
        while self
            .calls
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) > self.window)
        {
            self.calls.pop_front();
        }
        self.calls
            .push_back((now, matches!(outcome, BreakerOutcome::CountedFailure)));
        let failures = self.calls.iter().filter(|(_, failed)| *failed).count();
        if self.calls.len() >= self.minimum_calls
            && failures.saturating_mul(100)
                >= self
                    .calls
                    .len()
                    .saturating_mul(usize::from(self.failure_percentage))
        {
            self.opened_at = Some(now);
            self.epoch = self.epoch.wrapping_add(1);
            return Some(MetadataCircuitBreakerTransition::ClosedToOpen);
        }
        None
    }
}

impl BreakerLease {
    fn acquire(
        breaker: &Arc<StdMutex<Breaker>>,
        now: StdInstant,
    ) -> Option<(Self, Option<MetadataCircuitBreakerTransition>)> {
        let (permit, transition) = breaker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .before(now)?;
        Some((
            Self {
                breaker: Arc::clone(breaker),
                permit,
                finished: false,
            },
            transition,
        ))
    }

    fn finish(
        mut self,
        now: StdInstant,
        outcome: BreakerOutcome,
    ) -> Option<MetadataCircuitBreakerTransition> {
        let transition = self
            .breaker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .after(now, outcome, self.permit);
        self.finished = true;
        transition
    }
}

impl Drop for BreakerLease {
    fn drop(&mut self) {
        if !self.finished
            && let BreakerPermit::Probe(epoch) = self.permit
        {
            let mut breaker = self
                .breaker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if breaker.epoch == epoch {
                breaker.probe_in_flight = false;
            }
        }
    }
}

fn breaker_outcome(result: &Result<Arc<Fetched>, CalloutFailure>) -> BreakerOutcome {
    match result {
        Ok(fetched) if fetched.accepted_status.is_server_error() => BreakerOutcome::CountedFailure,
        Ok(_) => BreakerOutcome::Success,
        Err(failure)
            if failure.is_transient_source_failure()
                || failure
                    .status()
                    .is_some_and(|status| (500..=599).contains(&status)) =>
        {
            BreakerOutcome::CountedFailure
        },
        Err(_) => BreakerOutcome::Ignored,
    }
}

/// One evaluation's result, and how the cache took part in it.
struct Evaluation {
    cache: MetadataCacheDisposition,
    result: Result<Arc<Fetched>, CalloutFailure>,
    shared_flight: bool,
}

impl Evaluation {
    fn uncached(result: Result<Arc<Fetched>, CalloutFailure>) -> Self {
        let cache = match &result {
            Ok(fetched) => fetched.cache,
            Err(failure) => failure
                .cache_disposition()
                .unwrap_or(MetadataCacheDisposition::Disabled),
        };
        Self {
            cache,
            result,
            shared_flight: false,
        }
    }
}

enum CacheLookupFailure {
    Deadline,
    Backend(String),
}

async fn lookup_until(
    cache: &MetadataCache,
    key: &CacheKey,
    deadline: Option<Instant>,
) -> Result<CacheLookup, CacheLookupFailure> {
    let result = match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, cache.lookup(key))
            .await
            .map_err(|_elapsed| CacheLookupFailure::Deadline)?,
        None => cache.lookup(key).await,
    }
    .map_err(CacheLookupFailure::Backend)?;
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(CacheLookupFailure::Deadline);
    }
    Ok(result)
}

impl MetadataHttp {
    pub(super) fn new(config: PluginConfig, compiled: CompiledConfig) -> Self {
        Self::with_observer(config, compiled, Arc::new(TracingCalloutObserver))
    }

    fn with_observer(
        config: PluginConfig,
        compiled: CompiledConfig,
        observer: Arc<dyn CalloutObserver>,
    ) -> Self {
        let max_concurrency = compiled.max_concurrency;
        let breaker = Breaker::new(
            compiled.breaker_minimum_calls,
            compiled.breaker_failure_percentage,
            compiled.breaker_window,
            compiled.breaker_cooldown,
        );
        Self {
            config,
            compiled: Arc::new(compiled),
            observer,
            host_observer: OnceLock::new(),
            oauth_secret: OnceLock::new(),
            cache_hmac_secret: OnceLock::new(),
            concurrency: Arc::new(Semaphore::new(max_concurrency)),
            breaker: Arc::new(StdMutex::new(breaker)),
            oauth: Arc::new(StdMutex::new(OAuthState::default())),
            oauth_generation: AtomicU64::new(0),
        }
    }

    /// Cache work after the source answered can be slow on a shared store, so
    /// the whole evaluation, not only the HTTP attempts, ends at the deadline.
    /// Every step is cancellation-safe: a dropped flight wakes its followers and
    /// an interrupted invalidation leaves the cache fenced.
    async fn fetch_within_deadline(&self, extensions: &Extensions) -> Evaluation {
        let deadline = extensions
            .remaining_invocation_time()
            .and_then(|remaining| Instant::now().checked_add(remaining));
        let Some(deadline) = deadline else {
            return self.fetch(extensions).await;
        };
        tokio::time::timeout_at(deadline, self.fetch(extensions))
            .await
            .ok()
            // The evaluation can finish in the same poll that crosses the deadline.
            .filter(|evaluation| evaluation.result.is_err() || Instant::now() < deadline)
            .unwrap_or_else(|| {
                tracing::debug!(
                    target: "praxis_policy::metadata_callout",
                    instance = %self.config.name,
                    "metadata evaluation reached the invocation deadline"
                );
                Evaluation::uncached(Err(CalloutFailure::new(MetadataCalloutErrorCode::Timeout)))
            })
    }

    async fn fetch(&self, extensions: &Extensions) -> Evaluation {
        if self.compiled.require_authenticated && !has_subject(extensions) {
            return Evaluation::uncached(Err(CalloutFailure::new(
                MetadataCalloutErrorCode::SubjectRequired,
            )));
        }
        let deadline = extensions
            .remaining_invocation_time()
            .and_then(|remaining| Instant::now().checked_add(remaining));
        let (bag, snapshot) = match self.inputs(extensions) {
            Ok(inputs) => inputs,
            Err(failure) => return Evaluation::uncached(Err(failure)),
        };
        let oauth_snapshot = self.oauth_secret.get().map(SecretRef::snapshot);
        let cache_hmac_snapshot = self.cache_hmac_secret.get().map(SecretRef::snapshot);
        let generation = match (&self.compiled.auth, &snapshot, &oauth_snapshot) {
            (Some(auth), Some(snapshot), _) => auth.generation(snapshot),
            (_, _, Some(snapshot)) if snapshot.tracks_rotation() => Some(snapshot.generation()),
            _ => None,
        };
        let credential_value = match (&self.compiled.auth, &snapshot, &oauth_snapshot) {
            (Some(_), Some(snapshot), _) => Some(snapshot.value()),
            (_, _, Some(snapshot)) => Some(snapshot.value()),
            _ => None,
        };
        // Before any lookup: a retained answer must not reach an evaluation that
        // may no longer make the call, or whose request would not render.
        let authorization = self
            .render_request(&bag, snapshot.as_ref(), extensions, None)
            .and_then(|request| {
                extensions
                    .start_http_request(request, self.compiled.request.retry_policy())
                    .map(drop)
                    .map_err(map_transport_error)
            });
        if let Err(failure) = authorization {
            return Evaluation::uncached(Err(failure));
        }
        let cached = self.compiled.cache.as_ref().and_then(|cache| {
            Some((
                cache,
                cache.key(
                    &bag,
                    generation,
                    cache_hmac_snapshot.as_ref().map(SecretSnapshot::value),
                    credential_value,
                )?,
            ))
        });
        let Some((cache, key)) = cached else {
            let result = self
                .fetch_uncached(
                    &bag,
                    snapshot.as_ref(),
                    oauth_snapshot.as_ref(),
                    extensions,
                    None,
                    None,
                    generation,
                )
                .await;
            if let Some(cache) = &self.compiled.cache {
                cache.observe(generation, &result).await;
            }
            return Evaluation::uncached(result);
        };
        match lookup_until(cache, &key, deadline).await {
            Ok(CacheLookup::Fresh(response)) => {
                return Evaluation {
                    cache: MetadataCacheDisposition::Hit,
                    result: Ok(response),
                    shared_flight: false,
                };
            },
            Ok(CacheLookup::NeedsRefresh(_) | CacheLookup::Miss) => {},
            Err(CacheLookupFailure::Deadline) => {
                return Evaluation::uncached(Err(CalloutFailure::new(
                    MetadataCalloutErrorCode::Timeout,
                )));
            },
            Err(CacheLookupFailure::Backend(error)) => {
                tracing::warn!(
                    target: "praxis_policy::metadata_callout",
                    instance = %self.config.name,
                    error = %error,
                    "metadata cache lookup failed; bypassing the cache"
                );
                let result = self
                    .fetch_uncached(
                        &bag,
                        snapshot.as_ref(),
                        oauth_snapshot.as_ref(),
                        extensions,
                        None,
                        None,
                        generation,
                    )
                    .await;
                return Evaluation::uncached(result);
            },
        }
        let can_repeat = self.compiled.request.method() == RequestMethod::Get
            || self.compiled.request.retry_policy().retry_delivered;
        let mut shared_flight = false;
        let result = loop {
            match cache.claim(key, deadline) {
                FlightClaim::Follower {
                    flight,
                    leader_deadline,
                } => {
                    let waited = match deadline {
                        Some(deadline) => tokio::time::timeout_at(deadline, flight.wait())
                            .await
                            .unwrap_or_else(|_elapsed| {
                                Err(CalloutFailure::new(MetadataCalloutErrorCode::Timeout))
                            }),
                        None => flight.wait().await,
                    };
                    let now = Instant::now();
                    let leader_timed_out = leader_deadline.is_some_and(|bound| {
                        now >= bound
                            && waited.as_ref().is_err_and(|failure| {
                                failure.code() == MetadataCalloutErrorCode::Timeout
                            })
                    });
                    let time_left = deadline.is_none_or(|deadline| now < deadline);
                    if can_repeat && time_left && (leader_timed_out || flight.cancelled()) {
                        continue;
                    }
                    shared_flight = true;
                    break waited;
                },
                FlightClaim::Leader(leader) => {
                    // Read the entry again: an earlier leader may have refreshed
                    // it, or dropped it on a refusal, while this call waited.
                    let lookup = match lookup_until(cache, &key, deadline).await {
                        Ok(lookup) => lookup,
                        Err(CacheLookupFailure::Backend(error)) => {
                            tracing::warn!(
                                target: "praxis_policy::metadata_callout",
                                instance = %self.config.name,
                                error = %error,
                                "metadata cache lookup failed; bypassing this cache write"
                            );
                            // A failed read cannot authorize a later shared write.
                            let result = self
                                .fetch_uncached(
                                    &bag,
                                    snapshot.as_ref(),
                                    oauth_snapshot.as_ref(),
                                    extensions,
                                    None,
                                    None,
                                    generation,
                                )
                                .await;
                            leader.complete(result.clone());
                            break result;
                        },
                        Err(CacheLookupFailure::Deadline) => {
                            let result =
                                Err(CalloutFailure::new(MetadataCalloutErrorCode::Timeout));
                            leader.complete(result.clone());
                            break result;
                        },
                    };
                    let (candidate, effective_key) = match lookup {
                        CacheLookup::Fresh(response) => {
                            let result = Ok(response);
                            leader.complete(result.clone());
                            return Evaluation {
                                cache: MetadataCacheDisposition::Hit,
                                result,
                                shared_flight: false,
                            };
                        },
                        CacheLookup::NeedsRefresh(candidate) => (Some(candidate), Some(key)),
                        CacheLookup::Miss => (None, Some(key)),
                    };
                    let result = self
                        .fetch_uncached(
                            &bag,
                            snapshot.as_ref(),
                            oauth_snapshot.as_ref(),
                            extensions,
                            effective_key,
                            candidate,
                            generation,
                        )
                        .await;
                    leader.complete(result.clone());
                    break result;
                },
            }
        };
        let disposition = result.as_ref().map_or_else(
            |failure| {
                failure
                    .cache_disposition()
                    .unwrap_or(MetadataCacheDisposition::Miss)
            },
            |fetched| fetched.cache,
        );
        Evaluation {
            cache: disposition,
            result,
            shared_flight,
        }
    }

    fn render_request(
        &self,
        bag: &AttributeBag,
        snapshot: Option<&SecretSnapshot>,
        extensions: &Extensions,
        etag: Option<&str>,
    ) -> Result<praxis_policy_core::http::HttpRequest, CalloutFailure> {
        let mut request = self.compiled.request.build(bag, extensions)?;
        if let Some(etag) = etag {
            request = request
                .header("if-none-match", etag)
                .map_err(|_error| CalloutFailure::new(MetadataCalloutErrorCode::BadResponse))?;
        }
        if let (Some(auth), Some(snapshot)) = (&self.compiled.auth, snapshot) {
            request = auth.apply(request, snapshot)?;
        }
        Ok(request)
    }

    async fn fetch_uncached(
        &self,
        bag: &AttributeBag,
        snapshot: Option<&SecretSnapshot>,
        oauth_snapshot: Option<&SecretSnapshot>,
        extensions: &Extensions,
        cache_key: Option<CacheKey>,
        mut candidate: Option<RefreshCandidate>,
        generation: Option<u64>,
    ) -> Result<Arc<Fetched>, CalloutFailure> {
        let Some((breaker, admission_transition)) =
            BreakerLease::acquire(&self.breaker, StdInstant::now())
        else {
            if let Some(stale) = self.stale(candidate.as_ref()).await {
                return Ok(stale);
            }
            return Err(CalloutFailure::new(MetadataCalloutErrorCode::CircuitOpen));
        };
        let permit = match self.concurrency.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_error) => {
                drop(breaker);
                if let Some(stale) = self.stale(candidate.as_ref()).await {
                    return Ok(stale);
                }
                return Err(CalloutFailure::new(MetadataCalloutErrorCode::Overloaded));
            },
        };
        let validator = candidate
            .as_ref()
            .and_then(RefreshCandidate::etag)
            .filter(|_etag| self.compiled.request.method() == RequestMethod::Get)
            .map(str::to_owned);
        let mut request = self.render_request(bag, snapshot, extensions, validator.as_deref())?;
        let mut effective_cache_key = cache_key;
        let mut sent_token = None;
        let mut departure = match (&self.compiled.cache, effective_cache_key) {
            (Some(cache), Some(_)) => cache.departure(generation).await,
            (None, _) | (Some(_), None) => None,
        };
        if self.is_oauth() {
            let token = self
                .oauth_token_for_snapshot(extensions, None, oauth_snapshot)
                .await?;
            if oauth_snapshot
                .is_some_and(|snapshot| token.secret_generation != snapshot.generation())
            {
                effective_cache_key = None;
                departure = None;
            }
            request = apply_bearer(request, &token.value)?;
            sent_token = Some(token);
        }
        let mut response = extensions
            .http_request(request, self.compiled.request.retry_policy())
            .await
            .map_err(map_transport_error);
        let mut attempts = response
            .as_ref()
            .map_or_else(CalloutFailure::attempts, HttpResponse::attempts);
        let mut revalidated = None;
        if validator.is_some()
            && let Ok(not_modified) = &response
            && not_modified.is_not_modified()
            && let (Some(cache), Some(key), Some(current)) = (
                self.compiled.cache.as_ref(),
                effective_cache_key,
                candidate.as_ref(),
            )
        {
            revalidated = Some(
                match cache
                    .revalidate(key, current, not_modified.cache_max_age())
                    .await
                {
                    Ok(value) => value,
                    Err(error) => {
                        tracing::warn!(
                            target: "praxis_policy::metadata_callout",
                            instance = %self.config.name,
                            error = %error,
                            "metadata cache revalidation failed; fetching a complete response"
                        );
                        None
                    },
                },
            );
        }
        if let Some(None) = revalidated {
            tracing::debug!(
                target: "praxis_policy::metadata_callout",
                instance = %self.config.name,
                "cached response changed during revalidation, fetching it again"
            );
            candidate = None;
            let mut refetch = self
                .render_request(bag, snapshot, extensions, None)
                .map_err(|failure| failure.with_attempts(attempts))?;
            departure = match (&self.compiled.cache, effective_cache_key) {
                (Some(cache), Some(_)) => cache.departure(generation).await,
                (None, _) | (Some(_), None) => None,
            };
            if self.is_oauth() {
                let token = self
                    .oauth_token_for_snapshot(extensions, None, oauth_snapshot)
                    .await
                    .map_err(|failure| failure.with_attempts(attempts))?;
                if oauth_snapshot
                    .is_some_and(|snapshot| token.secret_generation != snapshot.generation())
                {
                    effective_cache_key = None;
                    departure = None;
                }
                refetch = apply_bearer(refetch, &token.value)
                    .map_err(|failure| failure.with_attempts(attempts))?;
                sent_token = Some(token);
            }
            response = extensions
                .http_request(refetch, self.compiled.request.retry_policy())
                .await
                .map_err(map_transport_error);
            attempts = attempts.saturating_add(
                response
                    .as_ref()
                    .map_or_else(CalloutFailure::attempts, HttpResponse::attempts),
            );
        }
        if sent_token.is_some() && is_unauthorized(&response) {
            let rejected = sent_token.as_ref().map(|token| token.generation);
            if let Some(token) = sent_token.as_ref() {
                self.reject_oauth_token(token).await;
            }
            candidate = None;
            departure = match (&self.compiled.cache, effective_cache_key) {
                (Some(cache), Some(_)) => cache.departure(generation).await,
                (None, _) | (Some(_), None) => None,
            };
            let token = self
                .oauth_token_for_snapshot(extensions, rejected, None)
                .await
                .map_err(|failure| failure.with_attempts(attempts))?;
            if oauth_snapshot
                .is_some_and(|snapshot| token.secret_generation != snapshot.generation())
            {
                effective_cache_key = None;
                departure = None;
            }
            let retry = apply_bearer(
                self.render_request(bag, snapshot, extensions, None)
                    .map_err(|failure| failure.with_attempts(attempts))?,
                &token.value,
            )
            .map_err(|failure| failure.with_attempts(attempts))?;
            response = extensions
                .http_request(retry, self.compiled.request.retry_policy())
                .await
                .map_err(map_transport_error);
            attempts = attempts.saturating_add(
                response
                    .as_ref()
                    .map_or_else(CalloutFailure::attempts, HttpResponse::attempts),
            );
            if is_unauthorized(&response) {
                self.reject_oauth_token(&token).await;
                response = Err(auth_failed().with_status(StatusCode::UNAUTHORIZED.as_u16()));
            }
        }
        let revalidated = revalidated.flatten();
        let answered = revalidated.is_none();
        let parsed = match revalidated {
            Some(fetched) => Ok(fetched),
            None => self.parse_response(response, effective_cache_key),
        };
        drop(permit);
        // Record the source's answer before the cache write: the deadline can
        // cut that write short, and a healthy probe must still close the breaker.
        let completion_transition = breaker.finish(StdInstant::now(), breaker_outcome(&parsed));
        let mut result = match parsed {
            Ok(fetched) if answered => {
                self.persist(fetched, effective_cache_key, departure, generation)
                    .await
            },
            other => other,
        };
        if let Ok(fetched) = &mut result {
            let fetched = Arc::make_mut(fetched);
            fetched.breaker_transition = completion_transition.or(admission_transition);
            fetched.attempts = attempts;
        } else if let Err(failure) = &mut result {
            let updated = failure.with_attempts(attempts);
            *failure = if let Some(transition) = completion_transition.or(admission_transition) {
                updated.with_breaker_transition(transition)
            } else {
                updated
            };
        }
        // A source that answered and refused, such as a 403 or an unparseable
        // 2xx, has withdrawn the cached answer. Drop it, so a later 5xx or
        // timeout cannot serve it stale.
        if let Err(failure) = &result
            && failure.status().is_some()
            && !stale_eligible(failure)
            && let (Some(cache), Some(key)) = (&self.compiled.cache, cache_key.as_ref())
        {
            if let Err(error) = cache.forget(key).await {
                tracing::warn!(
                    target: "praxis_policy::metadata_callout",
                    instance = %self.config.name,
                    error = %error,
                    "metadata cache invalidation failed after a source refusal"
                );
            }
            candidate = None;
        }
        if let Some(cache) = &self.compiled.cache {
            cache.observe(generation, &result).await;
        }
        if result.as_ref().is_err_and(stale_eligible)
            && let Some(mut stale) = self.stale(candidate.as_ref()).await
        {
            let served = Arc::make_mut(&mut stale);
            served.breaker_transition = completion_transition.or(admission_transition);
            served.attempts = attempts;
            return Ok(stale);
        }
        result
    }

    /// What this evaluation's request and cache key are both made from.
    fn inputs(
        &self,
        extensions: &Extensions,
    ) -> Result<(AttributeBag, Option<SecretSnapshot>), CalloutFailure> {
        let bag = CompiledRequest::attributes(extensions)?;
        let snapshot = self
            .compiled
            .auth
            .as_ref()
            .map(SharedSecretAuth::snapshot)
            .transpose()?;
        Ok((bag, snapshot))
    }

    fn parse_response(
        &self,
        response: Result<HttpResponse, CalloutFailure>,
        cache_key: Option<CacheKey>,
    ) -> Result<Arc<Fetched>, CalloutFailure> {
        let response = response?;
        if response.is_not_modified() {
            return Err(CalloutFailure::new(MetadataCalloutErrorCode::BadResponse)
                .with_status(response.status));
        }
        if response.body.len() > self.compiled.request.max_response_bytes() {
            return Err(
                CalloutFailure::new(MetadataCalloutErrorCode::ResponseTooLarge)
                    .with_status(response.status),
            );
        }
        let parsed = self.compiled.response.parse(&response)?;
        let accepted_status = StatusCode::from_u16(response.status)
            .map_err(|_error| CalloutFailure::new(MetadataCalloutErrorCode::BadResponse))?;
        Ok(Arc::new(Fetched {
            accepted_status,
            response: parsed,
            etag: response
                .etag()
                .filter(|etag| *etag != "*")
                .map(str::to_owned),
            max_age: response.cache_max_age(),
            attempts: response.attempts(),
            cache: if cache_key.is_some() {
                MetadataCacheDisposition::Miss
            } else {
                MetadataCacheDisposition::Disabled
            },
            breaker_transition: None,
        }))
    }

    /// Keep an accepted answer, or drop what it withdrew; best effort, except
    /// that `on_oversize: reject` turns an oversized answer into a failure.
    async fn persist(
        &self,
        mut fetched: Arc<Fetched>,
        cache_key: Option<CacheKey>,
        departure: Option<crate::plugins::metadata_common::cache::Departure>,
        generation: Option<u64>,
    ) -> Result<Arc<Fetched>, CalloutFailure> {
        let accepted_status = fetched.accepted_status;
        if let Some(cache) = &self.compiled.cache {
            if accepted_status == StatusCode::UNAUTHORIZED {
                // An accepted 401 is still a refusal: drop the earlier answer
                // rather than keep it for a later outage to serve stale.
                if let Some(key) = cache_key
                    && let Err(error) = cache.forget(&key).await
                {
                    tracing::warn!(
                        target: "praxis_policy::metadata_callout",
                        instance = %self.config.name,
                        error = %error,
                        "metadata cache invalidation failed after an authorization refusal"
                    );
                }
            } else {
                let prepared = match cache.prepare(&fetched, generation) {
                    Ok(prepared) => Some(prepared),
                    Err(error) => {
                        tracing::warn!(
                            target: "praxis_policy::metadata_callout",
                            instance = %self.config.name,
                            error = %error,
                            "metadata cache could not size the record; bypassing the cache"
                        );
                        Arc::make_mut(&mut fetched).cache = MetadataCacheDisposition::Disabled;
                        None
                    },
                };
                let oversize = prepared
                    .as_ref()
                    .is_some_and(|prepared| cache.is_oversize(prepared));
                if oversize {
                    if let Some(key) = cache_key
                        && let Err(error) = cache.forget(&key).await
                    {
                        tracing::warn!(
                            target: "praxis_policy::metadata_callout",
                            instance = %self.config.name,
                            error = %error,
                            "metadata cache invalidation failed after an oversized response"
                        );
                    }
                    if cache.oversize_behavior()
                        == crate::plugins::metadata_common::cache::config::OversizeBehavior::Reject
                    {
                        return Err(CalloutFailure::new(
                            MetadataCalloutErrorCode::ResponseTooLarge,
                        )
                        .with_status(accepted_status.as_u16())
                        .with_cache_disposition(MetadataCacheDisposition::Oversize));
                    }
                    // Report oversize only where a write could have happened;
                    // an uncacheable request stays `disabled`.
                    Arc::make_mut(&mut fetched).cache =
                        if cache_key.is_some() && departure.is_some() {
                            MetadataCacheDisposition::Oversize
                        } else {
                            MetadataCacheDisposition::Disabled
                        };
                } else if Arc::make_mut(&mut fetched).cache != MetadataCacheDisposition::Disabled
                    && cache_key.is_some()
                    && departure.is_none()
                {
                    Arc::make_mut(&mut fetched).cache = MetadataCacheDisposition::Disabled;
                } else if Arc::make_mut(&mut fetched).cache != MetadataCacheDisposition::Disabled
                    && let Some(key) = cache_key
                    && let Some(departure) = departure
                    && let Some(prepared) = prepared
                    && let Err(error) = cache
                        .insert(key, Arc::clone(&fetched), departure, prepared)
                        .await
                {
                    tracing::warn!(
                        target: "praxis_policy::metadata_callout",
                        instance = %self.config.name,
                        error = %error,
                        "metadata cache insertion failed; returning the complete response"
                    );
                    Arc::make_mut(&mut fetched).cache = MetadataCacheDisposition::Disabled;
                }
            }
        }
        Ok(fetched)
    }

    async fn stale(&self, candidate: Option<&RefreshCandidate>) -> Option<Arc<Fetched>> {
        let (cache, candidate) = self.compiled.cache.as_ref().zip(candidate)?;
        match cache.stale(candidate).await {
            Ok(value) => value,
            Err(error) => {
                tracing::warn!(
                    target: "praxis_policy::metadata_callout",
                    instance = %self.config.name,
                    error = %error,
                    "metadata cache stale lookup failed; not serving a retained value"
                );
                None
            },
        }
    }

    fn is_oauth(&self) -> bool {
        matches!(
            self.compiled.auth_config,
            Some(AuthConfig::OAuth2ClientCredentials(_))
        )
    }

    async fn oauth_token_for_snapshot(
        &self,
        extensions: &Extensions,
        rejected_generation: Option<u64>,
        snapshot: Option<&SecretSnapshot>,
    ) -> Result<CachedToken, CalloutFailure> {
        if let Some(snapshot) = snapshot {
            return self
                .oauth_token_with_secret(extensions, rejected_generation, snapshot)
                .await;
        }
        let secret = self.oauth_secret.get().ok_or_else(auth_failed)?.snapshot();
        self.oauth_token_with_secret(extensions, rejected_generation, &secret)
            .await
    }

    async fn oauth_token_with_secret(
        &self,
        extensions: &Extensions,
        rejected_generation: Option<u64>,
        secret: &SecretSnapshot,
    ) -> Result<CachedToken, CalloutFailure> {
        let claim = {
            let mut state = self
                .oauth
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let usable = state.token.as_ref().is_some_and(|token| {
                token.expires_at > StdInstant::now()
                    && token.secret_generation == secret.generation()
            });
            if usable
                && state
                    .token
                    .as_ref()
                    .is_some_and(|token| Some(token.generation) != rejected_generation)
            {
                OAuthTokenClaim::Ready(state.token.as_ref().cloned().ok_or_else(auth_failed)?)
            } else {
                // An expired token was refused by no one, and rotation retires
                // what the old secret fetched, so neither clears the cache.
                state.token = None;
                if let Some(flight) = &state.flight
                    && flight.secret_generation == secret.generation()
                {
                    OAuthTokenClaim::Follower(Arc::clone(flight))
                } else {
                    let flight = Arc::new(OAuthFlight {
                        result: StdMutex::new(None),
                        notify: Notify::new(),
                        secret_generation: secret.generation(),
                    });
                    state.flight = Some(Arc::clone(&flight));
                    OAuthTokenClaim::Leader(OAuthFlightLeader {
                        flight,
                        state: Arc::clone(&self.oauth),
                        finished: false,
                    })
                }
            }
        };
        match claim {
            OAuthTokenClaim::Ready(token) => Ok(token),
            OAuthTokenClaim::Follower(flight) => flight.wait().await,
            OAuthTokenClaim::Leader(leader) => {
                let acquired = self.acquire_oauth_token(extensions, secret).await;
                let cacheable = acquired.as_ref().is_ok_and(|(_, cacheable)| *cacheable);
                let result = acquired.map(|(token, _cacheable)| token);
                leader.complete(result, cacheable)
            },
        }
    }

    async fn acquire_oauth_token(
        &self,
        extensions: &Extensions,
        secret: &SecretSnapshot,
    ) -> Result<(CachedToken, bool), CalloutFailure> {
        let Some(AuthConfig::OAuth2ClientCredentials(oauth)) = self.compiled.auth_config.as_ref()
        else {
            return Err(auth_failed());
        };
        let scope = oauth.scopes.join(" ");
        let mut form = vec![("grant_type", "client_credentials")];
        // RFC 6749 Section 3.3: an absent scope selects the server's default;
        // an empty one may be refused.
        if !scope.is_empty() {
            form.push(("scope", scope.as_str()));
        }
        let body = form_urlencode(&form);
        let mut request = praxis_policy_core::http::HttpRequest::post(&oauth.token_endpoint, body)
            .header("content-type", "application/x-www-form-urlencoded")
            .map_err(|_error| auth_failed())?;
        request.headers.insert(
            http::header::AUTHORIZATION,
            oauth_basic_authorization(&oauth.client_id, secret.value())?,
        );
        if let Some(profile) = self.compiled.request.tls_profile() {
            request = request.tls_profile(profile);
        }
        let response = extensions
            .http_request(request, RetryPolicy::undelivered_only())
            .await
            .map_err(|_error| auth_failed())?;
        if !response.is_success() {
            return Err(auth_failed());
        }
        let value: serde_json::Value =
            praxis_policy_core::json::from_slice(&response.body).map_err(|_error| auth_failed())?;
        let token = value
            .get("access_token")
            .and_then(serde_json::Value::as_str)
            .filter(|token| !token.is_empty())
            .ok_or_else(auth_failed)?;
        let token_type = value.get("token_type").and_then(serde_json::Value::as_str);
        if !token_type.is_some_and(|token_type| token_type.eq_ignore_ascii_case("bearer")) {
            tracing::debug!(
                target: "praxis_policy::metadata_callout",
                instance = %self.config.name,
                token_type_present = token_type.is_some(),
                "token endpoint did not issue a Bearer token"
            );
            return Err(auth_failed());
        }
        let upstream_ttl = value
            .get("expires_in")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(oauth.token_ttl_seconds);
        let ttl = token_cache_ttl(upstream_ttl, oauth.token_ttl_seconds, 5);
        let generation = self.oauth_generation.fetch_add(1, Ordering::AcqRel) + 1;
        let expires_at = token_expiry(StdInstant::now(), ttl.unwrap_or_default())?;
        let result = CachedToken {
            value: Zeroizing::new(token.to_owned()),
            expires_at,
            generation,
            secret_generation: secret.generation(),
        };
        Ok((result, ttl.is_some()))
    }

    /// Refuse at load a profile the installed host transport would refuse at
    /// run time, for the source and for its OAuth token endpoint. Without a
    /// permitted transport the call fails at run time instead.
    fn check_tls_profile(&self, ext: &InitExtensions) -> Result<(), String> {
        let Some(profile) = self.compiled.request.tls_profile() else {
            return Ok(());
        };
        let resource = format!("https://{}/", self.compiled.request.authority());
        let token_endpoint = match self.compiled.auth_config.as_ref() {
            Some(AuthConfig::OAuth2ClientCredentials(oauth)) => Some(oauth.token_endpoint.as_str()),
            _ => None,
        };
        for url in std::iter::once(resource.as_str()).chain(token_endpoint) {
            let probe = HttpRequest::get(url).tls_profile(profile);
            if let Err(HttpRequestError::Transport { error, .. }) =
                ext.validate_http_request(&probe)
            {
                return Err(format!(
                    "`request.tls_profile` refused by the host: {error}"
                ));
            }
        }
        Ok(())
    }

    async fn reject_oauth_token(&self, rejected: &CachedToken) {
        let invalidated = self
            .oauth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .token
            .take_if(|token| token.generation == rejected.generation)
            .map(|token| token.secret_generation);
        if let Some(cache) = &self.compiled.cache
            && let Err(error) = cache
                .invalidate_generation(invalidated.unwrap_or(rejected.secret_generation))
                .await
        {
            tracing::warn!(
                target: "praxis_policy::metadata_callout",
                instance = %self.config.name,
                error = %error,
                "metadata cache refusal epoch could not be advanced"
            );
        }
    }

    fn audit_event(
        &self,
        evaluation: &Evaluation,
        latency_milliseconds: u64,
    ) -> MetadataCalloutAuditEvent {
        let authority = self.compiled.request.authority();
        let (event, counts) = match &evaluation.result {
            Ok(fetched) => (
                MetadataCalloutAuditEvent::success_with_accepted_status(
                    &self.config.name,
                    authority,
                    evaluation.cache,
                    fetched.accepted_status,
                ),
                fetched.response.counts,
            ),
            Err(failure) => (
                MetadataCalloutAuditEvent::error(
                    &self.config.name,
                    authority,
                    evaluation.cache,
                    failure.code(),
                ),
                failure.counts(),
            ),
        };
        let (attempts, transition) = match &evaluation.result {
            Ok(fetched) => (fetched.attempts, fetched.breaker_transition),
            Err(failure) => (failure.attempts(), failure.breaker_transition()),
        };
        let method = match self.compiled.request.method() {
            RequestMethod::Get => "GET",
            RequestMethod::Post => "POST",
        };
        let mut event = event
            .with_response_counts(counts.nodes, counts.rejected_keys)
            .with_operation(
                method,
                latency_milliseconds,
                if evaluation.shared_flight {
                    0
                } else {
                    attempts.saturating_sub(1)
                },
            );
        if let Some(transition) = transition {
            event = event.with_breaker_transition(transition);
        }
        if evaluation.cache != MetadataCacheDisposition::Disabled
            && let Some(cache) = &self.compiled.cache
        {
            event = event.with_cache_key_exemptions(cache.exemptions());
        }
        if self.compiled.request.uses_credential_interpolation()
            && !matches!(
                &evaluation.result,
                Err(failure) if failure.code() == MetadataCalloutErrorCode::SubjectRequired
            )
        {
            event = event.with_credential_interpolation();
        }
        event
    }
}

#[async_trait]
impl Plugin for MetadataHttp {
    fn config(&self) -> &PluginConfig {
        &self.config
    }

    async fn initialize_with(&self, ext: &InitExtensions) -> Result<(), Box<PluginError>> {
        self.check_tls_profile(ext).map_err(|error| {
            PluginError::Config {
                message: format!("metadata/http plugin `{}` {error}", self.config.name),
            }
            .boxed()
        })?;
        if let Some(observer) = ext.callout_observer() {
            let _ = self.host_observer.set(Arc::clone(observer));
        }
        let observer = self.compiled.cache.as_ref().map(|cache| {
            let observer: Weak<dyn SecretRotationObserver> = Arc::<MetadataCache>::downgrade(cache);
            observer
        });
        let resolved = match (&self.compiled.auth, &self.compiled.auth_config) {
            (Some(auth), _) => auth.resolve(ext, observer),
            (_, Some(AuthConfig::OAuth2ClientCredentials(oauth))) => {
                ext.resolve_secret(&oauth.client_secret).map(|secret| {
                    if let Some(observer) = observer {
                        secret.observe_rotation(observer);
                    }
                    let _ = self.oauth_secret.set(secret);
                })
            },
            _ => Ok(()),
        };
        resolved.map_err(|error| {
            PluginError::Config {
                message: format!("metadata/http plugin `{}` {error}", self.config.name),
            }
            .boxed()
        })?;
        if let Some(name) = self
            .compiled
            .cache
            .as_ref()
            .and_then(|cache| cache.shared_hmac_secret())
        {
            let secret = ext
                .resolve_secret(name)
                .map_err(|error| PluginError::Config {
                    message: format!("metadata/http plugin `{}` {error}", self.config.name),
                })?;
            let _ = self.cache_hmac_secret.set(secret);
        }
        Ok(())
    }
}

impl HookHandler<MetadataFetchHook> for MetadataHttp {
    async fn handle(
        &self,
        payload: &MetadataFetchRequest,
        extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> MetadataFetchResult {
        let started = StdInstant::now();
        let evaluation = self.fetch_within_deadline(extensions).await;
        let latency = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let event = self.audit_event(&evaluation, latency);
        let trace_id = extensions
            .request
            .as_ref()
            .and_then(|request| request.trace_id.as_deref());
        let span_id = extensions
            .request
            .as_ref()
            .and_then(|request| request.span_id.as_deref());
        tracing::trace!(
            target: "praxis_policy::metadata_callout",
            trace_id,
            span_id,
            instance = %self.config.name,
            "metadata callout correlated"
        );
        self.observer.observe(&event);
        if let Some(observer) = self.host_observer.get() {
            observer.observe(&event);
        }
        let facts = match evaluation.result {
            Ok(fetched) => Arc::unwrap_or_clone(fetched)
                .response
                .facts
                .with_cache(evaluation.cache),
            Err(failure) => failure.facts(evaluation.cache),
        };
        PluginResult::modify_payload(payload.clone().with_facts(facts))
    }
}

fn has_subject(extensions: &Extensions) -> bool {
    extensions
        .security
        .as_ref()
        .and_then(|security| security.subject.as_ref())
        .is_some_and(|subject| subject.id.is_some())
}

fn apply_bearer(
    mut request: praxis_policy_core::http::HttpRequest,
    token: &str,
) -> Result<praxis_policy_core::http::HttpRequest, CalloutFailure> {
    let credential = Zeroizing::new(["Bearer ", token].concat());
    let mut value = http::HeaderValue::from_str(&credential).map_err(|_error| auth_failed())?;
    value.set_sensitive(true);
    request.headers.insert(http::header::AUTHORIZATION, value);
    Ok(request)
}

fn token_cache_ttl(
    upstream_seconds: u64,
    configured_seconds: u64,
    skew_seconds: u64,
) -> Option<Duration> {
    let seconds = upstream_seconds
        .min(configured_seconds)
        .checked_sub(skew_seconds)?;
    (seconds > 0).then(|| Duration::from_secs(seconds))
}

/// RFC 6749 Section 2.3.1 requires each credential component to be
/// form-encoded before the Basic-auth delimiter is introduced.
fn oauth_basic_authorization(
    client_id: &str,
    client_secret: &str,
) -> Result<http::HeaderValue, CalloutFailure> {
    use base64::Engine as _;

    let client_id = praxis_policy_core::http::form_urlencode_component(client_id);
    let client_secret = Zeroizing::new(praxis_policy_core::http::form_urlencode_component(
        client_secret,
    ));
    let pair = Zeroizing::new(format!("{client_id}:{}", client_secret.as_str()));
    let basic = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(pair.as_bytes()));
    let authorization = Zeroizing::new(["Basic ", basic.as_str()].concat());
    let mut value = http::HeaderValue::from_str(&authorization).map_err(|_error| auth_failed())?;
    value.set_sensitive(true);
    Ok(value)
}

fn token_expiry(now: StdInstant, ttl: Duration) -> Result<StdInstant, CalloutFailure> {
    now.checked_add(ttl).ok_or_else(auth_failed)
}

fn stale_eligible(failure: &CalloutFailure) -> bool {
    // A cache-oversize rejection must not be replaced by an older value; a
    // 5xx whose body is merely too large is still an outage.
    failure.cache_disposition() != Some(MetadataCacheDisposition::Oversize)
        && (failure.is_transient_source_failure()
            || failure
                .status()
                .is_some_and(|status| (500..=599).contains(&status))
            || matches!(
                failure.code(),
                MetadataCalloutErrorCode::Overloaded | MetadataCalloutErrorCode::CircuitOpen
            ))
}

fn is_unauthorized(response: &Result<HttpResponse, CalloutFailure>) -> bool {
    let unauthorized = StatusCode::UNAUTHORIZED.as_u16();
    match response {
        Ok(response) => response.status == unauthorized,
        Err(failure) => failure.status() == Some(unauthorized),
    }
}

const fn auth_failed() -> CalloutFailure {
    CalloutFailure::new(MetadataCalloutErrorCode::AuthFailed)
}

fn map_transport_error(error: HttpRequestError) -> CalloutFailure {
    let attempts = error.attempts();
    let unauthorized = Some(StatusCode::UNAUTHORIZED.as_u16());
    let (code, transient, status) = match error.transport_error() {
        None => (MetadataCalloutErrorCode::UpstreamError, false, None),
        Some(HttpTransportError::Timeout) => (MetadataCalloutErrorCode::Timeout, true, None),
        Some(HttpTransportError::ResponseTooLarge { .. }) => {
            (MetadataCalloutErrorCode::ResponseTooLarge, false, None)
        },
        Some(HttpTransportError::UnauthorizedResponseTooLarge { .. }) => (
            MetadataCalloutErrorCode::ResponseTooLarge,
            false,
            unauthorized,
        ),
        Some(HttpTransportError::UnauthorizedIo(_)) => {
            (MetadataCalloutErrorCode::UpstreamError, false, unauthorized)
        },
        Some(HttpTransportError::Rejected(_)) => {
            (MetadataCalloutErrorCode::RejectedDestination, false, None)
        },
        Some(HttpTransportError::InvalidRequest(_)) => {
            (MetadataCalloutErrorCode::BadResponse, false, None)
        },
        Some(_) => (MetadataCalloutErrorCode::UpstreamError, true, None),
    };
    let failure = status
        .map_or_else(
            || CalloutFailure::new(code),
            |status| CalloutFailure::new(code).with_status(status),
        )
        .with_attempts(attempts);
    if transient {
        failure
    } else {
        failure.non_transient()
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    use bytes::Bytes;
    use praxis_policy_core::engine::PolicyEngine;
    use praxis_policy_core::extensions::raw_credentials::{
        Credential, RawCredentialsExtension, RawInboundToken, TokenKind, TokenRole,
    };
    use praxis_policy_core::extensions::{MetadataOutcome, SecurityExtension, SubjectExtension};
    use praxis_policy_core::http::{HeaderMap, HttpTransport};
    use praxis_policy_core::http_testing::FakeTransport;
    use praxis_policy_core::metadata::HOOK_METADATA_FETCH;
    use praxis_policy_core::metadata_callout::CalloutMetrics;
    use praxis_policy_core::plugin::PluginMode;
    use serde_json::{Value, json};

    use super::*;
    use crate::plugins::metadata_http::factory::KIND;

    fn record_breaker(
        breaker: &mut Breaker,
        now: StdInstant,
        outcome: BreakerOutcome,
    ) -> Option<MetadataCircuitBreakerTransition> {
        let (permit, _) = breaker.before(now).expect("closed breaker admits call");
        breaker.after(now, outcome, permit)
    }

    #[test]
    fn breaker_requires_minimum_volume_and_failure_rate() {
        let start = StdInstant::now();
        let mut breaker = Breaker::new(20, 50, Duration::from_secs(30), Duration::from_secs(15));
        for index in 0..19 {
            assert_eq!(
                record_breaker(
                    &mut breaker,
                    start + Duration::from_millis(index),
                    BreakerOutcome::CountedFailure,
                ),
                None
            );
        }
        assert_eq!(
            record_breaker(
                &mut breaker,
                start + Duration::from_millis(19),
                BreakerOutcome::Success,
            ),
            Some(MetadataCircuitBreakerTransition::ClosedToOpen)
        );

        let mut below_rate = Breaker::new(20, 50, Duration::from_secs(30), Duration::from_secs(15));
        for index in 0..20 {
            let outcome = if index < 9 {
                BreakerOutcome::CountedFailure
            } else {
                BreakerOutcome::Success
            };
            assert_eq!(record_breaker(&mut below_rate, start, outcome), None);
        }
    }

    #[test]
    fn breaker_window_and_half_open_transitions_are_deterministic() {
        let start = StdInstant::now();
        let mut breaker = Breaker::new(2, 50, Duration::from_secs(30), Duration::from_secs(15));
        assert_eq!(
            record_breaker(&mut breaker, start, BreakerOutcome::CountedFailure),
            None
        );
        assert_eq!(
            record_breaker(
                &mut breaker,
                start + Duration::from_secs(31),
                BreakerOutcome::Success,
            ),
            None
        );
        assert_eq!(
            record_breaker(
                &mut breaker,
                start + Duration::from_secs(32),
                BreakerOutcome::CountedFailure,
            ),
            Some(MetadataCircuitBreakerTransition::ClosedToOpen)
        );
        assert!(breaker.before(start + Duration::from_secs(46)).is_none());
        let (probe, transition) = breaker
            .before(start + Duration::from_secs(47))
            .expect("cooldown admits one probe");
        assert_eq!(
            transition,
            Some(MetadataCircuitBreakerTransition::OpenToHalfOpen)
        );
        assert!(breaker.before(start + Duration::from_secs(47)).is_none());
        assert_eq!(
            breaker.after(
                start + Duration::from_secs(47),
                BreakerOutcome::CountedFailure,
                probe,
            ),
            Some(MetadataCircuitBreakerTransition::HalfOpenToOpen)
        );
        let (probe, _) = breaker
            .before(start + Duration::from_secs(63))
            .expect("second cooldown admits a probe");
        assert_eq!(
            breaker.after(
                start + Duration::from_secs(63),
                BreakerOutcome::Success,
                probe,
            ),
            Some(MetadataCircuitBreakerTransition::HalfOpenToClosed)
        );
    }

    #[test]
    fn a_completion_from_an_older_closed_epoch_cannot_reopen_a_recovered_breaker() {
        let start = StdInstant::now();
        let mut breaker = Breaker::new(1, 100, Duration::from_secs(30), Duration::from_secs(1));
        let (late, _) = breaker.before(start).expect("late call is admitted");
        let (opening, _) = breaker.before(start).expect("opening call is admitted");
        assert_eq!(
            breaker.after(start, BreakerOutcome::CountedFailure, opening),
            Some(MetadataCircuitBreakerTransition::ClosedToOpen)
        );
        let (probe, _) = breaker
            .before(start + Duration::from_secs(2))
            .expect("probe is admitted after cooldown");
        assert_eq!(
            breaker.after(
                start + Duration::from_secs(2),
                BreakerOutcome::Success,
                probe,
            ),
            Some(MetadataCircuitBreakerTransition::HalfOpenToClosed)
        );
        assert_eq!(
            breaker.after(
                start + Duration::from_secs(3),
                BreakerOutcome::CountedFailure,
                late,
            ),
            None
        );
        assert!(breaker.opened_at.is_none());
        assert!(breaker.calls.is_empty());
    }

    #[test]
    fn every_server_status_counts_as_a_breaker_failure_even_when_parsing_fails() {
        let result: Result<Arc<Fetched>, CalloutFailure> =
            Err(CalloutFailure::new(MetadataCalloutErrorCode::BadResponse).with_status(503));
        assert!(matches!(
            breaker_outcome(&result),
            BreakerOutcome::CountedFailure
        ));
    }

    #[test]
    fn cached_token_debug_never_contains_token_material() {
        let token = CachedToken {
            value: Zeroizing::new("never-print-this-token".to_owned()),
            expires_at: StdInstant::now(),
            generation: 7,
            secret_generation: 3,
        };
        assert!(!format!("{token:?}").contains("never-print-this-token"));
    }

    #[test]
    fn oauth_cache_ttl_uses_the_smaller_lifetime_minus_skew() {
        assert_eq!(token_cache_ttl(300, 60, 5), Some(Duration::from_secs(55)));
        assert_eq!(token_cache_ttl(30, 300, 5), Some(Duration::from_secs(25)));
        assert_eq!(token_cache_ttl(5, 300, 5), None);
        assert_eq!(token_cache_ttl(3, 300, 5), None);
    }

    /// RFC 6749 Section 2.3.1: encode each credential before joining with `:`.
    #[test]
    fn oauth_basic_auth_form_encodes_each_credential_component() {
        use base64::Engine as _;

        let header = oauth_basic_authorization("service:blue", "p@ss+word")
            .expect("valid OAuth credentials");
        assert!(header.is_sensitive());
        let encoded = header
            .to_str()
            .expect("ASCII Basic header")
            .strip_prefix("Basic ")
            .expect("Basic scheme");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("base64 payload");
        assert_eq!(decoded, b"service%3Ablue:p%40ss%2Bword");
    }

    #[test]
    fn an_unrepresentable_token_expiry_fails_instead_of_panicking() {
        let error = token_expiry(StdInstant::now(), Duration::from_secs(u64::MAX))
            .expect_err("the instant cannot represent this duration");
        assert_eq!(error.code(), MetadataCalloutErrorCode::AuthFailed);
    }

    #[test]
    fn an_oversized_concurrency_limit_is_rejected_before_semaphore_construction() {
        let mut plugin = config();
        plugin
            .config
            .as_mut()
            .expect("config")
            .as_object_mut()
            .expect("config object")
            .insert("max_concurrency".to_owned(), json!(usize::MAX));
        let error = CompiledConfig::compile(&plugin)
            .err()
            .expect("the semaphore cannot represent this many permits");
        assert!(error.contains("max_concurrency"), "{error}");
    }

    #[test]
    fn only_a_cache_oversize_rejection_is_kept_from_stale_fallback() {
        let outage =
            CalloutFailure::new(MetadataCalloutErrorCode::ResponseTooLarge).with_status(503);
        assert!(
            stale_eligible(&outage),
            "an oversized 503 is still an outage"
        );
        let rejected = CalloutFailure::new(MetadataCalloutErrorCode::ResponseTooLarge)
            .with_status(503)
            .with_cache_disposition(MetadataCacheDisposition::Oversize);
        assert!(
            !stale_eligible(&rejected),
            "an `on_oversize: reject` denial is not replaced by a stale value"
        );
    }

    #[test]
    fn a_missing_host_service_is_not_a_transient_source_failure() {
        let failure = map_transport_error(HttpRequestError::Unavailable(
            praxis_policy_core::host::ServiceError::NotInstalled { service: "http" },
        ));
        assert!(!failure.is_transient_source_failure());
        assert!(!stale_eligible(&failure));
        let result: Result<Arc<Fetched>, CalloutFailure> = Err(failure);
        assert!(matches!(breaker_outcome(&result), BreakerOutcome::Ignored));
    }

    #[derive(Default)]
    struct RecordingObserver {
        events: Mutex<Vec<Value>>,
    }

    impl CalloutObserver for RecordingObserver {
        fn observe(&self, event: &MetadataCalloutAuditEvent) {
            self.events
                .lock()
                .expect("recording observer lock")
                .push(serde_json::to_value(event).expect("audit event serializes"));
        }
    }

    fn config() -> PluginConfig {
        PluginConfig {
            name: "account_status".to_owned(),
            kind: KIND.to_owned(),
            hooks: vec![HOOK_METADATA_FETCH.to_owned()],
            mode: PluginMode::Sequential,
            capabilities: ["perform_http".to_owned()].into(),
            config: Some(json!({
                "require_authenticated": false,
                "request": {
                    "method": "GET",
                    "url": "https://metadata.example",
                    "path_segments": ["v1", "account"]
                },
                "response": {"type": "json"}
            })),
            ..PluginConfig::default()
        }
    }

    fn json_response(body: &str) -> HttpResponse {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        HttpResponse::new(200, Bytes::copy_from_slice(body.as_bytes())).with_headers(headers)
    }

    async fn invoke_with_config(
        http: Arc<FakeTransport>,
        config: PluginConfig,
    ) -> (
        praxis_policy_core::executor::PipelineResult,
        Arc<FakeTransport>,
    ) {
        invoke_with_context(http, config, Extensions::default(), None).await
    }

    async fn invoke_with_context(
        http: Arc<FakeTransport>,
        config: PluginConfig,
        extensions: Extensions,
        observer: Option<Arc<dyn CalloutObserver>>,
    ) -> (
        praxis_policy_core::executor::PipelineResult,
        Arc<FakeTransport>,
    ) {
        let compiled = CompiledConfig::compile(&config).expect("compiled config");
        invoke_compiled(http, config, compiled, extensions, observer).await
    }

    async fn invoke_compiled(
        http: Arc<FakeTransport>,
        config: PluginConfig,
        compiled: CompiledConfig,
        extensions: Extensions,
        observer: Option<Arc<dyn CalloutObserver>>,
    ) -> (
        praxis_policy_core::executor::PipelineResult,
        Arc<FakeTransport>,
    ) {
        let source = Arc::new(match observer {
            Some(observer) => MetadataHttp::with_observer(config.clone(), compiled, observer),
            None => MetadataHttp::new(config.clone(), compiled),
        });
        let engine = PolicyEngine::default();
        engine
            .register_handler_for_names::<MetadataFetchHook, _>(
                source,
                config,
                &[HOOK_METADATA_FETCH],
            )
            .expect("register metadata source");
        let transport: Arc<dyn HttpTransport> = http.clone();
        assert!(engine.set_http_transport(transport));
        engine.initialize().await.expect("initialize engine");
        let (result, _background) = engine
            .invoke_named::<MetadataFetchHook>(
                HOOK_METADATA_FETCH,
                MetadataFetchRequest::new(),
                extensions,
                None,
            )
            .await;
        (result, http)
    }

    async fn invoke(
        http: Arc<FakeTransport>,
    ) -> (
        praxis_policy_core::executor::PipelineResult,
        Arc<FakeTransport>,
    ) {
        invoke_with_config(http, config()).await
    }

    #[tokio::test]
    async fn dispatches_through_host_transport_and_returns_unstamped_facts() {
        let http = Arc::new(
            FakeTransport::new()
                .respond_with("/v1/account", |_| Ok(json_response(r#"{"active":true}"#))),
        );
        let (result, http) = invoke(http).await;
        assert!(result.continue_processing);
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(MetadataFetchRequest::facts)
            .expect("source facts");
        assert_eq!(facts.outcome(), MetadataOutcome::Success);
        assert_eq!(facts.value(), Some(&json!({"active": true})));
        assert!(
            facts.source().is_none(),
            "framework stamps provenance later"
        );
        assert_eq!(http.call_count(), 1);
        assert_eq!(
            http.last_request().expect("request").url,
            "https://metadata.example/v1/account"
        );
    }

    #[tokio::test]
    async fn host_installed_metrics_observer_receives_source_observations() {
        let config = config();
        let compiled = CompiledConfig::compile(&config).expect("compiled config");
        let source = Arc::new(MetadataHttp::new(config.clone(), compiled));
        let metrics = Arc::new(CalloutMetrics::default());
        let observer: Arc<dyn CalloutObserver> = metrics.clone();
        let engine = PolicyEngine::default();
        assert!(engine.set_callout_observer(observer));
        engine
            .register_handler_for_names::<MetadataFetchHook, _>(
                source,
                config,
                &[HOOK_METADATA_FETCH],
            )
            .expect("register metadata source");
        let http = Arc::new(
            FakeTransport::new()
                .respond_with("/v1/account", |_| Ok(json_response(r#"{"active":true}"#))),
        );
        let transport: Arc<dyn HttpTransport> = http;
        assert!(engine.set_http_transport(transport));
        engine.initialize().await.expect("initialize engine");
        engine
            .invoke_named::<MetadataFetchHook>(
                HOOK_METADATA_FETCH,
                MetadataFetchRequest::new(),
                Extensions::default(),
                None,
            )
            .await;

        let snapshot = metrics.snapshot_for("account_status");
        assert_eq!(snapshot.total, 1);
        assert_eq!(snapshot.successes, 1);
        assert_eq!(snapshot.cache_disabled, 1);
        assert!(
            metrics
                .prometheus("account_status")
                .contains("outcome=\"success\"} 1")
        );
    }

    #[tokio::test]
    async fn each_method_retries_only_what_is_safe_to_repeat() {
        let io = || HttpTransportError::Io("reset".to_owned());
        let connect = || HttpTransportError::Connect("refused".to_owned());
        let rejected = || HttpTransportError::Rejected("egress policy".to_owned());
        let invalid = || HttpTransportError::InvalidRequest("header".to_owned());
        let oversized = || HttpTransportError::ResponseTooLarge {
            actual: 2,
            limit: 1,
        };
        for (method, failure, calls, code) in [
            ("GET", HttpTransportError::Timeout, 3, "metadata.timeout"),
            ("GET", io(), 3, "metadata.upstream_error"),
            ("GET", connect(), 3, "metadata.upstream_error"),
            ("GET", rejected(), 1, "metadata.rejected_destination"),
            ("GET", invalid(), 1, "metadata.bad_response"),
            ("GET", oversized(), 1, "metadata.response_too_large"),
            ("POST", HttpTransportError::Timeout, 1, "metadata.timeout"),
            ("POST", io(), 1, "metadata.upstream_error"),
            ("POST", connect(), 3, "metadata.upstream_error"),
            ("POST", rejected(), 1, "metadata.rejected_destination"),
            ("POST", invalid(), 1, "metadata.bad_response"),
            ("POST", oversized(), 1, "metadata.response_too_large"),
        ] {
            let case = format!("{method} {failure:?}");
            let http = Arc::new(FakeTransport::new().fail("metadata.example", failure));
            let (result, http) = invoke_with_config(http, config_for(method, &json!({}))).await;
            let facts = MetadataFetchRequest::from_pipeline_result(&result)
                .and_then(MetadataFetchRequest::facts)
                .expect("error facts");
            assert_eq!(facts.error_code(), Some(code), "{case}");
            assert_eq!(facts.value(), None::<&Value>, "{case}");
            assert_eq!(http.call_count(), calls, "{case}");
        }
    }

    #[tokio::test]
    async fn a_retry_recovers_from_a_transient_failure() {
        let failed = AtomicBool::new(false);
        let http = Arc::new(
            FakeTransport::new().respond_with("metadata.example", move |_| {
                if failed.swap(true, Ordering::Relaxed) {
                    Ok(json_response(r#"{"active":true}"#))
                } else {
                    Err(HttpTransportError::Connect("refused".to_owned()))
                }
            }),
        );
        let (result, http) = invoke_with_config(http, config_for("POST", &json!({}))).await;
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(MetadataFetchRequest::facts)
            .expect("source facts");
        assert_eq!(facts.outcome(), MetadataOutcome::Success);
        assert_eq!(http.call_count(), 2);
    }

    #[test]
    fn failed_retry_errors_retain_the_attempt_count() {
        let failure = map_transport_error(HttpRequestError::Transport {
            error: HttpTransportError::Connect("refused".to_owned()),
            attempts: 3,
        });
        assert_eq!(failure.attempts(), 3);
        assert_eq!(failure.code(), MetadataCalloutErrorCode::UpstreamError);
    }

    #[tokio::test]
    async fn an_http_error_status_is_an_answer_and_is_not_retried() {
        for (status, code) in [
            (302, "metadata.bad_response"),
            (401, "metadata.auth_failed"),
            (503, "metadata.upstream_error"),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("location", "https://other.example/".parse().unwrap());
            let http = Arc::new(FakeTransport::new().respond("", status, "{}", headers));
            let (result, http) = invoke(http).await;
            let facts = MetadataFetchRequest::from_pipeline_result(&result)
                .and_then(MetadataFetchRequest::facts)
                .expect("error facts");
            assert_eq!(facts.error_code(), Some(code));
            assert_eq!(
                http.call_count(),
                1,
                "{status} must reach no other authority"
            );
        }
    }

    #[tokio::test]
    async fn attempts_share_the_total_budget() {
        let http = Arc::new(
            FakeTransport::new()
                .respond_with("metadata.example", |_| Ok(json_response("null")))
                .with_latency(Duration::from_secs(30)),
        );
        let timeouts = json!({
            "attempt_timeout_milliseconds": 200,
            "total_timeout_milliseconds": 300,
            "connect_timeout_milliseconds": 100
        });
        let (result, http) = invoke_with_config(http, config_for("GET", &timeouts)).await;
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(MetadataFetchRequest::facts)
            .expect("error facts");
        assert_eq!(facts.error_code(), Some("metadata.timeout"));
        let attempts: Vec<_> = http
            .requests()
            .iter()
            .map(|request| request.timeout)
            .collect();
        assert_eq!(attempts.first(), Some(&Duration::from_millis(200)));
        assert!(
            attempts.iter().sum::<Duration>() <= Duration::from_millis(300),
            "every attempt fits in the total budget: {attempts:?}"
        );
    }

    #[tokio::test]
    async fn the_invocation_deadline_caps_every_attempt() {
        let http = Arc::new(
            FakeTransport::new()
                .respond_with("metadata.example", |_| Ok(json_response("null")))
                .with_latency(Duration::from_secs(30)),
        );
        let deadline = Duration::from_millis(200);
        let extensions = Extensions::default().with_invocation_deadline(deadline);
        let (result, http) = invoke_with_context(http, config(), extensions, None).await;
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(MetadataFetchRequest::facts)
            .expect("error facts");
        assert_eq!(facts.error_code(), Some("metadata.timeout"));
        let attempts: Vec<_> = http
            .requests()
            .iter()
            .map(|request| request.timeout)
            .collect();
        assert!(!attempts.is_empty(), "the first attempt had time left");
        assert!(
            attempts.iter().sum::<Duration>() <= deadline,
            "no attempt outlives the invocation: {attempts:?}"
        );

        let http = Arc::new(
            FakeTransport::new().respond_with("metadata.example", |_| Ok(json_response("null"))),
        );
        let extensions = Extensions::default().with_invocation_deadline(Duration::ZERO);
        let (_, http) = invoke_with_context(http, config(), extensions, None).await;
        assert_eq!(http.call_count(), 0, "an expired deadline makes no call");
    }

    #[tokio::test]
    async fn rejects_a_transport_that_violates_the_response_byte_ceiling() {
        let mut config = config();
        config
            .config
            .as_mut()
            .and_then(|value| value.pointer_mut("/request"))
            .and_then(Value::as_object_mut)
            .expect("request config")
            .insert("max_response_bytes".to_owned(), json!(2));
        let http = Arc::new(
            FakeTransport::new().respond_with("metadata.example", |_| Ok(json_response("null"))),
        );
        let (result, _) = invoke_with_config(http, config).await;
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(MetadataFetchRequest::facts)
            .expect("error facts");
        assert_eq!(facts.error_code(), Some("metadata.response_too_large"));
        assert!(facts.value().is_none());
    }

    #[tokio::test]
    async fn credential_interpolation_is_marked_in_value_free_audit_event() {
        let mut config = config();
        config
            .capabilities
            .insert("read_inbound_credentials".to_owned());
        config.config.as_mut().expect("config")["allow_credential_interpolation"] = json!(true);
        config.config.as_mut().expect("config")["credential_fields"] =
            json!(["request.json.token"]);
        config.config.as_mut().expect("config")["request"] = json!({
            "method": "POST",
            "url": "https://metadata.example",
            "json": {"token": "{raw_credentials.inbound_tokens.user.token}"}
        });
        let mut raw = RawCredentialsExtension::default();
        raw.inbound_tokens.insert(
            TokenRole::User,
            RawInboundToken::new(
                "never-audited-credential",
                Credential::Header {
                    name: "authorization".to_owned(),
                },
                TokenKind::Opaque,
            ),
        );
        let extensions = Extensions {
            raw_credentials: Some(Arc::new(raw)),
            ..Extensions::default()
        };
        let observer = Arc::new(RecordingObserver::default());
        let observer_handle: Arc<dyn CalloutObserver> = observer.clone();
        let http = Arc::new(FakeTransport::new().respond_with("metadata.example", |_| {
            Ok(json_response(r#"{"active":true}"#))
        }));

        let (result, _) =
            invoke_with_context(http, config, extensions, Some(observer_handle)).await;
        let facts = MetadataFetchRequest::from_pipeline_result(&result)
            .and_then(MetadataFetchRequest::facts)
            .expect("source facts");
        assert_eq!(facts.outcome(), MetadataOutcome::Success);
        let events = observer.events.lock().expect("recording observer lock");
        assert_eq!(events.len(), 1);
        let event = events.first().expect("one audit event");
        assert_eq!(event.get("credential_interpolation"), Some(&json!(true)));
        assert_eq!(event.get("authority"), Some(&json!("metadata.example")));
        assert_eq!(event.get("accepted_status"), Some(&json!(200)));
        assert!(
            !event.to_string().contains("never-audited-credential"),
            "audit event must remain value-free"
        );
    }

    #[tokio::test]
    async fn audit_events_report_response_structure() {
        for (body, nodes, rejected_keys) in
            [(r#"{"a":[1,2,3]}"#, 5, 0), (r#"{"a":1,"b.c":2}"#, 2, 1)]
        {
            let observer = Arc::new(RecordingObserver::default());
            let observer_handle: Arc<dyn CalloutObserver> = observer.clone();
            let http = Arc::new(
                FakeTransport::new()
                    .respond_with("metadata.example", move |_| Ok(json_response(body))),
            );
            invoke_with_context(http, config(), Extensions::default(), Some(observer_handle)).await;

            let events = observer.events.lock().expect("recording observer lock");
            let event = events.first().expect("one audit event");
            assert_eq!(event.get("response_node_count"), Some(&json!(nodes)));
            assert_eq!(event.get("rejected_key_count"), Some(&json!(rejected_keys)));
        }
    }

    #[tokio::test]
    async fn the_default_gate_calls_upstream_only_for_an_authenticated_subject() {
        for (subject, calls, error_code) in [
            (None, 0, Some("metadata.subject_required")),
            (
                Some(SubjectExtension::default()),
                0,
                Some("metadata.subject_required"),
            ),
            (
                Some(SubjectExtension {
                    id: Some("alice".to_owned()),
                    ..SubjectExtension::default()
                }),
                1,
                None,
            ),
        ] {
            let extensions = Extensions {
                security: Some(Arc::new(SecurityExtension {
                    subject,
                    ..SecurityExtension::default()
                })),
                ..Extensions::default()
            };
            let http = Arc::new(
                FakeTransport::new()
                    .respond_with("metadata.example", |_| Ok(json_response("null"))),
            );

            let (result, http) =
                invoke_with_context(http, authenticated_config(), extensions, None).await;
            let facts = MetadataFetchRequest::from_pipeline_result(&result)
                .and_then(MetadataFetchRequest::facts)
                .expect("source facts");
            assert_eq!(facts.error_code(), error_code);
            assert_eq!(
                http.call_count(),
                calls,
                "upstream calls for {error_code:?}"
            );
        }
    }

    #[tokio::test]
    async fn audit_events_never_carry_the_shared_secret() {
        let mut config = config();
        config
            .capabilities
            .insert("read_secret:source-key".to_owned());
        config.config.as_mut().expect("config")["auth"] = json!({
            "kind": "shared_secret",
            "scheme": "bearer",
            "secret": "source-key"
        });
        for (secret, error_code) in [
            ("never-audited-secret", "metadata.upstream_error"),
            ("never-audited-secret\n", "metadata.auth_failed"),
        ] {
            let observer = Arc::new(RecordingObserver::default());
            let observer_handle: Arc<dyn CalloutObserver> = observer.clone();
            let compiled = CompiledConfig::compile(&config).expect("compiled config");
            let source = MetadataHttp::with_observer(config.clone(), compiled, observer_handle);
            source
                .initialize_with(
                    &InitExtensions::new().with_secret("source-key", SecretRef::fixed(secret)),
                )
                .await
                .expect("the secret is granted");
            let result = source
                .handle(
                    &MetadataFetchRequest::new(),
                    &Extensions::default(),
                    &mut PluginContext::default(),
                )
                .await;
            let facts = result
                .modified_payload
                .as_ref()
                .and_then(MetadataFetchRequest::facts)
                .expect("error facts");
            assert_eq!(facts.error_code(), Some(error_code));

            let events = observer.events.lock().expect("recording observer lock");
            let event = events.first().expect("one audit event");
            assert!(
                !format!("{event} {facts:?}").contains("never-audited-secret"),
                "{event}"
            );
        }
    }

    #[test]
    fn the_default_gate_requires_a_subject_capability() {
        let mut config = authenticated_config();
        config.capabilities.remove("read_subject");

        let error = CompiledConfig::compile(&config)
            .err()
            .expect("the gate cannot see the subject");
        assert!(error.contains("read_subject"), "{error}");
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    fn config_for(method: &str, timeouts: &Value) -> PluginConfig {
        let mut config = config();
        let request = config
            .config
            .as_mut()
            .and_then(|value| value.pointer_mut("/request"))
            .and_then(Value::as_object_mut)
            .expect("request config");
        request.insert("method".to_owned(), json!(method));
        request.extend(timeouts.as_object().expect("timeouts").clone());
        config
    }

    fn authenticated_config() -> PluginConfig {
        let mut config = config();
        config.capabilities.insert("read_subject".to_owned());
        config
            .config
            .as_mut()
            .and_then(Value::as_object_mut)
            .expect("source config")
            .remove("require_authenticated");
        config
    }

    #[cfg(feature = "crypto-rustcrypto")]
    mod cached {
        use super::*;
        use crate::plugins::metadata_common::cache::tests::fetched;
        use praxis_policy_core::extensions::MetaExtension;
        use praxis_policy_core::secrets::{
            SecretError, SecretProvider, SecretProviderConfig, SecretProviderFactory,
            SecretProviderRegistry, SecretStore,
        };

        #[tokio::test]
        async fn a_cache_write_cannot_outlive_the_invocation_deadline() {
            let mut config = config();
            config.config.as_mut().expect("config")["cache"] = json!({
                "key": [],
                "scope": {
                    "principal": {"invariant": true, "reason": "public"},
                    "tenant": {"invariant": true, "reason": "public"},
                    "credential": {"invariant": true, "reason": "none attached"}
                }
            });
            let mut compiled = CompiledConfig::compile(&config).expect("compiled config");
            let cache = compiled
                .cache
                .as_mut()
                .and_then(Arc::get_mut)
                .expect("unshared cache");
            crate::plugins::metadata_common::cache::tests::stall_inserts(cache);
            let http = Arc::new(
                FakeTransport::new()
                    .respond_with("metadata.example", |_| Ok(json_response(r#"{"a":1}"#))),
            );
            let extensions =
                Extensions::default().with_invocation_deadline(Duration::from_millis(100));
            let started = StdInstant::now();
            let (result, http) = invoke_compiled(http, config, compiled, extensions, None).await;
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "a stalled cache write ends at the deadline"
            );
            assert_eq!(http.call_count(), 1, "the source answered in time");
            let facts = MetadataFetchRequest::from_pipeline_result(&result)
                .and_then(MetadataFetchRequest::facts)
                .expect("error facts");
            assert_eq!(
                facts.error_code(),
                Some("metadata.timeout"),
                "a success finished after the deadline is not published"
            );
        }

        #[tokio::test]
        async fn a_healthy_probe_closes_the_breaker_even_if_its_cache_write_stalls() {
            let mut config = config();
            let raw = config.config.as_mut().expect("config");
            raw["breaker_minimum_calls"] = json!(1);
            raw["breaker_failure_percentage"] = json!(100);
            raw["breaker_cooldown_seconds"] = json!(1);
            raw["cache"] = json!({
                "key": [],
                "scope": {
                    "principal": {"invariant": true, "reason": "public"},
                    "tenant": {"invariant": true, "reason": "public"},
                    "credential": {"invariant": true, "reason": "none attached"}
                }
            });
            let mut compiled = CompiledConfig::compile(&config).expect("compiled config");
            let cache = compiled
                .cache
                .as_mut()
                .and_then(Arc::get_mut)
                .expect("unshared cache");
            crate::plugins::metadata_common::cache::tests::stall_inserts(cache);
            let source = Arc::new(MetadataHttp::new(config.clone(), compiled));
            {
                let opened = StdInstant::now()
                    .checked_sub(Duration::from_secs(2))
                    .expect("monotonic clock has history");
                let mut breaker = source.breaker.lock().expect("breaker");
                record_breaker(&mut breaker, opened, BreakerOutcome::CountedFailure);
                assert!(breaker.opened_at.is_some(), "the breaker starts open");
            }
            let engine = PolicyEngine::default();
            engine
                .register_handler_for_names::<MetadataFetchHook, _>(
                    Arc::clone(&source),
                    config,
                    &[HOOK_METADATA_FETCH],
                )
                .expect("register metadata source");
            let http = Arc::new(
                FakeTransport::new()
                    .respond_with("metadata.example", |_| Ok(json_response(r#"{"a":1}"#))),
            );
            let transport: Arc<dyn HttpTransport> = http.clone();
            assert!(engine.set_http_transport(transport));
            engine.initialize().await.expect("initialize engine");
            let extensions =
                Extensions::default().with_invocation_deadline(Duration::from_millis(100));
            let _ = engine
                .invoke_named::<MetadataFetchHook>(
                    HOOK_METADATA_FETCH,
                    MetadataFetchRequest::new(),
                    extensions,
                    None,
                )
                .await;

            assert_eq!(http.call_count(), 1, "the cooldown admitted one probe");
            assert!(
                source.breaker.lock().expect("breaker").opened_at.is_none(),
                "the source answered, so the probe closed the breaker"
            );
        }

        #[tokio::test]
        async fn an_oversized_answer_without_a_departure_reports_disabled() {
            let mut config = config();
            config.config.as_mut().expect("config")["cache"] = json!({
                "key": [],
                "max_entry_bytes": 16,
                "scope": {
                    "principal": {"invariant": true, "reason": "public"},
                    "tenant": {"invariant": true, "reason": "public"},
                    "credential": {"invariant": true, "reason": "none attached"}
                }
            });
            let mut compiled = CompiledConfig::compile(&config).expect("compiled config");
            let cache = compiled
                .cache
                .as_mut()
                .and_then(Arc::get_mut)
                .expect("unshared cache");
            crate::plugins::metadata_common::cache::tests::fail_departures(cache);
            let body = format!(r#"{{"a":"{}"}}"#, "x".repeat(64));
            let http = Arc::new(
                FakeTransport::new()
                    .respond_with("metadata.example", move |_| Ok(json_response(&body))),
            );
            let (result, _) =
                invoke_compiled(http, config, compiled, Extensions::default(), None).await;
            let facts = MetadataFetchRequest::from_pipeline_result(&result)
                .and_then(MetadataFetchRequest::facts)
                .expect("source facts");
            assert!(facts.value().is_some(), "bypass mode publishes the value");
            assert_eq!(
                facts.cache(),
                MetadataCacheDisposition::Disabled,
                "no write was possible without a departure"
            );
        }

        #[tokio::test]
        async fn audit_events_report_the_cache_and_its_exemptions() {
            let mut config = config();
            config
                .config
                .as_mut()
                .and_then(|value| value.pointer_mut("/request"))
                .and_then(Value::as_object_mut)
                .expect("request config")
                .insert("query".to_owned(), json!({"kind": "{meta.entity_type}"}));
            config.config.as_mut().expect("config")["cache"] = json!({
                "key": [],
                "key_exempt": {"meta.entity_type": "the source ignores it"},
                "scope": {
                    "principal": {"invariant": true, "reason": "public"},
                    "tenant": {"invariant": true, "reason": "public"},
                    "credential": {"invariant": true, "reason": "none attached"}
                }
            });
            let observer = Arc::new(RecordingObserver::default());
            let observer_handle: Arc<dyn CalloutObserver> = observer.clone();
            let compiled = CompiledConfig::compile(&config).expect("compiled config");
            let source = Arc::new(MetadataHttp::with_observer(
                config.clone(),
                compiled,
                observer_handle,
            ));
            let refused = AtomicBool::new(false);
            let http = Arc::new(
                FakeTransport::new().respond_with("metadata.example", move |_| {
                    if refused.swap(true, Ordering::Relaxed) {
                        Ok(json_response("null"))
                    } else {
                        Err(HttpTransportError::Connect("refused".to_owned()))
                    }
                }),
            );
            let engine = PolicyEngine::default();
            engine
                .register_handler_for_names::<MetadataFetchHook, _>(
                    source,
                    config,
                    &[HOOK_METADATA_FETCH],
                )
                .expect("register metadata source");
            let transport: Arc<dyn HttpTransport> = http.clone();
            assert!(
                engine.set_http_transport(transport),
                "no transport is installed yet"
            );
            engine.initialize().await.expect("initialize engine");
            for _ in 0..2 {
                let extensions = Extensions {
                    meta: Some(Arc::new(MetaExtension {
                        entity_type: Some("tool".to_owned()),
                        ..MetaExtension::default()
                    })),
                    ..Extensions::default()
                };
                engine
                    .invoke_named::<MetadataFetchHook>(
                        HOOK_METADATA_FETCH,
                        MetadataFetchRequest::new(),
                        extensions,
                        None,
                    )
                    .await;
            }

            assert_eq!(http.call_count(), 2, "one refused connect, one answer");
            let events = observer.events.lock().expect("recording observer lock");
            let field = |name: &str| -> Vec<_> {
                events
                    .iter()
                    .map(|event| event.get(name).cloned().expect("field"))
                    .collect()
            };
            assert_eq!(field("cache"), [json!("miss"), json!("hit")]);
            assert_eq!(
                field("retry_count"),
                [json!(1), json!(0)],
                "a hit makes no attempts of its own"
            );
            assert_eq!(field("cache_key_exemptions"), [json!(1), json!(1)]);
            assert_eq!(field("accepted_status"), [json!(200), json!(200)]);
            assert_eq!(field("response_node_count"), [json!(1), json!(1)]);
        }

        #[tokio::test]
        async fn a_refresh_evicts_what_the_old_secret_fetched() {
            let mut config = config();
            config
                .capabilities
                .insert("read_secret:source-key".to_owned());
            config.config.as_mut().expect("config")["auth"] = json!({
                "kind": "shared_secret",
                "scheme": "bearer",
                "secret": "source-key"
            });
            config.config.as_mut().expect("config")["cache"] = json!({
                "key": [],
                "scope": {
                    "principal": {"invariant": true, "reason": "public"},
                    "tenant": {"invariant": true, "reason": "public"},
                    "credential": "secret.source-key"
                }
            });
            let value = Arc::new(Mutex::new("first".to_owned()));
            let store = secret_store(Arc::clone(&value)).await;
            let compiled = CompiledConfig::compile(&config).expect("compiled config");
            let source = MetadataHttp::new(config, compiled);
            let secret = store.secret("source-key").expect("declared");
            source
                .initialize_with(&InitExtensions::new().with_secret("source-key", secret))
                .await
                .expect("the secret is granted");
            let cache = source.compiled.cache.as_ref().expect("cache");
            let key = cache
                .key(&AttributeBag::new(), Some(0), None, None)
                .expect("nothing varies");
            let departure = cache.departure(Some(0)).await.expect("cache departure");
            let response = fetched(json!(1));
            let prepared = cache
                .prepare(&response, Some(0))
                .expect("prepare cache entry");
            cache
                .insert(key, response, departure, prepared)
                .await
                .expect("cache insert");

            store.refresh().await;
            assert!(cache.retains(&key), "an unchanged secret evicts nothing");
            "second".clone_into(&mut value.lock().expect("value lock"));
            store.refresh().await;
            assert!(!cache.retains(&key), "the old partition is gone");
        }

        // -----------------------------------------------------------------------------
        // Test Utilities
        // -----------------------------------------------------------------------------

        async fn secret_store(value: Arc<Mutex<String>>) -> SecretStore {
            let mut registry = SecretProviderRegistry::new();
            registry.register(Box::new(ScriptedFactory(value)));
            let config = serde_yaml::from_str(
            "providers:\n  p: { kind: scripted }\nvalues:\n  source-key: { provider: p, ref: r }\n",
        )
        .expect("secrets config");
            SecretStore::resolve(&config, &registry)
                .await
                .expect("resolves")
        }

        struct Scripted(Arc<Mutex<String>>);

        #[async_trait]
        impl SecretProvider for Scripted {
            async fn get_secret(&self, _reference: &str) -> Result<Zeroizing<String>, SecretError> {
                Ok(Zeroizing::new(self.0.lock().expect("value lock").clone()))
            }
        }

        struct ScriptedFactory(Arc<Mutex<String>>);

        impl SecretProviderFactory for ScriptedFactory {
            fn kind(&self) -> &'static str {
                "scripted"
            }

            fn build(
                &self,
                _config: &SecretProviderConfig,
            ) -> Result<Arc<dyn SecretProvider>, SecretError> {
                Ok(Arc::new(Scripted(Arc::clone(&self.0))))
            }
        }
    }
}
