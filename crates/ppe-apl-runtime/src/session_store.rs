// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `SessionStore` — pluggable backend for cross-request session state.
// v0 surface is intentionally tiny: monotonic label append + load. That
// covers `extensions.security.labels` persistence, which is the only
// session-scoped state APL needs today.
//
// # Why a trait
//
// State that survives between requests in the same session (accumulated
// taint labels, delegation history, conversation context) needs to be
// pluggable: in-memory for tests and single-process deployments, Redis
// or DynamoDB for distributed ones. Only the labels surface exists so far;
// delegation hops, conversation history, and arbitrary KV come when their
// consumers do.
//
// # String-typed deliberately
//
// The trait stays string-typed (`Vec<String>` for labels) rather than
// reaching into praxis-policy-core's `MonotonicSet<String>` so non-CMF bridges
// (future apl-mcp, apl-langgraph, etc.) can reuse it without dragging
// PPE types into their surface. `CmfPluginInvoker` does the
// hydration/persistence into/out of `Extensions.security.labels`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;

/// Error returned by a `SessionStore` when the backing store could not
/// satisfy a request. Distributed backends (e.g. Valkey) surface
/// connectivity/timeout/protocol failures and undecodable responses
/// here so callers can **fail closed** rather than silently treating a
/// backend failure as "no accumulated labels".
///
/// String-typed deliberately, matching the trait's own philosophy (see
/// the module header): the error stays free of backend-specific types so
/// non-CMF bridges and the Valkey backend can
/// construct it without dragging dependencies into this surface.
///
/// Note the distinction this enables: a **positively-confirmed key-miss**
/// (unknown session) is `Ok(empty)`, NOT an error — only a genuine
/// backend failure is an `Err`.
#[derive(Debug, thiserror::Error)]
pub enum SessionStoreError {
    /// The backing store was unreachable, timed out, returned an error,
    /// or returned a response that could not be decoded into the
    /// expected representation. Callers fail closed on this.
    #[error("session store backend error: {0}")]
    Backend(String),
    /// The store is at capacity and refuses to start a new session. It never
    /// evicts one instead: dropping a session's labels would turn a tainted
    /// session clean. Callers fail closed on this too.
    #[error("session store is full; refusing a new session")]
    CapacityExceeded,
}

/// Pluggable session-state backend. Implementations must be `Send + Sync`
/// — the same store is shared across all concurrent requests.
///
/// Invariants:
/// - `append_labels` is **monotonic** — labels added to a session never
///   come back out. Removal (declassification) is a separate operation
///   not covered by v0.
/// - `load_labels` for an unknown `session_id` returns `Ok(empty)` — a
///   positively-confirmed key-miss is the right response for non-session
///   traffic, and is distinct from a backend failure (`Err`).
/// - Both methods return `Result` so a distributed backend can propagate
///   failures and the caller can fail the request closed. The in-process
///   [`MemorySessionStore`] is infallible and always returns `Ok`.
#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Load the union of labels accumulated for the session. `Ok(empty)`
    /// for new or unknown sessions (a confirmed key-miss); `Err` only on
    /// a backend failure.
    async fn load_labels(&self, session_id: &str) -> Result<Vec<String>, SessionStoreError>;

    /// Append labels to the session. Existing labels are kept; new ones
    /// are unioned in. Caller has already deduped against `load_labels`
    /// in the hot path, but the store re-dedups defensively. `Err` only
    /// on a backend failure.
    async fn append_labels(
        &self,
        session_id: &str,
        labels: &[String],
    ) -> Result<(), SessionStoreError>;

    /// [`Self::append_labels`] for a session owned by `owner`, an opaque id
    /// of its subject (the runtime passes a hash). A store may count sessions
    /// per owner to cap them. The default ignores the owner.
    async fn append_owned_labels(
        &self,
        _owner: &str,
        session_id: &str,
        labels: &[String],
    ) -> Result<(), SessionStoreError> {
        self.append_labels(session_id, labels).await
    }
}

/// Factory the visitor consults when it encounters a
/// `global.session_store` block in the unified config. Mirrors
/// [`crate::PdpFactory`]: each factory advertises a `kind()`
/// string matching the YAML block's `kind:` field, and `build` turns the
/// block into a live store. Registered up front via
/// [`crate::AplOptions::session_store_factories`]; the visitor selects
/// the active store from config during its global-config walk, before
/// any route handler captures the store.
///
/// `build` errors are construction-time (bad config, unresolvable
/// endpoint) and surface as a config-load failure — distinct from the
/// request-time [`SessionStoreError`] the trait methods return.
pub trait SessionStoreFactory: Send + Sync {
    /// The `kind:` discriminator this factory builds (e.g. `"valkey"`).
    fn kind(&self) -> &str;

    /// Build a store from its config block. The whole
    /// `global.session_store` mapping is passed so the factory can
    /// read its own keys (endpoint, TLS, auth, prefix, TTL, …).
    /// # Errors
    ///
    /// Returns the implementation's own error when a field of the
    /// `session_store` block is missing or malformed, or when the store cannot be
    /// reached at construction.
    fn build(
        &self,
        config: &serde_yaml::Value,
    ) -> Result<Arc<dyn SessionStore>, Box<dyn std::error::Error + Send + Sync>>;
}

/// Default cap on the sessions a [`MemorySessionStore`] holds.
pub const DEFAULT_MAX_SESSIONS: usize = 100_000;

/// Default cap on the sessions one subject holds in a [`MemorySessionStore`],
/// so about 100 subjects are needed to fill [`DEFAULT_MAX_SESSIONS`].
pub const DEFAULT_MAX_SESSIONS_PER_SUBJECT: usize = 1_000;

/// Least time between two warnings that one cap of a memory store refused a
/// new session.
const CAPACITY_WARNING_INTERVAL: Duration = Duration::from_secs(60); // 1 minute

/// The `kind:` of the built-in memory store factory.
const MEMORY_KIND: &str = "memory";

/// In-process `SessionStore` backed by a `HashMap` of `HashSet`s. Suitable
/// for tests, single-process deployments, and as the default when no
/// distributed store is configured. Cloning the store via `Arc` shares
/// state across all consumers.
///
/// Holds at most `max_sessions` sessions, and at most
/// `max_sessions_per_subject` for one owner passed to
/// [`SessionStore::append_owned_labels`]. It never evicts a live session to
/// make room, since that would drop its taint. Past a cap, a new session's
/// first append returns [`SessionStoreError::CapacityExceeded`]; existing
/// sessions keep working. A refusal logs a warning with alarm
/// `session_store_capacity_exceeded`, naming the cap and its limit, at most
/// once a minute per cap. [`SessionStore::append_labels`] names no
/// owner, so only the global cap applies to it.
///
/// Without a TTL, a session is never expired, so the caps count every session
/// since the process started. With [`Self::with_ttl`], a session expires once
/// that long passes with no load or append, the sliding TTL the Valkey store
/// applies, and frees its slots; the caps then count live sessions. An expired
/// session is dropped when it is next read or written, and the expired ones
/// are swept before a cap refuses.
pub struct MemorySessionStore {
    /// `RwLock` because reads (`load_labels` at request start) outnumber
    /// writes (append at request end) in steady state — and lock
    /// contention is bounded by the per-session level of concurrency,
    /// not request volume. Behind an `Arc` so a config reload can apply new
    /// limits to the same sessions.
    inner: Arc<RwLock<MemoryState>>,
    max_sessions: usize,
    max_sessions_per_subject: usize,
    ttl: Option<Duration>,
}

impl Default for MemorySessionStore {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_SESSIONS)
    }
}

impl MemorySessionStore {
    /// A new store with nothing stored yet, capped at
    /// [`DEFAULT_MAX_SESSIONS`] and [`DEFAULT_MAX_SESSIONS_PER_SUBJECT`].
    pub fn new() -> Self {
        Self::default()
    }

    /// A new store holding at most `max_sessions` sessions, and
    /// [`DEFAULT_MAX_SESSIONS_PER_SUBJECT`] per subject.
    pub fn with_capacity(max_sessions: usize) -> Self {
        Self::with_limits(max_sessions, DEFAULT_MAX_SESSIONS_PER_SUBJECT)
    }

    /// A new store holding at most `max_sessions` sessions, and at most
    /// `max_sessions_per_subject` for one subject.
    pub fn with_limits(max_sessions: usize, max_sessions_per_subject: usize) -> Self {
        Self {
            inner: Arc::default(),
            max_sessions,
            max_sessions_per_subject,
            ttl: None,
        }
    }

    /// Expire a session once `ttl` passes with no load or append, freeing its
    /// slots. Its labels go with it, so set `ttl` no shorter than the longest
    /// session whose taint must hold.
    #[must_use]
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = Some(ttl);
        self
    }

    /// Snapshot the entire store. Test/diagnostic helper — production
    /// callers should go through the trait so the backing implementation
    /// stays swappable.
    pub fn snapshot(&self) -> HashMap<String, HashSet<String>> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sessions
            .iter()
            .map(|(id, session)| (id.clone(), session.labels.clone()))
            .collect()
    }

    /// The session's labels at `now`, refreshing its TTL. An expired session
    /// is dropped and reads as unknown.
    fn load(&self, session_id: &str, now: Instant) -> Vec<String> {
        let Some(ttl) = self.ttl else {
            let r = self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return r
                .sessions
                .get(session_id)
                .map(|s| s.labels.iter().cloned().collect())
                .unwrap_or_default();
        };
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let w = &mut *guard;
        w.expire(session_id, ttl, now);
        w.sessions
            .get_mut(session_id)
            .map(|session| {
                session.touched = now;
                session.labels.iter().cloned().collect()
            })
            .unwrap_or_default()
    }

    /// Union `labels` into the session at `now`, first checking the caps when
    /// the session is new or expired.
    fn append(
        &self,
        owner: Option<&str>,
        session_id: &str,
        labels: &[String],
        now: Instant,
    ) -> Result<(), SessionStoreError> {
        if labels.is_empty() {
            return Ok(());
        }
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let w = &mut *guard;
        if let Some(ttl) = self.ttl {
            w.expire(session_id, ttl, now);
        }
        if !w.sessions.contains_key(session_id) {
            if w.sessions.len() >= self.max_sessions
                && !self.sweep(w, now, |w| w.sessions.len() < self.max_sessions)
            {
                w.global_refusals
                    .refused(Instant::now(), "global", self.max_sessions);
                return Err(SessionStoreError::CapacityExceeded);
            }
            if let Some(owner) = owner {
                let full = |w: &MemoryState| {
                    w.sessions_per_owner.get(owner).copied().unwrap_or(0)
                        >= self.max_sessions_per_subject
                };
                if full(w) && !self.sweep(w, now, |w| !full(w)) {
                    w.subject_refusals.refused(
                        Instant::now(),
                        "per_subject",
                        self.max_sessions_per_subject,
                    );
                    return Err(SessionStoreError::CapacityExceeded);
                }
                let held = w.sessions_per_owner.entry(owner.to_owned()).or_default();
                *held = held.saturating_add(1);
            }
            w.oldest_touch = Some(w.oldest_touch.map_or(now, |oldest| oldest.min(now)));
            w.sessions.insert(
                session_id.to_owned(),
                Session {
                    labels: HashSet::new(),
                    owner: owner.map(str::to_owned),
                    touched: now,
                },
            );
        }
        if let Some(session) = w.sessions.get_mut(session_id) {
            session.touched = now;
            session.labels.extend(labels.iter().cloned());
        }
        Ok(())
    }

    /// Drop every expired session when one may have expired, and report
    /// whether `room` then holds. Without a TTL nothing expires.
    fn sweep(
        &self,
        w: &mut MemoryState,
        now: Instant,
        room: impl Fn(&MemoryState) -> bool,
    ) -> bool {
        if let Some(ttl) = self.ttl
            && w.oldest_touch
                .is_some_and(|oldest| now.saturating_duration_since(oldest) >= ttl)
        {
            w.sweep(ttl, now);
        }
        room(w)
    }
}

#[async_trait]
impl SessionStore for MemorySessionStore {
    async fn load_labels(&self, session_id: &str) -> Result<Vec<String>, SessionStoreError> {
        Ok(self.load(session_id, Instant::now()))
    }

    async fn append_labels(
        &self,
        session_id: &str,
        labels: &[String],
    ) -> Result<(), SessionStoreError> {
        self.append(None, session_id, labels, Instant::now())
    }

    async fn append_owned_labels(
        &self,
        owner: &str,
        session_id: &str,
        labels: &[String],
    ) -> Result<(), SessionStoreError> {
        self.append(Some(owner), session_id, labels, Instant::now())
    }
}

/// Sessions and per-owner counts of a [`MemorySessionStore`]. An owner is
/// counted only once it holds a session, so this map is no larger than the
/// sessions map.
#[derive(Default)]
struct MemoryState {
    sessions: HashMap<String, Session>,
    sessions_per_owner: HashMap<String, usize>,
    /// No later than the oldest `touched` of any session, so a refusal sweeps
    /// only once a session may have expired. `None` until a session is stored.
    oldest_touch: Option<Instant>,
    global_refusals: CapacityRefusals,
    subject_refusals: CapacityRefusals,
}

impl MemoryState {
    /// Drop `session_id` when it has gone `ttl` untouched at `now`.
    fn expire(&mut self, session_id: &str, ttl: Duration, now: Instant) {
        if self
            .sessions
            .get(session_id)
            .is_some_and(|session| session.expired(ttl, now))
        {
            self.remove(session_id);
        }
    }

    /// Drop every session that has gone `ttl` untouched at `now`, and record
    /// the oldest touch left.
    fn sweep(&mut self, ttl: Duration, now: Instant) {
        let expired: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.expired(ttl, now))
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired {
            self.remove(id);
        }
        self.oldest_touch = self.sessions.values().map(|session| session.touched).min();
        tracing::debug!(
            expired = expired.len(),
            live = self.sessions.len(),
            "memory session store swept expired sessions"
        );
    }

    /// Drop `session_id` and free its owner's slot.
    fn remove(&mut self, session_id: &str) {
        let Some(owner) = self
            .sessions
            .remove(session_id)
            .and_then(|session| session.owner)
        else {
            return;
        };
        if let Some(held) = self.sessions_per_owner.get_mut(&owner) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                self.sessions_per_owner.remove(&owner);
            }
        }
    }
}

/// One session of a [`MemoryState`].
struct Session {
    labels: HashSet<String>,
    /// The owner whose slot the session takes, if it was started with one.
    owner: Option<String>,
    /// The last load or append, from which its TTL runs.
    touched: Instant,
}

impl Session {
    fn expired(&self, ttl: Duration, now: Instant) -> bool {
        now.saturating_duration_since(self.touched) >= ttl
    }
}

/// Refusals by one cap of a [`MemorySessionStore`], warned about at most once
/// per [`CAPACITY_WARNING_INTERVAL`] so a client retrying in a loop cannot
/// flood the log. The warning names neither the session nor the subject.
#[derive(Default)]
struct CapacityRefusals {
    last_warning: Option<Instant>,
    unreported: u64,
}

impl CapacityRefusals {
    /// Count a refusal at `now` and warn when the interval has passed.
    fn refused(&mut self, now: Instant, cap: &'static str, limit: usize) {
        if let Some(refusals) = self.due(now) {
            tracing::warn!(
                alarm = "session_store_capacity_exceeded",
                cap,
                limit,
                refusals,
                "memory session store refused a new session at its cap"
            );
        }
    }

    /// Count a refusal at `now`; the refusals since the last warning when a
    /// warning is due.
    fn due(&mut self, now: Instant) -> Option<u64> {
        self.unreported = self.unreported.saturating_add(1);
        if self
            .last_warning
            .is_some_and(|at| now.saturating_duration_since(at) < CAPACITY_WARNING_INTERVAL)
        {
            return None;
        }
        self.last_warning = Some(now);
        Some(std::mem::take(&mut self.unreported))
    }
}

/// Builds `global.session_store: { kind: memory }`. Every store it builds
/// shares one set of sessions, so a reload that keeps `kind: memory` keeps
/// the labels and applies only the new limits. Registered on every
/// [`crate::AplConfigVisitor`]; a host factory of the same kind replaces it.
///
/// A host that runs several engines on one policy gives them all the same
/// factory, in [`crate::AplOptions::session_store_factories`], so that a label
/// saved by one is seen by the others. Give those stores the same limits,
/// because the shortest `ttl_seconds` expires sessions for all of them.
#[derive(Default)]
pub struct MemorySessionStoreFactory {
    state: Arc<RwLock<MemoryState>>,
}

impl SessionStoreFactory for MemorySessionStoreFactory {
    fn kind(&self) -> &str {
        MEMORY_KIND
    }

    fn build(
        &self,
        config: &serde_yaml::Value,
    ) -> Result<Arc<dyn SessionStore>, Box<dyn std::error::Error + Send + Sync>> {
        let MemoryStoreConfig {
            max_sessions,
            max_sessions_per_subject,
            ttl,
        } = MemoryStoreConfig::from_value(config)?;
        Ok(Arc::new(MemorySessionStore {
            inner: Arc::clone(&self.state),
            max_sessions,
            max_sessions_per_subject,
            ttl,
        }))
    }
}

/// Limits of a `kind: memory` block. `max_sessions_per_subject` defaults
/// to the smaller of [`DEFAULT_MAX_SESSIONS_PER_SUBJECT`] and
/// `max_sessions`; `ttl_seconds` defaults to no expiry.
struct MemoryStoreConfig {
    max_sessions: usize,
    max_sessions_per_subject: usize,
    ttl: Option<Duration>,
}

impl MemoryStoreConfig {
    /// Parse and validate the block. Unknown keys are refused, so a
    /// misspelled limit cannot silently fall back to its default.
    fn from_value(config: &serde_yaml::Value) -> Result<Self, String> {
        let mut max_sessions = DEFAULT_MAX_SESSIONS;
        let mut max_sessions_per_subject = None;
        let mut ttl = None;
        for (key, value) in config.as_mapping().into_iter().flatten() {
            match key.as_str() {
                Some("kind") => {},
                Some(field @ "max_sessions") => max_sessions = positive(field, value)?,
                Some(field @ "max_sessions_per_subject") => {
                    max_sessions_per_subject = Some(positive(field, value)?);
                },
                Some(field @ "ttl_seconds") => {
                    ttl = Some(Duration::from_secs(positive_u64(field, value)?));
                },
                other => {
                    let name = other.map_or_else(|| format!("{key:?}"), str::to_owned);
                    return Err(format!(
                        "unknown field `{name}`, expected `max_sessions`, \
                         `max_sessions_per_subject` or `ttl_seconds`"
                    ));
                },
            }
        }
        let max_sessions_per_subject = match max_sessions_per_subject {
            None => DEFAULT_MAX_SESSIONS_PER_SUBJECT.min(max_sessions),
            Some(n) if n <= max_sessions => n,
            Some(n) => {
                return Err(format!(
                    "max_sessions_per_subject ({n}) must not exceed max_sessions \
                     ({max_sessions})"
                ));
            },
        };
        Ok(Self {
            max_sessions,
            max_sessions_per_subject,
            ttl,
        })
    }
}

/// Read `value` as an integer of at least 1.
fn positive(field: &str, value: &serde_yaml::Value) -> Result<usize, String> {
    usize::try_from(positive_u64(field, value)?)
        .map_err(|_too_large| format!("{field} must be an integer of at least 1"))
}

/// [`positive`] as a `u64`.
fn positive_u64(field: &str, value: &serde_yaml::Value) -> Result<u64, String> {
    value
        .as_u64()
        .filter(|n| *n >= 1)
        .ok_or_else(|| format!("{field} must be an integer of at least 1"))
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_default_store_is_bounded() {
        let store = MemorySessionStore::new();
        for i in 0..=DEFAULT_MAX_SESSIONS {
            let _ = store
                .append_labels(&format!("{i:016x}"), &["secret".to_owned()])
                .await;
        }
        assert_eq!(store.snapshot().len(), DEFAULT_MAX_SESSIONS);
    }

    #[tokio::test]
    async fn a_full_store_refuses_a_new_session_and_keeps_existing_ones() {
        let store = MemorySessionStore::with_capacity(1);
        store.append_labels("a", &["X".to_owned()]).await.unwrap();

        let err = store
            .append_labels("b", &["Y".to_owned()])
            .await
            .expect_err("a new session past capacity is refused");
        assert!(matches!(err, SessionStoreError::CapacityExceeded));
        assert!(store.load_labels("b").await.unwrap().is_empty());

        // The existing session is never evicted and still takes labels.
        store.append_labels("a", &["Z".to_owned()]).await.unwrap();
        let mut labels = store.load_labels("a").await.unwrap();
        labels.sort();
        assert_eq!(labels, vec!["X".to_owned(), "Z".to_owned()]);
    }

    #[tokio::test]
    async fn a_subject_at_its_quota_is_refused_while_another_starts_a_session() {
        let store = MemorySessionStore::with_limits(10, 1);
        let label = ["X".to_owned()];
        store
            .append_owned_labels("alice", "a1", &label)
            .await
            .unwrap();

        let err = store
            .append_owned_labels("alice", "a2", &label)
            .await
            .expect_err("a second alice session is past her quota");
        assert!(matches!(err, SessionStoreError::CapacityExceeded));

        store
            .append_owned_labels("bob", "b1", &label)
            .await
            .expect("another subject still starts a session");
        store
            .append_owned_labels("alice", "a1", &["Y".to_owned()])
            .await
            .expect("alice's existing session keeps taking labels");
        assert_eq!(
            store.snapshot().len(),
            2,
            "the refused session is not stored"
        );
    }

    #[tokio::test]
    async fn an_append_with_no_owner_meets_only_the_global_cap() {
        let store = MemorySessionStore::with_limits(2, 1);
        store.append_labels("a", &["X".to_owned()]).await.unwrap();
        store.append_labels("b", &["X".to_owned()]).await.unwrap();
        let err = store
            .append_labels("c", &["X".to_owned()])
            .await
            .expect_err("the global cap still applies");
        assert!(matches!(err, SessionStoreError::CapacityExceeded));
    }

    #[tokio::test]
    async fn a_rebuilt_memory_store_keeps_its_sessions_and_takes_new_limits() {
        let factory = MemorySessionStoreFactory::default();
        let yaml = |extra: &str| -> serde_yaml::Value {
            serde_yaml::from_str(&format!("kind: memory\n{extra}")).unwrap()
        };
        let first = factory.build(&yaml("")).unwrap();
        first
            .append_owned_labels("alice", "a1", &["secret".to_owned()])
            .await
            .unwrap();

        let reloaded = factory
            .build(&yaml("max_sessions: 5\nmax_sessions_per_subject: 1\n"))
            .unwrap();
        assert_eq!(
            reloaded.load_labels("a1").await.unwrap(),
            vec!["secret".to_owned()],
            "a reload must not drop a session's taint"
        );
        let err = reloaded
            .append_owned_labels("alice", "a2", &["X".to_owned()])
            .await
            .expect_err("the reloaded per-subject limit applies to counted sessions");
        assert!(matches!(err, SessionStoreError::CapacityExceeded));
    }

    #[test]
    fn memory_store_limits_default_and_validate() {
        let parse =
            |yaml: &str| MemoryStoreConfig::from_value(&serde_yaml::from_str(yaml).unwrap());
        let cfg = parse("kind: memory").unwrap();
        assert_eq!(cfg.max_sessions, DEFAULT_MAX_SESSIONS);
        assert_eq!(
            cfg.max_sessions_per_subject,
            DEFAULT_MAX_SESSIONS_PER_SUBJECT
        );
        assert_eq!(
            DEFAULT_MAX_SESSIONS_PER_SUBJECT, 1_000,
            "about 100 subjects, not 10, must be needed to fill the global cap"
        );

        let cfg = parse("kind: memory\nmax_sessions: 7").unwrap();
        assert_eq!(
            cfg.max_sessions_per_subject, 7,
            "the per-subject default never exceeds max_sessions"
        );

        assert_eq!(cfg.ttl, None, "no TTL unless set");
        let cfg = parse("kind: memory\nttl_seconds: 3600").unwrap();
        assert_eq!(cfg.ttl, Some(Duration::from_secs(3600)));

        for bad in [
            "max_sessions: 0",
            "max_sessions_per_subject: 0",
            "max_sessions: 3\nmax_sessions_per_subject: 4",
            "max_session: 3",
            "ttl_seconds: 0",
            "ttl_seconds: -1",
            "ttl_seconds: soon",
        ] {
            assert!(
                parse(&format!("kind: memory\n{bad}")).is_err(),
                "`{bad}` must be refused"
            );
        }
    }

    #[tokio::test]
    async fn a_default_store_refuses_a_subject_past_one_thousand_sessions() {
        let store = MemorySessionStore::new();
        let label = ["X".to_owned()];
        for i in 0..DEFAULT_MAX_SESSIONS_PER_SUBJECT {
            store
                .append_owned_labels("alice", &format!("a{i}"), &label)
                .await
                .unwrap();
        }
        let err = store
            .append_owned_labels("alice", "one-too-many", &label)
            .await
            .expect_err("the per-subject default must refuse the next new session");
        assert!(matches!(err, SessionStoreError::CapacityExceeded));
        store
            .append_owned_labels("bob", "b0", &label)
            .await
            .expect("another subject keeps its own quota");
    }

    #[test]
    fn with_a_ttl_an_expired_session_frees_its_subjects_slot() {
        let ttl = Duration::from_secs(60);
        let store = MemorySessionStore::with_limits(10, 1).with_ttl(ttl);
        let label = ["X".to_owned()];
        let t0 = Instant::now();
        store.append(Some("alice"), "a1", &label, t0).unwrap();

        let err = store
            .append(Some("alice"), "a2", &label, t0 + ttl / 2)
            .expect_err("a1 is live, so alice is at her quota");
        assert!(matches!(err, SessionStoreError::CapacityExceeded));

        store
            .append(Some("alice"), "a2", &label, t0 + ttl)
            .expect("a1 expired, so its slot is free");
        assert_eq!(
            store.snapshot().keys().collect::<Vec<_>>(),
            ["a2"],
            "the expired session is swept"
        );
    }

    #[test]
    fn with_a_ttl_an_expired_session_frees_a_global_slot() {
        let ttl = Duration::from_secs(60);
        let store = MemorySessionStore::with_capacity(1).with_ttl(ttl);
        let label = ["X".to_owned()];
        let t0 = Instant::now();
        store.append(None, "a", &label, t0).unwrap();
        assert!(store.append(None, "b", &label, t0 + ttl / 2).is_err());
        store
            .append(None, "b", &label, t0 + ttl)
            .expect("the expired session frees the only slot");
        assert!(store.load("a", t0 + ttl).is_empty(), "a is gone");
    }

    #[test]
    fn without_a_ttl_sessions_never_expire() {
        let store = MemorySessionStore::with_limits(10, 1);
        let label = ["X".to_owned()];
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(365 * 24 * 3600);
        store.append(Some("alice"), "a1", &label, t0).unwrap();
        assert!(
            store.append(Some("alice"), "a2", &label, later).is_err(),
            "the slot is held for the life of the process"
        );
        assert_eq!(store.load("a1", later), vec!["X".to_owned()]);
    }

    #[test]
    fn with_a_ttl_taint_holds_while_the_session_is_used() {
        let ttl = Duration::from_secs(60);
        let store = MemorySessionStore::with_limits(10, 1).with_ttl(ttl);
        let t0 = Instant::now();
        let step = ttl - Duration::from_secs(1);
        store
            .append(Some("alice"), "a1", &["PII".to_owned()], t0)
            .unwrap();
        assert_eq!(store.load("a1", t0 + step), vec!["PII".to_owned()]);
        assert_eq!(
            store.load("a1", t0 + step * 2),
            vec!["PII".to_owned()],
            "a load slides the TTL, as Valkey's EXPIRE on load does"
        );
        store
            .append(Some("alice"), "a1", &["SECRET".to_owned()], t0 + step * 3)
            .unwrap();
        let mut labels = store.load("a1", t0 + step * 4);
        labels.sort();
        assert_eq!(labels, vec!["PII".to_owned(), "SECRET".to_owned()]);
        assert!(
            store.load("a1", t0 + step * 4 + ttl).is_empty(),
            "a session untouched for the TTL expires"
        );
        assert!(
            store.snapshot().is_empty(),
            "the expired session is dropped when read"
        );
        store
            .append(Some("alice"), "a2", &["X".to_owned()], t0 + step * 4 + ttl)
            .expect("the expired session's slot is free");
    }

    #[test]
    fn capacity_warnings_are_rate_limited_and_count_refusals() {
        let mut refusals = CapacityRefusals::default();
        let start = Instant::now();
        assert_eq!(refusals.due(start), Some(1), "the first refusal warns");
        assert_eq!(
            refusals.due(start),
            None,
            "a refusal within the interval is counted"
        );
        assert_eq!(
            refusals.due(start + CAPACITY_WARNING_INTERVAL - Duration::from_millis(1)),
            None
        );
        assert_eq!(
            refusals.due(start + CAPACITY_WARNING_INTERVAL),
            Some(3),
            "the next warning reports every refusal since the last one"
        );
        assert_eq!(refusals.due(start + CAPACITY_WARNING_INTERVAL), None);
    }

    #[tokio::test]
    async fn an_empty_append_to_a_full_store_is_not_refused() {
        let store = MemorySessionStore::with_capacity(0);
        store.append_labels("a", &[]).await.unwrap();
        assert!(store.snapshot().is_empty());
    }

    #[tokio::test]
    async fn load_for_unknown_session_is_empty() {
        let store = MemorySessionStore::new();
        // Unknown session is a confirmed key-miss: Ok(empty), not Err.
        assert!(store.load_labels("nonexistent").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn append_then_load_roundtrips() {
        let store = MemorySessionStore::new();
        store
            .append_labels("sess-1", &["PII".to_owned(), "INTERNAL".to_owned()])
            .await
            .unwrap();
        let mut labels = store.load_labels("sess-1").await.unwrap();
        labels.sort();
        assert_eq!(labels, vec!["INTERNAL".to_owned(), "PII".to_owned()]);
    }

    #[tokio::test]
    async fn append_is_monotonic_dedupes() {
        let store = MemorySessionStore::new();
        store
            .append_labels("sess-1", &["PII".to_owned()])
            .await
            .unwrap();
        store
            .append_labels("sess-1", &["PII".to_owned(), "PII".to_owned()])
            .await
            .unwrap();
        let labels = store.load_labels("sess-1").await.unwrap();
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0], "PII");
    }

    #[tokio::test]
    async fn sessions_are_isolated() {
        let store = MemorySessionStore::new();
        store.append_labels("a", &["X".to_owned()]).await.unwrap();
        store.append_labels("b", &["Y".to_owned()]).await.unwrap();
        assert_eq!(store.load_labels("a").await.unwrap(), vec!["X".to_owned()]);
        assert_eq!(store.load_labels("b").await.unwrap(), vec!["Y".to_owned()]);
    }

    #[tokio::test]
    async fn shared_arc_observes_writes() {
        let store: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::new());
        let c1 = Arc::clone(&store);
        let c2 = Arc::clone(&store);
        c1.append_labels("sess", &["Z".to_owned()]).await.unwrap();
        assert_eq!(c2.load_labels("sess").await.unwrap(), vec!["Z".to_owned()]);
    }
}
