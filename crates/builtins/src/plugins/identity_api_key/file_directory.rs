// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The hash indexed file backend.
//
// Records are authored by an operator, or written by something that projects
// them out of a platform. Either way the file holds digests, never plaintext,
// so a file that leaks does not hand over usable credentials.
//
// The refresh interval is the revocation window on this backend. A record
// removed from the file keeps authenticating until the next successful reload,
// and no cache on top of this would change that. It is named configuration for
// that reason.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::token_lookup::crypto::{HashLabels, hash_credential};
use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use praxis_policy_core::host::HostServices;

use crate::plugins::identity_api_key::directory::{
    DirectoryError, KeyDirectory, KeyRecord, PresentedKey,
};

/// The `kind:` string an operator writes under `provider:`.
pub const KIND: &str = "file";

/// Field names the backend consumes, which never reach a projected record.
///
/// `hash` is the lookup key. It is not plaintext, but it is what a hash indexed
/// directory matches on, and `subject.claim.<name>` is a legal assertion
/// source, so a record leaving it in the bag lets an operator render a
/// credential-equivalent into an upstream header.
pub const CONSUMED_FIELDS: &[&str] = &["hash", "expires_at"];

/// One authored record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRecord {
    /// The credential's digest, as `sha256:<hex>`.
    pub hash: String,

    /// When this record stops being valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,

    /// Everything else, which is what the `record_map` block projects.
    #[serde(flatten)]
    pub fields: HashMap<String, Value>,
}

/// The file as authored.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordFile {
    /// The records.
    pub keys: Vec<FileRecord>,
}

/// How the file's digests were computed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum IndexKind {
    /// `sha256:<hex>` of the credential as presented.
    #[default]
    Sha256,
}

/// The file backend's config block.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileDirectoryConfig {
    /// Where the records live.
    pub path: PathBuf,

    /// How the digests were computed.
    #[serde(default)]
    pub index: IndexKind,

    /// How stale the record set may get before a lookup reloads it.
    ///
    /// **This interval is the revocation window.** A record removed from the
    /// file keeps authenticating until the next successful reload, and nothing
    /// layered on top would change that.
    ///
    /// Reloading happens on the request path, when a lookup finds the set due,
    /// rather than on a timer. A spawned ticker binds to whichever runtime
    /// called `initialize`, and a host that drives async init on a short-lived
    /// runtime has the task cancelled before it ticks once: rotation then never
    /// happens and nothing says so. The JWT resolver reached the same
    /// conclusion for its key sets.
    ///
    /// Omitted means the set is read once at startup and never again, so
    /// revocation needs a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_secs: Option<u64>,

    /// How stale the record set may get before lookups start failing closed.
    ///
    /// Only meaningful alongside `refresh_secs`. A reload that fails leaves the
    /// previous records serving, which is right for a blip and wrong forever:
    /// without a ceiling, a file that stays unreadable turns the revocation
    /// window into no window at all, silently.
    ///
    /// Past the ceiling a lookup returns a directory failure, so requests deny
    /// as `auth.directory_unavailable` rather than as unknown credentials. An
    /// operator then sees an outage, which is what it is.
    ///
    /// Omitted means serve stale indefinitely and warn on every failed reload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_staleness_secs: Option<u64>,
}

impl FileDirectoryConfig {
    /// The staleness ceiling, when one is configured.
    pub fn max_staleness(&self) -> Option<Duration> {
        self.max_staleness_secs.map(Duration::from_secs)
    }

    /// Reject settings that cannot mean what they say.
    ///
    /// # Errors
    ///
    /// A ceiling below the refresh interval, which would deny before the first
    /// scheduled reload could ever run, or a ceiling with no interval to
    /// measure against.
    pub fn validate(&self) -> Result<(), String> {
        match (self.refresh_secs, self.max_staleness_secs) {
            (Some(refresh), Some(ceiling)) if ceiling < refresh => Err(format!(
                "`max_staleness_secs` ({ceiling}) is below `refresh_secs` ({refresh}), so lookups \
                 would fail closed before the first reload is even due"
            )),
            (None, Some(_)) => Err(
                "`max_staleness_secs` needs `refresh_secs`: with no reloading, the record set is \
                 as old as the process and the ceiling would deny every request once it passed"
                    .to_owned(),
            ),
            _ => Ok(()),
        }
    }
}

/// How long one lookup waits for a request-path reload before answering from
/// the records already loaded.
///
/// A stalled read, such as a hung network mount or a blocking pool with no
/// free thread, would otherwise hold every lookup that waits on it. Past this
/// bound a lookup answers from what is loaded, which past the ceiling is a
/// directory failure. The running reload keeps the refresh slot, so a lookup
/// that gives up starts no duplicate read, and one that completes in time
/// serves every waiter the new records.
///
/// Fixed rather than configurable, matching the Basic file backends: a healthy
/// reload is a whole-file read and parse, which this comfortably covers.
const RELOAD_WAIT: Duration = Duration::from_secs(2);

/// How often a lookup on the calling thread checks whether an in-flight
/// reload has finished, while it waits up to [`RELOAD_WAIT`].
const RELOAD_POLL: Duration = Duration::from_millis(10);

/// Records read from a file, indexed by digest.
#[derive(Debug)]
pub struct FileDirectory {
    /// Everything a reload touches, shared so a blocking task can own a clone.
    ///
    /// Behind an `Arc` because the request-triggered reload runs through
    /// [`praxis_policy_orchestration::blocking`], whose closure must be
    /// `'static`. On a runtime that is a blocking task a dropped future does
    /// not cancel, so the state has to outlive the caller's future rather than
    /// be borrowed from it.
    state: Arc<ReloadState>,
}

/// The records, timers and counters a reload reads and publishes.
#[derive(Debug)]
struct ReloadState {
    config: FileDirectoryConfig,

    /// The current record set.
    ///
    /// Replaced wholesale on a successful reload and left alone on a failed
    /// one. A reload that emptied the index on a transient read error would
    /// turn a blip into a total authentication outage, and the previous records
    /// are still the best answer available.
    records: ArcSwap<HashMap<String, KeyRecord>>,

    /// The clock both timers below are read against.
    ///
    /// Monotonic, so a wall-clock adjustment cannot make the record set look
    /// fresh when it is stale, or expire a ceiling that has not passed.
    started: Instant,

    /// When the next reload becomes due, in milliseconds since `started`.
    ///
    /// Moved forward by the reload that holds `refreshing`, once it finishes,
    /// so a burst of requests costs one file read rather than one each.
    next_attempt_ms: AtomicU64,

    /// When the records last loaded successfully, in milliseconds since
    /// `started`. What the staleness ceiling measures.
    loaded_at_ms: AtomicU64,

    /// Serializes the read-parse-publish sequence in [`Self::reload`].
    ///
    /// Without it two reloads can read opposite sides of a file replacement
    /// and publish in the reverse order, which restores a revoked record and
    /// stamps it fresh until the next refresh.
    ///
    /// [`Self::reload`]: ReloadState::reload
    publishing: std::sync::Mutex<()>,

    /// Held by the lookup running a request-path reload, until it completes.
    ///
    /// Async, because a lookup that finds the records past their ceiling
    /// awaits it to learn when the in-flight reload has published.
    refreshing: Arc<futures::lock::Mutex<()>>,

    /// The number of request-path reload attempts, for regression tests.
    reload_attempts: AtomicU64,

    /// The most reloads ever observed inside [`Self::reload`] at once.
    ///
    /// Exists so a test can assert the serialization rather than infer it from
    /// a timing window it cannot control.
    ///
    /// [`Self::reload`]: ReloadState::reload
    peak_concurrent_reloads: AtomicU64,

    /// How many reloads are inside [`Self::reload`] right now.
    ///
    /// [`Self::reload`]: ReloadState::reload
    reloads_in_flight: AtomicU64,
}

/// Tracks how many reloads are in flight, and the most ever at once.
struct ReloadGuard<'a> {
    in_flight: &'a AtomicU64,
}

impl<'a> ReloadGuard<'a> {
    /// Record one more reload in flight, raising the peak if this is a new one.
    fn enter(in_flight: &'a AtomicU64, peak: &AtomicU64) -> Self {
        let now = in_flight.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        peak.fetch_max(now, Ordering::AcqRel);
        Self { in_flight }
    }
}

impl Drop for ReloadGuard<'_> {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Read and index the file named by `config`.
///
/// Free rather than a method so a reload can build the whole next index before
/// anything is published, which is what makes a failed reload leave the running
/// one untouched.
fn read_index(config: &FileDirectoryConfig) -> Result<HashMap<String, KeyRecord>, String> {
    let text = std::fs::read_to_string(&config.path)
        .map_err(|e| format!("reading {}: {e}", config.path.display()))?;
    let file: RecordFile = serde_yaml::from_str(&text)
        .map_err(|e| format!("parsing {}: {e}", config.path.display()))?;

    let mut index = HashMap::with_capacity(file.keys.len());
    for (position, record) in file.keys.into_iter().enumerate() {
        let digest = normalize_digest(&record.hash, config.index)
            .map_err(|e| format!("{} record {position}: {e}", config.path.display()))?;
        // Two records for one credential have no coherent answer, and picking
        // either silently would hand one caller the other's identity.
        if index.contains_key(&digest) {
            return Err(format!(
                "{} record {position}: a second record carries the same hash",
                config.path.display()
            ));
        }
        index.insert(
            digest,
            KeyRecord {
                fields: record.fields,
                expires_at: record.expires_at,
            },
        );
    }
    Ok(index)
}

/// Check an authored digest and reduce it to the form lookups compare.
///
/// Hex is lowercased so a file written by hand matches one written by a tool.
fn normalize_digest(authored: &str, index: IndexKind) -> Result<String, String> {
    let (algorithm, hex) = authored
        .split_once(':')
        .ok_or_else(|| "hash has no `<algorithm>:` prefix".to_owned())?;
    let expected = match index {
        IndexKind::Sha256 => "sha256",
    };
    if !algorithm.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "hash algorithm does not match the configured '{expected}' index"
        ));
    }
    if hex.len() != SHA256_HEX_LEN || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("hash is not {SHA256_HEX_LEN} hex characters"));
    }
    Ok(format!("{expected}:{}", hex.to_ascii_lowercase()))
}

/// A SHA-256 digest, hex encoded.
const SHA256_HEX_LEN: usize = 64;

/// How a failure to hash for the index is reported.
const INDEX_HASH: HashLabels = HashLabels {
    failure: "API key hashing failed",
    op: "api_key_index",
};

impl FileDirectory {
    /// Read the file once and build the index.
    ///
    /// # Errors
    ///
    /// The file is unreadable, is not the expected shape, or holds a digest
    /// that does not parse. A bad record set fails here rather than denying
    /// every request at runtime, which reads as an outage instead of the
    /// configuration mistake it is.
    pub fn new(config: FileDirectoryConfig) -> Result<Self, String> {
        config.validate()?;
        let index = read_index(&config)?;
        let started = Instant::now();
        let first_attempt = config
            .refresh_secs
            .map_or(u64::MAX, |secs| secs.saturating_mul(1000));
        Ok(Self {
            state: Arc::new(ReloadState {
                config,
                records: ArcSwap::from_pointee(index),
                started,
                next_attempt_ms: AtomicU64::new(first_attempt),
                loaded_at_ms: AtomicU64::new(0),
                publishing: std::sync::Mutex::new(()),
                refreshing: Arc::new(futures::lock::Mutex::new(())),
                reload_attempts: AtomicU64::new(0),
                peak_concurrent_reloads: AtomicU64::new(0),
                reloads_in_flight: AtomicU64::new(0),
            }),
        })
    }

    /// How many records the running index holds.
    pub fn len(&self) -> usize {
        self.state.records.load().len()
    }

    /// Whether the running index holds no records.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The number of request-path reload attempts, for regression tests.
    pub fn reload_attempts(&self) -> u64 {
        self.state.reload_attempts.load(Ordering::Relaxed)
    }

    /// The most reloads ever in flight at once, for regression tests.
    pub fn peak_concurrent_reloads(&self) -> u64 {
        self.state.peak_concurrent_reloads.load(Ordering::Relaxed)
    }

    /// Re-read the file, keeping the previous records if it fails.
    ///
    /// Blocking and I/O-bound: call it from a blocking context, or let the
    /// refresh interval drive it from a lookup, which runs it off the async
    /// worker.
    ///
    /// # Errors
    ///
    /// Whatever made the read or the parse fail. The caller signals it; the
    /// index is unchanged either way.
    pub fn reload(&self) -> Result<(), String> {
        self.state.reload().map(|_loaded_at_ms| ())
    }

    /// The digest of a presented credential, in the file's index format.
    ///
    /// The index is keyed by digest, so a lookup is one hash and one map probe
    /// whatever the record count. That is also why no constant-time compare
    /// appears here: nothing walks the records comparing candidates, and the
    /// only value compared is a digest the caller would have to invert SHA-256
    /// to choose.
    fn digest(&self, presented: &PresentedKey) -> Result<String, DirectoryError> {
        match self.state.config.index {
            IndexKind::Sha256 => {
                let digest = hash_credential(presented, INDEX_HASH)?;
                let mut out = String::with_capacity("sha256:".len() + SHA256_HEX_LEN);
                out.push_str("sha256:");
                for byte in digest {
                    use std::fmt::Write as _;
                    // Writing to a String cannot fail.
                    let _ = write!(out, "{byte:02x}");
                }
                Ok(out)
            },
        }
    }
}

impl ReloadState {
    /// Milliseconds since this directory was built.
    fn now_ms(&self) -> u64 {
        self.started
            .elapsed()
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX)
    }

    /// How stale the loaded records are.
    fn staleness(&self) -> Duration {
        let loaded = self.loaded_at_ms.load(Ordering::Acquire);
        Duration::from_millis(self.now_ms().saturating_sub(loaded))
    }

    /// Whether the loaded records are past the staleness ceiling. Never, when
    /// no ceiling is configured.
    fn is_stale(&self) -> bool {
        self.config
            .max_staleness()
            .is_some_and(|ceiling| self.staleness() > ceiling)
    }

    /// Re-read the file, keeping the previous records if it fails.
    ///
    /// Returns the load time it stamped on the published records.
    ///
    /// # Errors
    ///
    /// Whatever made the read or the parse fail.
    fn reload(&self) -> Result<u64, String> {
        // Read, parse and publish under one lock: two reloads straddling a
        // file replacement could otherwise publish in reverse order and
        // restore a revoked record. Never held across an `.await`. A poisoned
        // lock still guards the last published records, so it is recovered.
        let _publishing = self
            .publishing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // A guard, because `read_index` returns early on any error.
        let _in_flight = ReloadGuard::enter(&self.reloads_in_flight, &self.peak_concurrent_reloads);

        // A failed read or parse leaves the running records serving.
        let index = read_index(&self.config)?;
        // Records before the timestamp: a lookup in between then sees new
        // records as stale, never old records as fresh.
        self.records.store(Arc::new(index));
        let loaded_at_ms = self.now_ms();
        self.loaded_at_ms.store(loaded_at_ms, Ordering::Release);
        Ok(loaded_at_ms)
    }

    /// Reload if the record set is due, at most once per interval, waiting
    /// for it at most until `deadline`.
    ///
    /// The reload runs on a blocking thread. A lookup that finds a reload
    /// already in flight returns at once; [`ReloadState::await_reload`] is how
    /// it waits for that reload when the records are past their ceiling.
    ///
    /// Returns whether this call started a reload, whether or not it finished
    /// before `deadline`.
    ///
    /// Driven by lookups rather than a timer, because a spawned ticker does
    /// not survive every host: see `refresh_secs`.
    async fn refresh_if_due(
        state: &Arc<Self>,
        deadline: praxis_policy_orchestration::Instant,
    ) -> bool {
        let Some(interval) = state.config.refresh_secs else {
            return false;
        };
        if state.now_ms() < state.next_attempt_ms.load(Ordering::Acquire) {
            return false;
        }

        // Another lookup is reloading; past the ceiling `lookup` waits for it.
        let Some(slot) = state.refreshing.try_lock_owned() else {
            return false;
        };

        // A reload that finished between the due check above and the slot
        // claim has already moved the marker.
        if state.now_ms() < state.next_attempt_ms.load(Ordering::Acquire) {
            return false;
        }

        state.reload_attempts.fetch_add(1, Ordering::Relaxed);

        // Off the async worker, so a slow read stalls no other task; without a
        // runtime it runs inline. The slot and the marker move inside the
        // task: a dropped future does not cancel a blocking task, and waiters
        // must not be released before it publishes.
        // The marker advances on failure too, so a bad file is not retried
        // per request, and counts from the load stamp on success, so the
        // refresh falls due no later than the records go stale.
        let interval_ms = interval.saturating_mul(1000);
        let reloading = Arc::clone(state);
        let task = praxis_policy_orchestration::blocking(move || {
            let _slot = slot;
            let outcome = reloading.reload();
            let from = match &outcome {
                Ok(loaded_at_ms) => *loaded_at_ms,
                Err(_) => reloading.now_ms(),
            };
            let next = from.saturating_add(interval_ms);
            reloading.next_attempt_ms.store(next, Ordering::Release);
            if let Err(error) = outcome {
                reloading.warn_reload_failed(&error);
            }
        });

        let budget =
            deadline.saturating_duration_since(praxis_policy_orchestration::Instant::now());
        match praxis_policy_orchestration::timeout(budget, || Duration::ZERO, task).await {
            Ok(Ok(())) => {},
            Ok(Err(_join_failed)) => state.warn_reload_failed("the reload task did not complete"),
            Err(_elapsed) => tracing::debug!(
                path = %state.config.path.display(),
                "the api key record reload did not finish in time; it keeps the refresh slot \
                 until it does",
            ),
        }

        true
    }

    /// Wait for a request-path reload already in flight, if there is one, at
    /// most until `deadline`.
    ///
    /// Returns at once when the refresh slot is free: no reload is coming, so
    /// the records this lookup sees are the ones it has to answer from.
    async fn await_reload(&self, deadline: praxis_policy_orchestration::Instant) {
        if self.refreshing.try_lock().is_some() {
            return;
        }
        tracing::debug!(
            path = %self.config.path.display(),
            "api key records past their ceiling; waiting for the in-flight reload",
        );
        let finished = if praxis_policy_orchestration::runs_detached() {
            let budget =
                deadline.saturating_duration_since(praxis_policy_orchestration::Instant::now());
            praxis_policy_orchestration::timeout(budget, || Duration::ZERO, self.refreshing.lock())
                .await
                .is_ok()
        } else {
            // Nothing interrupts a wait on the calling thread, and the reload
            // runs on another one, so check the slot until the deadline.
            loop {
                if self.refreshing.try_lock().is_some() {
                    break true;
                }
                let left =
                    deadline.saturating_duration_since(praxis_policy_orchestration::Instant::now());
                if left.is_zero() {
                    break false;
                }
                praxis_policy_orchestration::sleep(left.min(RELOAD_POLL)).await;
            }
        };
        if !finished {
            tracing::debug!(
                path = %self.config.path.display(),
                "the in-flight reload did not finish in time; answering from the loaded records",
            );
        }
    }

    /// Log a failed request-path reload.
    ///
    /// Rate limited by the refresh interval itself: only the holder of the
    /// refresh slot reloads, so this runs once per interval rather than once
    /// per request.
    fn warn_reload_failed(&self, error: &str) {
        tracing::warn!(
            path = %self.config.path.display(),
            %error,
            "api key record file could not be reloaded; the previous records are still serving",
        );
    }
}

#[async_trait::async_trait]
impl KeyDirectory for FileDirectory {
    /// The file index needs no egress, so `services` goes unread: a
    /// deployment on a records file must not be made to declare
    /// `perform_http` for a call this backend never makes.
    ///
    /// A lookup that finds the records past their ceiling while a reload is in
    /// flight waits for that reload and answers from what it publishes. The
    /// wait is bounded, so a stalled read denies as a directory failure rather
    /// than holding the lookup.
    async fn lookup(
        &self,
        presented: &PresentedKey,
        _services: &dyn HostServices,
    ) -> Result<Option<KeyRecord>, DirectoryError> {
        if presented.is_empty() {
            return Ok(None);
        }

        let deadline = praxis_policy_orchestration::Instant::now() + RELOAD_WAIT;
        let attempted = ReloadState::refresh_if_due(&self.state, deadline).await;

        // Past the ceiling, deny as a directory failure, not an unknown key.
        // Wait for an in-flight reload first, so a burst after a quiet period
        // does not deny against records about to be replaced. The due check
        // repeats because the records can cross the interval and the ceiling
        // between clock reads. Unlike Basic, `refresh_secs: 0` is allowed
        // here, so a lookup that already reloaded skips the repeat rather
        // than read the file twice.
        if self.state.is_stale() {
            if !attempted {
                ReloadState::refresh_if_due(&self.state, deadline).await;
            }
            self.state.await_reload(deadline).await;
            if let Some(ceiling) = self.state.config.max_staleness()
                && self.state.staleness() > ceiling
            {
                return Err(DirectoryError::Unavailable(format!(
                    "the records at {} are {}s stale, past the {}s ceiling",
                    self.state.config.path.display(),
                    self.state.staleness().as_secs(),
                    ceiling.as_secs(),
                )));
            }
        }

        let digest = self.digest(presented)?;
        Ok(self.state.records.load().get(&digest).cloned())
    }

    fn kind(&self) -> &'static str {
        KIND
    }
}

/// The index a record set compiles to, so a caller can hold one without the
/// file behind it.
pub type RecordIndex = Arc<HashMap<String, KeyRecord>>;

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a plain thread with no runtime, waiting for the records to pass their ceiling"
    )]
    fn a_caller_thread_lookup_waiting_on_a_stalled_reload_denies_at_the_deadline() {
        let path = std::env::temp_dir().join(format!(
            "ppe-api-key-stalled-reload-{}.yaml",
            std::process::id()
        ));
        std::fs::write(&path, "keys: []\n").expect("the record file is written");
        let config = serde_yaml::from_str(&format!(
            "path: {}\nrefresh_secs: 1\nmax_staleness_secs: 1",
            path.display()
        ))
        .expect("the backend config parses");
        let directory = Arc::new(FileDirectory::new(config).expect("the file loads"));

        // Another thread's reload holds the refresh slot and does not finish.
        let in_flight = directory
            .state
            .refreshing
            .try_lock_owned()
            .expect("the slot is free");
        std::thread::sleep(Duration::from_millis(1_100));

        let (sender, receiver) = std::sync::mpsc::channel();
        let looking_up = Arc::clone(&directory);
        let started = Instant::now();
        let lookup = std::thread::spawn(move || {
            let outcome = praxis_policy_orchestration::block_on(looking_up.lookup(
                &PresentedKey::new(&b"sk-oai-alice"[..]),
                &praxis_policy_core::host::InitExtensions::new(),
            ));
            let _ = sender.send(outcome.map(|found| found.is_some()));
        });
        let outcome = receiver.recv_timeout(RELOAD_WAIT + Duration::from_secs(3));
        let waited = started.elapsed();
        drop(in_flight);
        lookup.join().expect("the lookup thread completes");
        let _ = std::fs::remove_file(&path);

        let outcome =
            outcome.expect("the lookup returns at its deadline, not when the reload does");
        assert!(
            matches!(outcome, Err(DirectoryError::Unavailable(_))),
            "records past their ceiling deny as a directory failure: {outcome:?}"
        );
        assert!(
            waited >= RELOAD_WAIT,
            "it waits for the reload up to the deadline: {waited:?}"
        );
    }
}
