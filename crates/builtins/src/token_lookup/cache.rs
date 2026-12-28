// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// A cache in front of a directory.
//
// Wraps any `KeyDirectory`, so what it caches is answers rather than anything
// backend specific.
//
// # The positive TTL is the revocation window
//
// A record revoked at the directory keeps authenticating here until its entry
// expires. That is the same property the file backend's `refresh_secs` has and
// the same one MaaS documents for Authorino's `--metadata-cache-ttl`, whose
// default is 60 seconds; their docs say plainly that a revoked key can keep
// succeeding for up to the TTL, and that they considered lowering it and chose
// not to on performance grounds. Naming it is the honest thing to do, because
// it cannot be designed away: a cache that could not serve a stale answer
// would not be a cache.
//
// # Why misses are cached at all
//
// A directory lookup is a network round trip and an unknown credential costs
// the same as a known one. Without a negative entry, a caller working through
// guesses turns PPE into a load generator pointed at the key service, one
// request per guess, indefinitely. The negative TTL puts a ceiling on that.
//
// # Why misses are counted and bounded separately
//
// Caching misses moves the problem rather than solving it if the cache is
// unbounded: every guess then allocates an entry, and the flood becomes memory
// growth instead of directory load. Positives and negatives get their own maps
// and their own ceilings, so a flood of guesses can only ever evict other
// guesses. Legitimate credentials already cached keep their entries.
//
// # A record is not reused past its own expiry
//
// The directory may have renewed the credential since, and a held record
// would deny it as expired until the TTL ran out. So the next request asks
// again.
//
// # Failures are never cached
//
// A directory that could not answer is asked again. Caching that would turn a
// blip into an outage lasting the TTL, and would do it at exactly the moment
// an operator is trying to recover the directory.

use std::sync::RwLock;
use std::time::Instant;

use chrono::{DateTime, TimeDelta, Utc};
use praxis_policy_core::host::HostServices;
use serde::{Deserialize, Serialize};

use crate::shelf::{Digest, Shelf, live_answer};
use crate::token_lookup::crypto::{API_KEY_CACHE, HashLabels, hash_credential};
use crate::token_lookup::directory::{DirectoryError, KeyDirectory, KeyRecord, PresentedKey};

fn default_max_entries() -> usize {
    10_000
}

/// How long answers are reused, and how many are held.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    /// How long a resolved record is reused.
    ///
    /// **This interval is the revocation window.** A record revoked at the
    /// directory keeps authenticating until its entry expires.
    pub ttl_secs: u64,

    /// How long an unknown credential is remembered as unknown, and a record
    /// that the directory sent already expired as expired.
    ///
    /// Short by default relative to the positive TTL: the cost of forgetting a
    /// miss is one extra lookup, while the cost of remembering one too long is
    /// that a key issued a moment ago is refused.
    #[serde(default)]
    pub negative_ttl_secs: u64,

    /// How many resolved records are held before new ones stop being cached.
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,

    /// How many unknown credentials and expired records are held.
    ///
    /// Its own ceiling rather than a share of `max_entries`, so a flood of
    /// guesses cannot evict the credentials that are actually in use.
    #[serde(default = "default_max_entries")]
    pub max_negative_entries: usize,
}

impl CacheConfig {
    /// Reject settings that cannot mean what they say.
    ///
    /// # Errors
    ///
    /// A zero positive TTL, which would cache nothing while still paying for
    /// the bookkeeping, or a zero capacity, which is the same thing said
    /// differently. Omitting the whole `cache:` block is how an operator turns
    /// caching off.
    pub fn validate(&self) -> Result<(), String> {
        if self.ttl_secs == 0 {
            return Err(
                "`cache.ttl_secs` is zero, which caches nothing. Remove the `cache:` block to \
                 turn caching off"
                    .to_owned(),
            );
        }
        if self.max_entries == 0 {
            return Err(
                "`cache.max_entries` is zero, which caches nothing. Remove the `cache:` block to \
                 turn caching off"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

/// One answer with the wall-clock time until which it is reused.
///
/// The shelf counts on a clock that stops while the host is suspended.
#[derive(Clone, Debug)]
struct Timed<A> {
    answer: A,
    until: DateTime<Utc>,
}

/// A directory whose answers are reused for a while.
#[derive(Debug)]
pub struct CachingDirectory {
    inner: std::sync::Arc<dyn KeyDirectory>,
    config: CacheConfig,
    hash_labels: HashLabels,
    started: Instant,
    /// Resolved records, keyed by digest.
    hits: RwLock<Shelf<Timed<KeyRecord>>>,
    /// Credentials the directory did not recognise, and records that arrived
    /// expired, keyed by digest. An unrecognised credential has no record.
    misses: RwLock<Shelf<Timed<Option<KeyRecord>>>>,
}

impl CachingDirectory {
    /// Put `config` in front of `inner`.
    ///
    /// # Errors
    ///
    /// Whatever [`CacheConfig::validate`] rejects.
    pub fn new(
        inner: std::sync::Arc<dyn KeyDirectory>,
        config: CacheConfig,
    ) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            inner,
            config,
            hash_labels: API_KEY_CACHE,
            started: Instant::now(),
            hits: RwLock::new(Shelf::new()),
            misses: RwLock::new(Shelf::new()),
        })
    }

    /// Report a hashing failure with `labels` rather than the API key ones.
    #[must_use]
    pub(crate) fn with_hash_labels(mut self, labels: HashLabels) -> Self {
        self.hash_labels = labels;
        self
    }

    /// How many resolved records are held.
    pub fn len(&self) -> usize {
        self.hits.read().map_or(0, |shelf| shelf.entries.len())
    }

    /// How many unknown credentials and expired records are held.
    pub fn negative_len(&self) -> usize {
        self.misses.read().map_or(0, |shelf| shelf.entries.len())
    }

    /// Whether any resolved record is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn now_ms(&self) -> u64 {
        self.started
            .elapsed()
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX)
    }

    /// The cache key.
    ///
    /// A digest, never the credential. A cache keyed by the key itself is a
    /// store of live credentials in process memory, readable by anything that
    /// can read the heap, for as long as the entry lives. Hashing costs one
    /// SHA-256 per lookup and removes that entirely. It is also what makes the
    /// entry safe to count, log and size.
    fn key_of(&self, presented: &PresentedKey) -> Result<Digest, DirectoryError> {
        hash_credential(presented, self.hash_labels)
    }

    /// The answer on `shelf` for `key`, if neither clock has passed its end.
    fn reusable<A: Clone>(&self, shelf: &RwLock<Shelf<Timed<A>>>, key: &Digest) -> Option<A> {
        live_answer(shelf, key, || self.now_ms())
            .filter(|held| held.until > Utc::now())
            .map(|held| held.answer)
    }
}

#[async_trait::async_trait]
impl KeyDirectory for CachingDirectory {
    async fn lookup(
        &self,
        presented: &PresentedKey,
        services: &dyn HostServices,
    ) -> Result<Option<KeyRecord>, DirectoryError> {
        let key = self.key_of(presented)?;
        if let Some(record) = self.reusable(&self.hits, &key) {
            return Ok(Some(record));
        }
        let negative_ttl_ms = self.config.negative_ttl_secs.saturating_mul(1000);
        if negative_ttl_ms > 0
            && let Some(refused) = self.reusable(&self.misses, &key)
        {
            return Ok(refused);
        }

        // An answer is timed from before the directory was asked, so a
        // revocation it did not see yet cannot outlast the TTL.
        let asked_at = self.now_ms();
        let asked = Utc::now();
        // A failure is returned without being remembered: asking again is the
        // behaviour an operator recovering a directory needs.
        let answer = self.inner.lookup(presented, services).await?;

        let expired = answer
            .as_ref()
            .and_then(|record| record.expires_at)
            .is_some_and(|expiry| expiry <= asked);
        match &answer {
            Some(record) if !expired => {
                if let Ok(mut hits) = self.hits.write() {
                    let ttl_ms = self.config.ttl_secs.saturating_mul(1000);
                    let ttl_end = after(asked, ttl_ms);
                    let until = record.expires_at.map_or(ttl_end, |end| end.min(ttl_end));
                    hits.put(
                        self.config.max_entries,
                        key,
                        Timed {
                            answer: record.clone(),
                            until,
                        },
                        ttl_ms,
                        asked_at,
                    );
                }
            },
            // A record that arrives expired would be stale as soon as it was
            // stored, so it is held with the refusals instead, for their TTL,
            // and still says that it has expired.
            _ if negative_ttl_ms > 0 => {
                if let Ok(mut misses) = self.misses.write() {
                    misses.put(
                        self.config.max_negative_entries,
                        key,
                        Timed {
                            answer: answer.clone(),
                            until: after(asked, negative_ttl_ms),
                        },
                        negative_ttl_ms,
                        asked_at,
                    );
                }
            },
            _ => {},
        }

        Ok(answer)
    }

    fn kind(&self) -> &'static str {
        self.inner.kind()
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// `lifetime_ms` after `start`, or the last time there is if that is too far.
fn after(start: DateTime<Utc>, lifetime_ms: u64) -> DateTime<Utc> {
    i64::try_from(lifetime_ms)
        .ok()
        .and_then(TimeDelta::try_milliseconds)
        .and_then(|lifetime| start.checked_add_signed(lifetime))
        .unwrap_or(DateTime::<Utc>::MAX_UTC)
}
