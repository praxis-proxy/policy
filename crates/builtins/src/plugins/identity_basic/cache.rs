// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Reuse of a delegating directory's answers.
//
// The shape is the api-key cache's: positives and negatives in separate maps
// with separate ceilings, failures never cached, and a full map refusing a new
// entry rather than evicting a live one. It is a parallel implementation
// because that cache is written against `KeyDirectory`.
//
// The key is where it diverges. That cache keys on a bare SHA-256 of the
// credential, which is sound for high-entropy API keys. A bare digest of
// `user:password` sitting in a long-lived map is an offline-crackable verifier
// in the heap or a core dump, so the key here is HMAC-SHA-256 under a random
// per-process secret, over length-prefixed fields so that `("a", "bc")` and
// `("ab", "c")` cannot collide. Do not harmonise the two.
//
// # The positive TTL is the revocation window
//
// A password changed or a user disabled at the service keeps authenticating
// here until its entry expires. An entry is not served past the `expires_at`
// the service sent with it, and an answer already past that expiry is not
// cached.
//
// # What negative caching does not buy
//
// The key covers the whole credential, so every new guess is a fresh key and a
// guaranteed miss. Negative entries absorb repeats of one identical guess and
// nothing else. Spray resistance is the failure limiter's job.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Instant;

use chrono::Utc;
use praxis_policy_core::crypto::{hmac_sha256, random_bytes};
use praxis_policy_core::host::{HostServices, InitExtensions};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::BasicCredential;
use super::directory::{CredentialDirectory, DirectoryError, UserRecord};
use super::failure_limit::RecoveryLease;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Domain separator for the cache key, versioned with its derivation.
const DOMAIN: &[u8] = b"ppe.basic.verify-cache.v1";

/// The default ceiling for each of the two maps.
const DEFAULT_MAX_ENTRIES: usize = 10_000;

/// The bytes the two big-endian `u64` field lengths add to the MAC input.
const LENGTH_PREFIX_BYTES: usize = 16; // 2 x 8 bytes

// -----------------------------------------------------------------------------
// Public types
// -----------------------------------------------------------------------------

/// How long answers are reused, and how many are held.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    /// How many accepted credentials are held before new ones stop being
    /// cached.
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,

    /// How many refused credentials are held.
    ///
    /// Its own ceiling rather than a share of `max_entries`, so a flood of
    /// guesses cannot displace the credentials in use.
    #[serde(default = "default_max_entries")]
    pub max_negative_entries: usize,

    /// How long a refusal is remembered. Zero, the default, remembers none.
    #[serde(default)]
    pub negative_ttl_secs: u64,

    /// How long an accepted credential is reused.
    ///
    /// **This interval is the revocation window.**
    pub ttl_secs: u64,
}

impl CacheConfig {
    /// Reject settings that cannot mean what they say.
    ///
    /// # Errors
    ///
    /// A zero positive TTL or capacity, which caches nothing. Omitting the
    /// `cache:` block is how caching is turned off.
    pub fn validate(&self) -> Result<(), String> {
        if self.ttl_secs == 0 || self.max_entries == 0 {
            return Err(
                "`cache.ttl_secs` and `cache.max_entries` must be greater than zero. Remove \
                 the `cache:` block to turn caching off"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

/// A directory whose answers are reused for a while.
#[derive(Debug)]
pub struct CachingDirectory {
    config: CacheConfig,
    hits: RwLock<Shelf>,
    in_flight: Mutex<HashMap<[u8; 32], InFlight>>,
    inner: Arc<dyn CredentialDirectory>,
    key: MacKey,
    misses: RwLock<Shelf>,
    started: Instant,
}

impl CachingDirectory {
    /// Put `config` in front of `inner`.
    ///
    /// # Errors
    ///
    /// Whatever [`CacheConfig::validate`] rejects, or a crypto backend that
    /// cannot produce the key secret.
    pub fn new(inner: Arc<dyn CredentialDirectory>, config: CacheConfig) -> Result<Self, String> {
        config.validate()?;
        let mut secret = Zeroizing::new([0_u8; 32]);
        random_bytes(secret.as_mut())
            .map_err(|e| format!("could not draw the cache-key secret: {e}"))?;
        Ok(Self {
            config,
            hits: RwLock::new(Shelf::default()),
            in_flight: Mutex::new(HashMap::new()),
            inner,
            key: MacKey(secret),
            misses: RwLock::new(Shelf::default()),
            started: Instant::now(),
        })
    }

    /// Whether no accepted credential is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The cache key for a credential: a keyed MAC, never the credential.
    fn key_of(&self, credential: &BasicCredential) -> Result<[u8; 32], DirectoryError> {
        credential.password().verify_with(|password| {
            let user_id = credential.user_id().as_bytes();
            let mut input = Zeroizing::new(Vec::with_capacity(
                DOMAIN
                    .len()
                    .saturating_add(LENGTH_PREFIX_BYTES)
                    .saturating_add(user_id.len())
                    .saturating_add(password.len()),
            ));
            input.extend_from_slice(DOMAIN);
            for field in [user_id, password] {
                let length = u64::try_from(field.len()).unwrap_or(u64::MAX);
                input.extend_from_slice(&length.to_be_bytes());
                input.extend_from_slice(field);
            }
            hmac_sha256(self.key.0.as_ref(), &input).map_err(|error| {
                tracing::error!(alarm = "policy_crypto_failure", op = "basic_verify_cache", %error);
                DirectoryError::Unavailable("the cache key could not be derived".to_owned())
            })
        })
    }

    /// How many accepted credentials are held.
    pub fn len(&self) -> usize {
        self.hits.read().map_or(0, |shelf| shelf.entries.len())
    }

    /// How many refused credentials are held.
    pub fn negative_len(&self) -> usize {
        self.misses.read().map_or(0, |shelf| shelf.entries.len())
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

#[async_trait::async_trait]
impl CredentialDirectory for CachingDirectory {
    async fn lookup(
        &self,
        credential: &BasicCredential,
        services: &dyn HostServices,
    ) -> Result<Option<UserRecord>, DirectoryError> {
        let key = self.key_of(credential)?;

        if let Some(entry) = get(&self.hits, &key, || self.now_ms()) {
            return Ok(entry.record);
        }
        if self.config.negative_ttl_secs > 0
            && let Some(entry) = get(&self.misses, &key, || self.now_ms())
        {
            return Ok(entry.record);
        }

        let pending = Pending::begin(&self.in_flight, key);

        // A failure is returned without being remembered: a blip must not
        // become an outage lasting the TTL.
        let answer = self.inner.lookup(credential, services).await?;
        // Read again after the service answered: an entry timed from before
        // a lookup slower than its TTL would be stored already expired.
        let stored_at = self.now_ms();

        let Some(record) = &answer else {
            pending.record_refusal();
            if self.config.negative_ttl_secs > 0 {
                put(
                    &self.misses,
                    self.config.max_negative_entries,
                    key,
                    stored_at.saturating_add(self.config.negative_ttl_secs.saturating_mul(1000)),
                    None,
                    stored_at,
                );
            }
            return Ok(answer);
        };

        let ttl_ms = self.config.ttl_secs.saturating_mul(1000);
        let Some(lifetime_ms) = lifetime_within_expiry(ttl_ms, record) else {
            // Already expired: the resolver denies it, and the next request
            // must ask the service again, which may have renewed it.
            return Ok(answer);
        };

        // Held across the store, so a refusal cannot land between the check
        // and the put. A refusal seen since this lookup began is the newer
        // answer; storing the acceptance over it would serve a disabled
        // credential past `ttl_secs`. It is counted here rather than looked up
        // in `misses`, which may never have held it or may have swept it.
        let table = pending.lock();
        if pending.refused_since_began(&table) {
            tracing::debug!("acceptance not cached: a newer refusal was seen");
            return Ok(answer);
        }
        put(
            &self.hits,
            self.config.max_entries,
            key,
            stored_at.saturating_add(lifetime_ms),
            Some(record),
            stored_at,
        );
        drop(table);
        Ok(answer)
    }

    async fn verify(
        &self,
        record: Option<&UserRecord>,
        credential: &BasicCredential,
        services: &dyn HostServices,
    ) -> Result<bool, DirectoryError> {
        self.inner.verify(record, credential, services).await
    }

    async fn verify_holding(
        &self,
        record: Option<&UserRecord>,
        credential: &BasicCredential,
        lease: Option<RecoveryLease>,
        services: &dyn HostServices,
    ) -> Result<bool, DirectoryError> {
        self.inner
            .verify_holding(record, credential, lease, services)
            .await
    }

    fn initialize(&self, ext: &InitExtensions) -> Result<(), String> {
        self.inner.initialize(ext)
    }

    fn kind(&self) -> &'static str {
        self.inner.kind()
    }
}

// -----------------------------------------------------------------------------
// Private types
// -----------------------------------------------------------------------------

/// The per-process MAC key, which never leaves the process and never prints.
struct MacKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for MacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MacKey(<elided>)")
    }
}

/// The lookups for one key still waiting on the directory.
///
/// Held only while at least one is waiting, so the table is bounded by
/// concurrency rather than by how many credentials were ever refused.
#[derive(Debug, Default)]
struct InFlight {
    /// How many lookups for the key are waiting.
    lookups: usize,
    /// How many refusals for the key have come back since the entry was made.
    refusals: u64,
}

/// One lookup's place in the in-flight table, released on drop so a failed
/// or cancelled lookup does not leave its key behind.
struct Pending<'a> {
    key: [u8; 32],
    /// The key's refusal count when this lookup began.
    refusals_at_start: u64,
    table: &'a Mutex<HashMap<[u8; 32], InFlight>>,
}

impl<'a> Pending<'a> {
    fn begin(table: &'a Mutex<HashMap<[u8; 32], InFlight>>, key: [u8; 32]) -> Self {
        let mut held = lock(table);
        let entry = held.entry(key).or_default();
        entry.lookups = entry.lookups.saturating_add(1);
        let refusals_at_start = entry.refusals;
        drop(held);
        Self {
            key,
            refusals_at_start,
            table,
        }
    }

    fn lock(&self) -> MutexGuard<'a, HashMap<[u8; 32], InFlight>> {
        lock(self.table)
    }

    fn record_refusal(&self) {
        if let Some(entry) = self.lock().get_mut(&self.key) {
            entry.refusals = entry.refusals.saturating_add(1);
        }
    }

    /// Whether a refusal for this key came back after this lookup began.
    fn refused_since_began(&self, table: &HashMap<[u8; 32], InFlight>) -> bool {
        table
            .get(&self.key)
            .is_some_and(|entry| entry.refusals != self.refusals_at_start)
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        let mut held = lock(self.table);
        if let Some(entry) = held.get_mut(&self.key) {
            entry.lookups = entry.lookups.saturating_sub(1);
            if entry.lookups == 0 {
                held.remove(&self.key);
            }
        }
    }
}

/// One map of cached answers.
#[derive(Debug)]
struct Shelf {
    entries: HashMap<[u8; 32], Entry>,
    /// No later than the earliest `expires_at_ms` held, so a full shelf with
    /// nothing expired yet refuses an entry without sweeping every one.
    soonest_expiry_ms: u64,
}

impl Default for Shelf {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            soonest_expiry_ms: u64::MAX,
        }
    }
}

/// One cached answer.
#[derive(Clone, Debug)]
struct Entry {
    /// Milliseconds since the cache was built, after which this is stale.
    expires_at_ms: u64,
    /// `None` for a credential the directory refused.
    record: Option<UserRecord>,
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

fn default_max_entries() -> usize {
    DEFAULT_MAX_ENTRIES
}

/// How long an accepted `record` may be reused: `ttl_ms`, cut short by the
/// record's own expiry. `None` when that expiry has already passed.
///
/// Reusing an answer past its expiry would deny a correct password as
/// expired, and charge the failure limiter for it, until the TTL ran out, even
/// after the service had renewed the credential.
fn lifetime_within_expiry(ttl_ms: u64, record: &UserRecord) -> Option<u64> {
    let Some(expires_at) = record.expires_at else {
        return Some(ttl_ms);
    };
    let remaining_ms = expires_at
        .signed_duration_since(Utc::now())
        .num_milliseconds();
    u64::try_from(remaining_ms)
        .ok()
        .filter(|&ms| ms > 0)
        .map(|ms| ms.min(ttl_ms))
}

/// A live entry for `key`, if there is one.
///
/// Expired entries are left for `put` to clear, so a read never takes the
/// write lock. The record's own expiry is checked against the wall clock as
/// well as the monotonic deadline: a forward clock step can pass it first,
/// and the next request must then ask the service again. `now_ms` is read
/// only once the guard is held, so a wait for the lock cannot serve an entry
/// past its deadline.
fn get(map: &RwLock<Shelf>, key: &[u8; 32], now_ms: impl Fn() -> u64) -> Option<Entry> {
    let guard = map.read().ok()?;
    let now = now_ms();
    let entry = guard.entries.get(key)?;
    let record_live = entry
        .record
        .as_ref()
        .and_then(|record| record.expires_at)
        .is_none_or(|expires_at| expires_at > Utc::now());
    (entry.expires_at_ms > now && record_live).then(|| entry.clone())
}

/// Store `record` until `expires_at_ms`, unless the map is full of live
/// entries.
fn put(
    map: &RwLock<Shelf>,
    capacity: usize,
    key: [u8; 32],
    expires_at_ms: u64,
    record: Option<&UserRecord>,
    now: u64,
) {
    let Ok(mut guard) = map.write() else {
        return;
    };
    let shelf = &mut *guard;
    if shelf.entries.len() >= capacity && !shelf.entries.contains_key(&key) {
        if now < shelf.soonest_expiry_ms {
            return;
        }
        shelf.entries.retain(|_, held| held.expires_at_ms > now);
        shelf.soonest_expiry_ms = shelf
            .entries
            .values()
            .map(|held| held.expires_at_ms)
            .min()
            .unwrap_or(u64::MAX);
        if shelf.entries.len() >= capacity {
            // Uncached rather than evicting an entry in use, so a flood
            // cannot displace real traffic.
            return;
        }
    }
    shelf.soonest_expiry_ms = shelf.soonest_expiry_ms.min(expires_at_ms);
    shelf.entries.insert(
        key,
        Entry {
            expires_at_ms,
            record: record.cloned(),
        },
    );
}

/// The in-flight table. Its entries are plain counters left consistent by
/// every critical section, so a poisoned lock is still safe to use.
fn lock(table: &Mutex<HashMap<[u8; 32], InFlight>>) -> MutexGuard<'_, HashMap<[u8; 32], InFlight>> {
    table.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Mutex, RwLock};

    use chrono::{TimeDelta, Utc};

    use super::{Entry, Pending, Shelf, get, put};
    use crate::plugins::identity_basic::directory::{StoredVerifier, UserRecord};

    #[test]
    fn a_read_refuses_a_record_the_wall_clock_has_passed() {
        let expired = UserRecord::new(
            HashMap::new(),
            StoredVerifier::Delegated { valid: true },
            Some(Utc::now() - TimeDelta::seconds(1)),
        );
        let shelf = RwLock::new(Shelf::default());
        put(&shelf, 4, [1; 32], 60_000, Some(&expired), 0);

        assert!(
            get(&shelf, &[1; 32], || 10).is_none(),
            "a record past its own expiry must miss while its monotonic deadline is ahead"
        );
    }

    #[test]
    fn a_read_takes_its_clock_after_the_guard() {
        let shelf = RwLock::new(Shelf::default());
        put(&shelf, 4, [1; 32], 100, None, 0);

        assert!(
            get(&shelf, &[1; 32], || 99).is_some(),
            "an entry before its deadline is live"
        );
        assert!(
            get(&shelf, &[1; 32], || 100).is_none(),
            "the deadline is judged on the clock read under the guard"
        );
    }

    #[test]
    fn only_a_refusal_seen_since_the_lookup_began_counts() {
        let table = Mutex::new(HashMap::new());
        let earlier = Pending::begin(&table, [1; 32]);
        earlier.record_refusal();
        let later = Pending::begin(&table, [1; 32]);
        let other = Pending::begin(&table, [2; 32]);
        let held = {
            let guard = later.lock();
            (
                earlier.refused_since_began(&guard),
                later.refused_since_began(&guard),
                other.refused_since_began(&guard),
            )
        };

        assert_eq!(
            held,
            (true, false, false),
            "a refusal after the start counts, one before it does not, and another key's \
             refusal never counts"
        );
    }

    #[test]
    fn the_in_flight_table_empties_once_every_lookup_ends() {
        let table = Mutex::new(HashMap::new());
        let first = Pending::begin(&table, [1; 32]);
        let second = Pending::begin(&table, [1; 32]);
        first.record_refusal();
        drop(first);

        assert!(
            second.refused_since_began(&second.lock()),
            "the refusal outlives the lookup that saw it while another is waiting"
        );

        drop(second);
        assert!(
            table.lock().is_ok_and(|held| held.is_empty()),
            "no key is held once nothing is waiting"
        );
    }

    #[test]
    fn a_full_shelf_sweeps_only_once_an_entry_can_have_expired() {
        let shelf = RwLock::new(Shelf::default());
        put(&shelf, 2, [1; 32], 100, None, 0);
        put(&shelf, 2, [2; 32], 200, None, 0);

        put(&shelf, 2, [3; 32], 300, None, 50);
        assert!(
            shelf
                .read()
                .is_ok_and(|guard| !guard.entries.contains_key(&[3; 32])),
            "a full shelf with nothing expired refuses the newcomer"
        );

        put(&shelf, 2, [3; 32], 300, None, 150);
        let held = shelf.read().map(|guard| {
            (
                guard.entries.contains_key(&[1; 32]),
                guard
                    .entries
                    .get(&[3; 32])
                    .map(|entry: &Entry| entry.expires_at_ms),
                guard.soonest_expiry_ms,
            )
        });
        assert!(
            matches!(held, Ok((false, Some(300), 200))),
            "the sweep drops the expired entry, admits the newcomer and records the next \
             expiry, got {held:?}"
        );
    }
}
