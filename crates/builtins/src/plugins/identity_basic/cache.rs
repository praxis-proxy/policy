// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Reuse of a delegating directory's answers.
//
// The shape is the api-key cache's: positives and negatives on separate shelves
// with separate ceilings, failures never cached, and a full shelf refusing a new
// entry rather than evicting a live one. Both use `crate::shelf`. The rest is
// separate because that cache is written against `KeyDirectory`.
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
use crate::shelf::{Digest, Shelf, live_answer};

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
    hits: RwLock<Shelf<UserRecord>>,
    in_flight: Mutex<HashMap<Digest, InFlight>>,
    inner: Arc<dyn CredentialDirectory>,
    key: MacKey,
    misses: RwLock<Shelf<()>>,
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
            hits: RwLock::new(Shelf::new()),
            in_flight: Mutex::new(HashMap::new()),
            inner,
            key: MacKey(secret),
            misses: RwLock::new(Shelf::new()),
            started: Instant::now(),
        })
    }

    /// Whether no accepted credential is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The cache key for a credential: a keyed MAC, never the credential.
    fn key_of(&self, credential: &BasicCredential) -> Result<Digest, DirectoryError> {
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

        if let Some(record) = live_answer(&self.hits, &key, || self.now_ms())
            && !is_past_expiry(&record)
        {
            return Ok(Some(record));
        }
        let negative_ttl_ms = self.config.negative_ttl_secs.saturating_mul(1000);
        if negative_ttl_ms > 0 && live_answer(&self.misses, &key, || self.now_ms()).is_some() {
            return Ok(None);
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
            if negative_ttl_ms > 0
                && let Ok(mut misses) = self.misses.write()
            {
                misses.put(
                    self.config.max_negative_entries,
                    key,
                    (),
                    negative_ttl_ms,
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
        if let Ok(mut hits) = self.hits.write() {
            hits.put(
                self.config.max_entries,
                key,
                record.clone(),
                lifetime_ms,
                stored_at,
            );
        }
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
    key: Digest,
    /// The key's refusal count when this lookup began.
    refusals_at_start: u64,
    table: &'a Mutex<HashMap<Digest, InFlight>>,
}

impl<'a> Pending<'a> {
    fn begin(table: &'a Mutex<HashMap<Digest, InFlight>>, key: Digest) -> Self {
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

    fn lock(&self) -> MutexGuard<'a, HashMap<Digest, InFlight>> {
        lock(self.table)
    }

    fn record_refusal(&self) {
        if let Some(entry) = self.lock().get_mut(&self.key) {
            entry.refusals = entry.refusals.saturating_add(1);
        }
    }

    /// Whether a refusal for this key came back after this lookup began.
    fn refused_since_began(&self, table: &HashMap<Digest, InFlight>) -> bool {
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

/// Whether the wall clock has passed the record's own expiry.
///
/// Checked as well as the entry's deadline, which is on the monotonic clock: a
/// forward clock step can pass this one first, and the next request must then
/// ask the service again.
fn is_past_expiry(record: &UserRecord) -> bool {
    record
        .expires_at
        .is_some_and(|expires_at| expires_at <= Utc::now())
}

/// The in-flight table. Its entries are plain counters left consistent by
/// every critical section, so a poisoned lock is still safe to use.
fn lock(table: &Mutex<HashMap<Digest, InFlight>>) -> MutexGuard<'_, HashMap<Digest, InFlight>> {
    table.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use chrono::{TimeDelta, Utc};

    use praxis_policy_core::http_testing::{FakeTransport, granting};

    use super::{CacheConfig, CachingDirectory, CredentialDirectory as _, Pending, is_past_expiry};
    use crate::plugins::identity_basic::credential::decode_basic;
    use crate::plugins::identity_basic::directory::{StoredVerifier, UserRecord};
    use crate::plugins::identity_basic::http_directory::HttpUserDirectory;

    #[test]
    fn a_record_the_wall_clock_has_passed_is_past_its_expiry() {
        let expiring = |expires_at| {
            UserRecord::new(
                HashMap::new(),
                StoredVerifier::Delegated { valid: true },
                expires_at,
            )
        };
        let passed = Some(Utc::now() - TimeDelta::seconds(1));
        let ahead = Some(Utc::now() + TimeDelta::seconds(60));

        assert!(
            is_past_expiry(&expiring(passed)),
            "an expiry behind the clock has passed"
        );
        assert!(
            !is_past_expiry(&expiring(ahead)) && !is_past_expiry(&expiring(None)),
            "one ahead of it, or none at all, has not"
        );
    }

    /// The deadline is cut to the record's expiry when it is stored, so only a
    /// clock that jumped forward leaves a passed record on the shelf.
    #[tokio::test]
    async fn a_cached_record_the_wall_clock_has_passed_is_asked_for_again() {
        let transport =
            Arc::new(FakeTransport::new().json("verify.example", 200, r#"{"valid": true}"#));
        let services = granting(Arc::clone(&transport));
        let backend = serde_json::from_value(serde_json::json!({
            "url": "https://verify.example/check"
        }))
        .unwrap();
        let cache = CachingDirectory::new(
            Arc::new(HttpUserDirectory::new(backend).unwrap()),
            serde_json::from_value::<CacheConfig>(serde_json::json!({ "ttl_secs": 60 })).unwrap(),
        )
        .unwrap();
        // "alice:pw"
        let alice = decode_basic("YWxpY2U6cHc=".to_owned(), 64, 64)
            .ok()
            .unwrap();
        let passed = UserRecord::new(
            HashMap::new(),
            StoredVerifier::Delegated { valid: true },
            Some(Utc::now() - TimeDelta::seconds(1)),
        );
        let key = cache.key_of(&alice).unwrap();
        cache
            .hits
            .write()
            .unwrap()
            .put(10, key, passed, 60_000, cache.now_ms());

        let answer = cache.lookup(&alice, &services).await.unwrap().unwrap();

        assert_eq!(transport.call_count(), 1, "the service was asked again");
        assert_eq!(answer.expires_at, None, "and its answer was used");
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
}
