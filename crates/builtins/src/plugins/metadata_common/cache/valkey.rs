// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeZone as _, Utc};
use praxis_policy_core::extensions::{AcquiredFacts, MetadataCacheDisposition, MetadataOutcome};
use redis::{AsyncCommands as _, Script};
use serde::{Deserialize, Serialize};

use super::config::{CacheConfig, CacheStoreConfig};
use super::key::CacheKey;
use super::store::{CacheLookup, Departure, MetadataCacheStore, RefreshCandidate};
use crate::plugins::metadata_common::response::ParsedResponse;
use crate::plugins::metadata_common::{Fetched, ResponseCounts};
use crate::session::valkey::BuildError;
use crate::session::valkey::connection::Valkey;

const INDEX_LUA: &str = "
local function clean(now)
  local expired = redis.call('ZRANGEBYSCORE', KEYS[3], '-inf', now, 'LIMIT', 0, 256)
  for _, entry in ipairs(expired) do
    local size = tonumber(redis.call('HGET', KEYS[4], entry) or '0')
    redis.call('DEL', entry)
    redis.call('HDEL', KEYS[4], entry)
    redis.call('HDEL', KEYS[6], entry)
    redis.call('HDEL', KEYS[8], entry)
    redis.call('ZREM', KEYS[2], entry)
    redis.call('ZREM', KEYS[3], entry)
    if size > 0 then redis.call('DECRBY', KEYS[5], size) end
  end
end
local time = redis.call('TIME')
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
clean(now)
local value = redis.call('GET', KEYS[1])
if not value then return {false, false, false, false} end
local refusal_epoch = redis.call('HGET', KEYS[6], KEYS[1])
local current_epoch = redis.call('GET', KEYS[7])
local kept = redis.call('HGET', KEYS[8], KEYS[1])
if not kept or not refusal_epoch or not current_epoch or refusal_epoch ~= current_epoch then
  local size = tonumber(redis.call('HGET', KEYS[4], KEYS[1]) or '0')
  redis.call('DEL', KEYS[1])
  redis.call('HDEL', KEYS[4], KEYS[1])
  redis.call('HDEL', KEYS[6], KEYS[1])
  redis.call('HDEL', KEYS[8], KEYS[1])
  redis.call('ZREM', KEYS[2], KEYS[1])
  redis.call('ZREM', KEYS[3], KEYS[1])
  if size > 0 then redis.call('DECRBY', KEYS[5], size) end
  return {false, false, false, false}
end
redis.call('ZADD', KEYS[2], now, KEYS[1])
return {value, refusal_epoch, kept, now}
";

const INSERT_LUA: &str = "
local function clean(now)
  local expired = redis.call('ZRANGEBYSCORE', KEYS[3], '-inf', now, 'LIMIT', 0, 256)
  for _, entry in ipairs(expired) do
    local size = tonumber(redis.call('HGET', KEYS[4], entry) or '0')
    redis.call('DEL', entry)
    redis.call('HDEL', KEYS[4], entry)
    redis.call('HDEL', KEYS[6], entry)
    redis.call('HDEL', KEYS[8], entry)
    redis.call('ZREM', KEYS[2], entry)
    redis.call('ZREM', KEYS[3], entry)
    if size > 0 then redis.call('DECRBY', KEYS[5], size) end
  end
end
local function remove(entry)
  local size = tonumber(redis.call('HGET', KEYS[4], entry) or '0')
  redis.call('DEL', entry)
  redis.call('HDEL', KEYS[4], entry)
  redis.call('HDEL', KEYS[6], entry)
  redis.call('HDEL', KEYS[8], entry)
  redis.call('ZREM', KEYS[2], entry)
  redis.call('ZREM', KEYS[3], entry)
  if size > 0 then redis.call('DECRBY', KEYS[5], size) end
end
local time = redis.call('TIME')
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
clean(now)
if redis.call('GET', KEYS[7]) ~= ARGV[7] then return 0 end
remove(KEYS[1])
local payload_size = tonumber(ARGV[3])
if payload_size > tonumber(ARGV[5]) or payload_size + 256 > tonumber(ARGV[6]) then
  return -1
end
if tonumber(ARGV[2]) <= 0 then return 0 end
local size = payload_size + 256
redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
redis.call('HSET', KEYS[4], KEYS[1], size)
redis.call('HSET', KEYS[6], KEYS[1], ARGV[7])
redis.call('HSET', KEYS[8], KEYS[1], now)
redis.call('ZADD', KEYS[2], now, KEYS[1])
redis.call('ZADD', KEYS[3], now + tonumber(ARGV[2]), KEYS[1])
redis.call('INCRBY', KEYS[5], size)
while redis.call('ZCARD', KEYS[2]) > tonumber(ARGV[4])
  or tonumber(redis.call('GET', KEYS[5]) or '0') > tonumber(ARGV[6]) do
  local oldest = redis.call('ZRANGE', KEYS[2], 0, 0)
  if #oldest == 0 then break end
  remove(oldest[1])
end
if redis.call('EXISTS', KEYS[1]) == 1 then return 1 end
return 0
";

const REVALIDATE_LUA: &str = "
local function clean(now)
  local expired = redis.call('ZRANGEBYSCORE', KEYS[3], '-inf', now, 'LIMIT', 0, 256)
  for _, entry in ipairs(expired) do
    local size = tonumber(redis.call('HGET', KEYS[4], entry) or '0')
    redis.call('DEL', entry)
    redis.call('HDEL', KEYS[4], entry)
    redis.call('HDEL', KEYS[6], entry)
    redis.call('HDEL', KEYS[8], entry)
    redis.call('ZREM', KEYS[2], entry)
    redis.call('ZREM', KEYS[3], entry)
    if size > 0 then redis.call('DECRBY', KEYS[5], size) end
  end
end
local function remove(entry)
  local size = tonumber(redis.call('HGET', KEYS[4], entry) or '0')
  redis.call('DEL', entry)
  redis.call('HDEL', KEYS[4], entry)
  redis.call('HDEL', KEYS[6], entry)
  redis.call('HDEL', KEYS[8], entry)
  redis.call('ZREM', KEYS[2], entry)
  redis.call('ZREM', KEYS[3], entry)
  if size > 0 then redis.call('DECRBY', KEYS[5], size) end
end
local time = redis.call('TIME')
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
clean(now)
if redis.call('GET', KEYS[7]) ~= ARGV[8]
  or redis.call('HGET', KEYS[6], KEYS[1]) ~= ARGV[8]
  or redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
remove(KEYS[1])
local payload_size = tonumber(ARGV[4])
if payload_size > tonumber(ARGV[6]) or payload_size + 256 > tonumber(ARGV[7]) then
  return -1
end
if tonumber(ARGV[3]) <= 0 then return 0 end
local size = payload_size + 256
redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
redis.call('HSET', KEYS[4], KEYS[1], size)
redis.call('HSET', KEYS[6], KEYS[1], ARGV[8])
redis.call('HSET', KEYS[8], KEYS[1], now)
redis.call('ZADD', KEYS[2], now, KEYS[1])
redis.call('ZADD', KEYS[3], now + tonumber(ARGV[3]), KEYS[1])
redis.call('INCRBY', KEYS[5], size)
while redis.call('ZCARD', KEYS[2]) > tonumber(ARGV[5])
  or tonumber(redis.call('GET', KEYS[5]) or '0') > tonumber(ARGV[7]) do
  local oldest = redis.call('ZRANGE', KEYS[2], 0, 0)
  if #oldest == 0 then break end
  remove(oldest[1])
end
if redis.call('EXISTS', KEYS[1]) == 1 then return 1 end
return 0
";

/// Index bytes counted against `max_bytes` for each record, as the scripts do.
const RECORD_OVERHEAD: usize = 256;

const REMOVE_LUA: &str = "
local size = tonumber(redis.call('HGET', KEYS[4], KEYS[1]) or '0')
redis.call('DEL', KEYS[1])
redis.call('HDEL', KEYS[4], KEYS[1])
redis.call('HDEL', KEYS[6], KEYS[1])
redis.call('HDEL', KEYS[8], KEYS[1])
redis.call('ZREM', KEYS[2], KEYS[1])
redis.call('ZREM', KEYS[3], KEYS[1])
if size > 0 then redis.call('DECRBY', KEYS[5], size) end
return 1
";

const EPOCH_LUA: &str = "
local epoch = redis.call('GET', KEYS[1])
if not epoch then
  redis.call('SET', KEYS[1], ARGV[1], 'NX')
  epoch = redis.call('GET', KEYS[1])
end
return epoch
";

pub(super) struct ValkeyMetadataStore {
    valkey: Valkey,
    scripts: Scripts,
    max_bytes: usize,
    max_entries: usize,
    max_entry_bytes: usize,
    ttl: Duration,
    max_stale: Duration,
    respect_cache_control: bool,
}

/// A live shared record, with times read from the Valkey server clock so that
/// replica clock skew cannot stretch or cut freshness.
struct SharedRecord {
    value: Vec<u8>,
    refusal_epoch: u128,
    kept_millis: i64,
    now_millis: i64,
}

impl SharedRecord {
    fn age(&self) -> Duration {
        Duration::from_millis(
            u64::try_from(self.now_millis.saturating_sub(self.kept_millis)).unwrap_or(0),
        )
    }
}

struct Scripts {
    lookup: Script,
    insert: Script,
    revalidate: Script,
    remove: Script,
    epoch: Script,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredEntry {
    accepted_status: u16,
    counts: ResponseCounts,
    etag: Option<String>,
    facts: AcquiredFacts,
    generation: Option<u64>,
    max_age_millis: Option<u64>,
    stale_millis: u64,
    ttl_millis: u64,
}

#[derive(Serialize)]
struct StoredEntryRef<'a> {
    accepted_status: u16,
    counts: ResponseCounts,
    etag: Option<&'a str>,
    facts: &'a AcquiredFacts,
    generation: Option<u64>,
    max_age_millis: Option<u64>,
    stale_millis: u64,
    ttl_millis: u64,
}

impl ValkeyMetadataStore {
    pub(super) fn new(config: &CacheConfig, namespace: &str) -> Result<Self, String> {
        let store = config
            .store
            .as_ref()
            .ok_or_else(|| "missing `cache.store` configuration".to_owned())?;
        let CacheStoreConfig::Valkey(store) = store;
        let valkey_config = store.valkey_config()?;
        let prefix = store.key_prefix();
        let valkey = Valkey::new(&valkey_config, format!("{prefix}:{namespace}:")).map_err(
            |error: BuildError| format!("invalid metadata cache Valkey config: {error}"),
        )?;
        Ok(Self {
            valkey,
            scripts: Scripts {
                lookup: Script::new(INDEX_LUA),
                insert: Script::new(INSERT_LUA),
                revalidate: Script::new(REVALIDATE_LUA),
                remove: Script::new(REMOVE_LUA),
                epoch: Script::new(EPOCH_LUA),
            },
            max_bytes: config.max_bytes,
            max_entries: config.max_entries,
            max_entry_bytes: config.max_entry_bytes.min(config.max_bytes),
            ttl: Duration::from_secs(config.ttl_seconds()),
            max_stale: Duration::from_secs(config.max_stale_seconds),
            respect_cache_control: config.respect_cache_control,
        })
    }

    fn keys(&self, key: &CacheKey) -> [String; 8] {
        [
            self.valkey.key(&format!("entry:{}", key.hex())),
            self.valkey.key("metadata-index:lru"),
            self.valkey.key("metadata-index:expiry"),
            self.valkey.key("metadata-index:sizes"),
            self.valkey.key("metadata-index:bytes"),
            self.valkey.key("metadata-index:refusal-epochs"),
            self.valkey.key("metadata-index:refusal-epoch"),
            self.valkey.key("metadata-index:kept"),
        ]
    }

    fn refusal_epoch_key(&self) -> String {
        self.valkey.key("metadata-index:refusal-epoch")
    }

    async fn lookup_value(&self, key: &CacheKey) -> Result<Option<SharedRecord>, String> {
        let keys = self.keys(key);
        let mut conn = self.valkey.conn().await?;
        let mut invocation = self.scripts.lookup.key(&keys[0]);
        for key in &keys[1..] {
            invocation.key(key);
        }
        let reply: (Option<Vec<u8>>, Option<String>, Option<String>, Option<i64>) = self
            .valkey
            .timed("metadata cache lookup", invocation.invoke_async(&mut conn))
            .await?;
        match reply {
            (Some(value), Some(epoch), Some(kept), Some(now_millis)) => Ok(Some(SharedRecord {
                value,
                refusal_epoch: epoch
                    .parse()
                    .map_err(|_error| "metadata cache refusal epoch is invalid".to_owned())?,
                kept_millis: kept
                    .parse()
                    .map_err(|_error| "metadata cache kept time is invalid".to_owned())?,
                now_millis,
            })),
            (None, None, None, None) => Ok(None),
            _ => Err("metadata cache lookup returned an invalid record".to_owned()),
        }
    }

    async fn insert_value(
        &self,
        key: &CacheKey,
        value: &[u8],
        retention: Duration,
        refusal_epoch: u128,
    ) -> Result<bool, String> {
        let keys = self.keys(key);
        let retention_ms = millis(retention)?;
        let size = i64::try_from(value.len())
            .map_err(|_error| "metadata cache entry exceeds Valkey's integer range".to_owned())?;
        let mut conn = self.valkey.conn().await?;
        let mut invocation = self.scripts.insert.key(&keys[0]);
        for key in &keys[1..] {
            invocation.key(key);
        }
        invocation
            .arg(
                std::str::from_utf8(value).map_err(|_error| {
                    "metadata cache entry did not serialize as UTF-8".to_owned()
                })?,
            )
            .arg(retention_ms)
            .arg(size)
            .arg(self.max_entries)
            .arg(self.max_entry_bytes)
            .arg(self.max_bytes)
            .arg(refusal_epoch.to_string());
        let result: i64 = self
            .valkey
            .timed("metadata cache insert", invocation.invoke_async(&mut conn))
            .await?;
        match result {
            1 => Ok(true),
            0 => Ok(false),
            -1 => Err("serialized metadata cache entry exceeds its configured bound".to_owned()),
            _ => Err("metadata cache insert returned an invalid result".to_owned()),
        }
    }

    async fn remove_value(&self, key: &CacheKey) -> Result<(), String> {
        let keys = self.keys(key);
        let mut conn = self.valkey.conn().await?;
        let mut invocation = self.scripts.remove.key(&keys[0]);
        for key in &keys[1..] {
            invocation.key(key);
        }
        let _: i64 = self
            .valkey
            .timed("metadata cache removal", invocation.invoke_async(&mut conn))
            .await?;
        Ok(())
    }

    async fn advance_refusal_epoch(&self) -> Result<(), String> {
        if retry_epoch_or_clear(
            || async {
                let key = self.refusal_epoch_key();
                let mut conn = self.valkey.conn().await?;
                let next_epoch = new_epoch()?;
                let _: () = self
                    .valkey
                    .timed("metadata cache refusal", conn.set(&key, next_epoch))
                    .await?;
                Ok(())
            },
            || async {
                // A missing namespace epoch makes old entries unreadable and
                // rejects old fills; the next departure creates a new epoch.
                let key = self.refusal_epoch_key();
                let mut conn = self.valkey.conn().await?;
                let _: i64 = self
                    .valkey
                    .timed("metadata cache refusal fence", conn.del(&key))
                    .await?;
                Ok(())
            },
        )
        .await?
        {
            tracing::warn!(
                target: "praxis_policy::metadata_callout",
                "metadata cache refusal epoch could not be advanced; cleared its shared fence"
            );
        }
        Ok(())
    }

    fn encode(
        &self,
        response: &Fetched,
        generation: Option<u64>,
    ) -> Result<(Vec<u8>, Duration), String> {
        let ttl = if self.respect_cache_control {
            response
                .max_age
                .map_or(self.ttl, |max_age| self.ttl.min(max_age))
        } else {
            self.ttl
        };
        let facts = &response.response.facts;
        if facts.outcome() != MetadataOutcome::Success {
            return Err("metadata cache accepts successful records only".to_owned());
        }
        facts
            .validate()
            .map_err(|_error| "metadata cache entry is not a valid record".to_owned())?;
        let entry = StoredEntryRef {
            accepted_status: response.accepted_status.as_u16(),
            counts: response.response.counts,
            etag: response.etag.as_deref(),
            facts,
            generation,
            max_age_millis: response
                .max_age
                .map(|duration| millis(duration).unwrap_or(u64::MAX)),
            stale_millis: millis(self.max_stale)?,
            ttl_millis: millis(ttl)?,
        };
        let value = serde_json::to_vec(&entry)
            .map_err(|_error| "metadata cache entry could not be serialized".to_owned())?;
        let retain_for = ttl.saturating_add(if response.etag.is_some() {
            self.max_stale.max(Duration::from_secs(86_400))
        } else {
            self.max_stale
        });
        Ok((value, retain_for))
    }

    fn decode(key: &CacheKey, record: SharedRecord) -> Result<CacheLookup, String> {
        let entry: StoredEntry = serde_json::from_slice(&record.value)
            .map_err(|_error| "metadata cache entry is corrupt".to_owned())?;
        if entry.facts.outcome() != MetadataOutcome::Success || entry.facts.validate().is_err() {
            return Err("metadata cache entry is not a successful record".to_owned());
        }
        let status = http::StatusCode::from_u16(entry.accepted_status)
            .map_err(|_error| "metadata cache entry has an invalid HTTP status".to_owned())?;
        let kept_wall = Utc
            .timestamp_millis_opt(record.kept_millis)
            .single()
            .ok_or_else(|| "metadata cache entry has an invalid timestamp".to_owned())?;
        let ttl = Duration::from_millis(entry.ttl_millis);
        let stale_for = Duration::from_millis(entry.stale_millis);
        let response = Arc::new(Fetched {
            accepted_status: status,
            response: ParsedResponse {
                counts: entry.counts,
                facts: entry.facts.with_cache(MetadataCacheDisposition::Disabled),
            },
            etag: entry.etag.clone(),
            max_age: entry.max_age_millis.map(Duration::from_millis),
            attempts: 0,
            cache: MetadataCacheDisposition::Disabled,
            breaker_transition: None,
        });
        let age = record.age();
        if age < ttl {
            return Ok(CacheLookup::Fresh(response));
        }
        if age >= ttl.saturating_add(stale_for) && entry.etag.is_none() {
            return Ok(CacheLookup::Miss);
        }
        Ok(CacheLookup::NeedsRefresh(RefreshCandidate::from_shared(
            *key,
            response,
            entry.etag,
            entry.generation,
            kept_wall,
            ttl,
            stale_for,
            record.refusal_epoch,
            Arc::new(record.value),
        )))
    }
}

#[async_trait::async_trait]
impl MetadataCacheStore for ValkeyMetadataStore {
    fn prepare(
        &self,
        response: &Fetched,
        generation: Option<u64>,
    ) -> Result<super::store::PreparedCacheEntry, String> {
        let (value, retention) = self.encode(response, generation)?;
        let entry_bytes = value.len();
        let retained_bytes = entry_bytes.saturating_add(RECORD_OVERHEAD);
        Ok(super::store::PreparedCacheEntry {
            entry_bytes,
            retained_bytes,
            valkey_record: Some((value, retention)),
        })
    }

    #[cfg(all(test, feature = "crypto-rustcrypto"))]
    fn get(&self, _key: &CacheKey) -> Option<Arc<Fetched>> {
        None
    }

    async fn lookup(&self, key: &CacheKey) -> Result<CacheLookup, String> {
        match self.lookup_value(key).await? {
            Some(record) => {
                match Self::decode(key, record) {
                    Ok(lookup) => Ok(lookup),
                    Err(error) => {
                        tracing::warn!(
                            target: "praxis_policy::metadata_callout",
                            error = %error,
                            "discarding a corrupt shared metadata cache entry"
                        );
                        self.remove_value(key).await?;
                        Err("corrupt shared record was removed; bypassing cache for this evaluation".to_owned())
                    },
                }
            },
            None => Ok(CacheLookup::Miss),
        }
    }

    async fn depart(&self, generation: Option<u64>) -> Result<Departure, String> {
        let key = self.refusal_epoch_key();
        let mut conn = self.valkey.conn().await?;
        let initial_epoch = new_epoch()?;
        let mut invocation = self.scripts.epoch.key(&key);
        invocation.arg(initial_epoch);
        let refusal_epoch: String = self
            .valkey
            .timed(
                "metadata cache departure",
                invocation.invoke_async(&mut conn),
            )
            .await?;
        let refusal_epoch = refusal_epoch
            .parse()
            .map_err(|_error| "metadata cache refusal epoch is invalid".to_owned())?;
        Ok(Departure::shared(generation, refusal_epoch))
    }

    async fn insert(
        &self,
        key: CacheKey,
        _response: Arc<Fetched>,
        departure: Departure,
        prepared: super::store::PreparedCacheEntry,
    ) -> Result<(), String> {
        let (value, retain_for) = prepared
            .valkey_record
            .ok_or_else(|| "shared cache entry was not prepared for Valkey".to_owned())?;
        let refusal_epoch = departure
            .shared_epoch()
            .ok_or_else(|| "shared metadata departure has no refusal epoch".to_owned())?;
        let _ = self
            .insert_value(&key, &value, retain_for, refusal_epoch)
            .await?;
        Ok(())
    }

    async fn revalidate(
        &self,
        key: CacheKey,
        candidate: &RefreshCandidate,
        max_age: Option<Duration>,
    ) -> Result<bool, String> {
        if candidate.shared_key() != Some(key) {
            return Ok(false);
        }
        let Some(expected) = candidate.shared_value() else {
            return Ok(false);
        };
        let mut response = Fetched::clone(&candidate.response());
        response.max_age = max_age.or(response.max_age);
        response.etag = candidate.etag().map(str::to_owned);
        let (value, retention) = self.encode(&response, candidate.generation())?;
        // A new validator or max-age can grow a record that fit when kept;
        // without this an overgrown record would evict the whole namespace.
        if value.len() > self.max_entry_bytes
            || value.len().saturating_add(RECORD_OVERHEAD) > self.max_bytes
        {
            return Err("serialized metadata cache entry exceeds its configured bound".to_owned());
        }
        let keys = self.keys(&key);
        let size = i64::try_from(value.len())
            .map_err(|_error| "metadata cache entry exceeds Valkey's integer range".to_owned())?;
        let mut conn = self.valkey.conn().await?;
        let mut invocation = self.scripts.revalidate.key(&keys[0]);
        for key in &keys[1..] {
            invocation.key(key);
        }
        invocation
            .arg(
                std::str::from_utf8(expected)
                    .map_err(|_error| "cached metadata record was not UTF-8".to_owned())?,
            )
            .arg(
                std::str::from_utf8(&value).map_err(|_error| {
                    "metadata cache entry did not serialize as UTF-8".to_owned()
                })?,
            )
            .arg(millis(retention)?)
            .arg(size)
            .arg(self.max_entries)
            .arg(self.max_entry_bytes)
            .arg(self.max_bytes)
            .arg(
                candidate
                    .shared_epoch()
                    .ok_or_else(|| "shared metadata candidate has no refusal epoch".to_owned())?
                    .to_string(),
            );
        let result: i64 = self
            .valkey
            .timed(
                "metadata cache revalidation",
                invocation.invoke_async(&mut conn),
            )
            .await?;
        match result {
            1 => Ok(true),
            0 => Ok(false),
            -1 => Err("serialized metadata cache entry exceeds its configured bound".to_owned()),
            _ => Err("metadata cache revalidation returned an invalid result".to_owned()),
        }
    }

    async fn stale(&self, candidate: &RefreshCandidate) -> Result<Option<Arc<Fetched>>, String> {
        let Some(key) = candidate.shared_key() else {
            return Ok(None);
        };
        let Some(expected) = candidate.shared_value() else {
            return Ok(None);
        };
        let Some(current) = self.lookup_value(&key).await? else {
            return Ok(None);
        };
        if current.value != expected || Some(current.refusal_epoch) != candidate.shared_epoch() {
            return Ok(None);
        }
        let age = current.age();
        Ok((age < candidate.ttl().saturating_add(candidate.stale_for())
            && !candidate.stale_for().is_zero())
        .then(|| candidate.response()))
    }

    fn retire_before(&self, _next: u64) {
        // Credential generations are part of every shared cache key, so a
        // rotated generation cannot address entries from the previous one.
    }

    async fn refuse(&self, _generation: u64) -> Result<(), String> {
        self.advance_refusal_epoch().await
    }

    async fn invalidate_all(&self) -> Result<(), String> {
        self.advance_refusal_epoch().await
    }

    async fn forget(&self, key: &CacheKey) -> Result<(), String> {
        retry_invalidation(|| self.remove_value(key)).await
    }
}

async fn retry_invalidation<T, F, Fut>(mut operation: F) -> Result<T, String>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, String>>,
{
    let mut last_error = None;
    for delay in [0_u64, 10, 25] {
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        match operation().await {
            Ok(value) => return Ok(value),
            Err(error) => last_error = Some(error),
        }
    }
    match last_error {
        Some(error) => Err(error),
        None => Err("metadata cache invalidation was not attempted".to_owned()),
    }
}

async fn retry_epoch_or_clear<E, EFut, C, CFut>(advance: E, clear: C) -> Result<bool, String>
where
    E: FnMut() -> EFut,
    EFut: Future<Output = Result<(), String>>,
    C: FnMut() -> CFut,
    CFut: Future<Output = Result<(), String>>,
{
    match retry_invalidation(advance).await {
        Ok(()) => Ok(false),
        Err(advance_error) => match retry_invalidation(clear).await {
            Ok(()) => Ok(true),
            Err(clear_error) => Err(format!(
                "metadata cache refusal epoch and shared fence could not be updated: {advance_error}; {clear_error}"
            )),
        },
    }
}

fn millis(duration: Duration) -> Result<u64, String> {
    u64::try_from(duration.as_millis())
        .map_err(|_error| "metadata cache duration exceeds Valkey's range".to_owned())
}

fn new_epoch() -> Result<String, String> {
    let mut bytes = [0; 16];
    praxis_policy_core::crypto::random_bytes(&mut bytes)
        .map_err(|_error| "metadata cache refusal epoch could not be generated".to_owned())?;
    Ok(u128::from_be_bytes(bytes).to_string())
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
#[expect(clippy::expect_used, reason = "shared cache record tests")]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::json;

    use super::*;
    use crate::plugins::metadata_common::cache::tests::cache_config;

    #[tokio::test]
    async fn invalidation_retries_a_transient_backend_failure() {
        let attempts = AtomicUsize::new(0);
        let result = retry_invalidation(|| async {
            if attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                Err("injected pre-execution failure".to_owned())
            } else {
                Ok(())
            }
        })
        .await;

        assert_eq!(result, Ok(()));
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn invalidation_reports_failure_after_all_retries() {
        let attempts = AtomicUsize::new(0);
        let result: Result<(), String> = retry_invalidation(|| async {
            attempts.fetch_add(1, Ordering::Relaxed);
            Err("injected persistent failure".to_owned())
        })
        .await;

        assert_eq!(result, Err("injected persistent failure".to_owned()));
        assert_eq!(attempts.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn a_failed_epoch_write_falls_back_to_clearing_the_shared_fence() {
        let advance_attempts = AtomicUsize::new(0);
        let clear_attempts = AtomicUsize::new(0);

        let result = retry_epoch_or_clear(
            || async {
                advance_attempts.fetch_add(1, Ordering::Relaxed);
                Err("injected epoch write failure".to_owned())
            },
            || async {
                clear_attempts.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
        )
        .await;

        assert_eq!(result, Ok(true));
        assert_eq!(advance_attempts.load(Ordering::Relaxed), 3);
        assert_eq!(clear_attempts.load(Ordering::Relaxed), 1);
    }

    /// A record kept `age_millis` ago by the Valkey clock.
    fn record(value: Vec<u8>, age_millis: i64) -> SharedRecord {
        let now_millis = 1_700_000_000_000;
        SharedRecord {
            value,
            refusal_epoch: 0,
            kept_millis: now_millis - age_millis,
            now_millis,
        }
    }

    #[test]
    fn shared_freshness_uses_the_valkey_clock_not_the_replica_clock() {
        let key = CacheKey::test(3);
        let entry = StoredEntry {
            accepted_status: 200,
            counts: ResponseCounts::default(),
            etag: None,
            facts: AcquiredFacts::success(
                json!({"active": true}),
                Utc::now(),
                MetadataCacheDisposition::Disabled,
            ),
            generation: Some(0),
            max_age_millis: None,
            stale_millis: 0,
            ttl_millis: 30_000,
        };
        let bytes = serde_json::to_vec(&entry).expect("serialize");
        assert!(
            matches!(
                ValkeyMetadataStore::decode(&key, record(bytes.clone(), 29_999)),
                Ok(CacheLookup::Fresh(_))
            ),
            "fresh while the server clock says the TTL has not elapsed"
        );
        assert!(
            matches!(
                ValkeyMetadataStore::decode(&key, record(bytes.clone(), 30_000)),
                Ok(CacheLookup::Miss)
            ),
            "expired by the server clock, whatever this replica's clock reads"
        );
        assert!(
            matches!(
                ValkeyMetadataStore::decode(&key, record(bytes, -60_000)),
                Ok(CacheLookup::Fresh(_))
            ),
            "a kept time ahead of the server clock counts as age zero"
        );
    }

    #[test]
    fn corrupt_or_invalid_shared_records_are_rejected() {
        let key = CacheKey::test(1);
        assert!(
            ValkeyMetadataStore::decode(&key, record(b"not-json".to_vec(), 0)).is_err(),
            "corrupt bytes cannot become a cache hit"
        );

        let invalid = StoredEntry {
            accepted_status: 200,
            counts: ResponseCounts::default(),
            etag: None,
            facts: AcquiredFacts::error(
                "metadata.upstream_error",
                MetadataCacheDisposition::Disabled,
            ),
            generation: Some(0),
            max_age_millis: None,
            stale_millis: 0,
            ttl_millis: 30_000,
        };
        assert!(
            ValkeyMetadataStore::decode(
                &key,
                record(serde_json::to_vec(&invalid).expect("serialize"), 0)
            )
            .is_err(),
            "error records cannot enter the success cache"
        );
    }

    #[test]
    fn valid_shared_records_restore_the_complete_projected_value() {
        let key = CacheKey::test(2);
        let entry = StoredEntry {
            accepted_status: 200,
            counts: ResponseCounts {
                nodes: 3,
                rejected_keys: 0,
            },
            etag: Some("\"v1\"".to_owned()),
            facts: AcquiredFacts::success(
                json!({"active": true}),
                Utc::now(),
                MetadataCacheDisposition::Disabled,
            ),
            generation: Some(0),
            max_age_millis: None,
            stale_millis: 0,
            ttl_millis: 30_000,
        };
        let bytes = serde_json::to_vec(&entry).expect("serialize");
        let response = match ValkeyMetadataStore::decode(&key, record(bytes, 0))
            .expect("valid cache record")
        {
            CacheLookup::Fresh(response) => Some(response),
            CacheLookup::Miss | CacheLookup::NeedsRefresh(_) => None,
        }
        .expect("fresh record should be a hit");
        assert_eq!(
            response.response.facts.value(),
            Some(&json!({"active": true}))
        );
        assert_eq!(response.etag.as_deref(), Some("\"v1\""));
    }

    #[test]
    fn serialized_size_over_the_entry_limit_is_reported_for_oversize_policy() {
        let config = cache_config(&json!({
            "max_entry_bytes": 16,
            "store": {
                "kind": "valkey",
                "endpoint": "redis://127.0.0.1:6379",
                "tls": false,
                "hmac_secret": "metadata-cache-hmac"
            }
        }));
        let store = ValkeyMetadataStore::new(&config, "test-namespace")
            .expect("a lazy Valkey pool accepts the local endpoint");
        let response = Fetched {
            accepted_status: http::StatusCode::OK,
            response: ParsedResponse {
                counts: ResponseCounts::default(),
                facts: AcquiredFacts::success(
                    json!({"active": true}),
                    Utc::now(),
                    MetadataCacheDisposition::Disabled,
                ),
            },
            etag: None,
            max_age: None,
            attempts: 1,
            cache: MetadataCacheDisposition::Disabled,
            breaker_transition: None,
        };

        let prepared = store
            .prepare(&response, Some(0))
            .expect("size computation must leave policy to classify oversize");
        assert!(prepared.entry_bytes > store.max_entry_bytes);
        assert!(prepared.retained_bytes > prepared.entry_bytes);
    }

    #[tokio::test]
    async fn a_revalidated_record_must_still_fit_max_bytes() {
        let config = cache_config(&json!({
            "max_bytes": 300,
            "store": {
                "kind": "valkey",
                "endpoint": "redis://127.0.0.1:1",
                "tls": false,
                "hmac_secret": "metadata-cache-hmac"
            }
        }));
        let store = ValkeyMetadataStore::new(&config, "test-namespace")
            .expect("a lazy Valkey pool accepts the local endpoint");
        let key = CacheKey::test(4);
        let response = Arc::new(Fetched {
            accepted_status: http::StatusCode::OK,
            response: ParsedResponse {
                counts: ResponseCounts::default(),
                facts: AcquiredFacts::success(
                    json!({"active": true}),
                    Utc::now(),
                    MetadataCacheDisposition::Disabled,
                ),
            },
            etag: Some("\"v1\"".to_owned()),
            max_age: None,
            attempts: 1,
            cache: MetadataCacheDisposition::Disabled,
            breaker_transition: None,
        });
        let candidate = RefreshCandidate::from_shared(
            key,
            response,
            Some("\"v1\"".to_owned()),
            Some(0),
            Utc::now(),
            Duration::from_secs(30),
            Duration::ZERO,
            0,
            Arc::new(b"kept".to_vec()),
        );
        let error = store
            .revalidate(key, &candidate, Some(Duration::from_secs(60)))
            .await
            .expect_err("a record over max_bytes is not written back");
        assert!(error.contains("configured bound"), "{error}");
    }

    #[test]
    fn max_age_zero_prepares_a_no_store_value_without_a_zero_expiry() {
        // RFC 9111 §5.2.2.1 defines max-age=0 as immediately stale.
        let config = cache_config(&json!({
            "store": {
                "kind": "valkey",
                "endpoint": "redis://127.0.0.1:6379",
                "tls": false,
                "hmac_secret": "metadata-cache-hmac"
            }
        }));
        let store = ValkeyMetadataStore::new(&config, "test-namespace")
            .expect("a lazy Valkey pool accepts the local endpoint");
        let response = Fetched {
            accepted_status: http::StatusCode::OK,
            response: ParsedResponse {
                counts: ResponseCounts::default(),
                facts: AcquiredFacts::success(
                    json!({"active": true}),
                    Utc::now(),
                    MetadataCacheDisposition::Disabled,
                ),
            },
            etag: None,
            max_age: Some(Duration::ZERO),
            attempts: 1,
            cache: MetadataCacheDisposition::Disabled,
            breaker_transition: None,
        };
        let (_, retention) = store
            .encode(&response, Some(0))
            .expect("zero max-age is a valid no-store value");
        assert_eq!(retention, Duration::ZERO);
        assert!(INSERT_LUA.contains("if tonumber(ARGV[2]) <= 0 then return 0 end"));
    }
}
