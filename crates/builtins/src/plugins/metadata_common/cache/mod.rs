// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A bounded response cache that one caller's answers cannot leave.

pub(crate) mod config;
mod flight;
mod key;
mod store;

use std::sync::Arc;
use std::time::Duration;

use praxis_policy_apl_core::AttributeBag;
use praxis_policy_core::extensions::MetadataCacheDisposition;
use praxis_policy_core::plugin::PluginConfig;
use praxis_policy_core::secrets::SecretRotationObserver;
use tokio::time::Instant;

use self::config::CacheConfig;
pub(crate) use self::flight::FlightClaim;
use self::flight::Flights;
use self::key::KeySpec;
pub(crate) use self::store::{CacheLookup, Departure, RefreshCandidate};
use self::store::{InProcessStore, MetadataCacheStore};
use super::request::CompiledRequest;
use super::{CalloutFailure, Fetched};

pub(crate) use self::key::CacheKey;

/// One source's cache.
pub(crate) struct MetadataCache {
    flights: Flights,
    keys: KeySpec,
    store: Arc<dyn MetadataCacheStore>,
}

impl MetadataCache {
    pub(crate) fn compile(
        config: &CacheConfig,
        request: &CompiledRequest,
        auth_secret: Option<&str>,
        plugin: &PluginConfig,
    ) -> Result<Self, String> {
        let keys = KeySpec::compile(config, request, auth_secret, plugin)?;
        for (reference, reason) in keys.exempt() {
            tracing::warn!(
                target: "praxis_policy::metadata_callout",
                plugin = %plugin.name,
                reference = %reference,
                reason = %reason,
                "cache key does not cover a template reference"
            );
        }
        Ok(Self {
            flights: Flights::default(),
            keys,
            store: Arc::new(InProcessStore::new(config)),
        })
    }

    /// The key for one request, or `None` when it must not be cached.
    pub(crate) fn key(&self, bag: &AttributeBag, generation: Option<u64>) -> Option<CacheKey> {
        self.keys.derive(bag, generation)
    }

    /// How many template references this source's keys do not cover.
    pub(crate) fn exemptions(&self) -> u32 {
        u32::try_from(self.keys.exempt().len()).unwrap_or(u32::MAX)
    }

    pub(crate) fn lookup(&self, key: &CacheKey) -> CacheLookup {
        self.store.lookup(key)
    }

    pub(crate) fn claim(&self, key: CacheKey, deadline: Option<Instant>) -> FlightClaim {
        self.flights.claim(key, deadline)
    }

    pub(crate) fn departure(&self, generation: Option<u64>) -> Departure {
        self.store.depart(generation)
    }

    pub(crate) fn insert(&self, key: CacheKey, response: Arc<Fetched>, departure: Departure) {
        let mut canonical = Fetched::clone(&response);
        canonical.cache = MetadataCacheDisposition::Disabled;
        canonical.breaker_transition = None;
        canonical.attempts = 0;
        self.store.insert(key, Arc::new(canonical), departure);
    }

    pub(crate) fn revalidate(
        &self,
        key: CacheKey,
        candidate: &RefreshCandidate,
        max_age: Option<Duration>,
    ) -> Option<Arc<Fetched>> {
        if !self.store.revalidate(key, candidate, max_age) {
            return None;
        }
        let mut fetched = Fetched::clone(&candidate.response());
        fetched.accepted_status = http::StatusCode::NOT_MODIFIED;
        fetched.cache = MetadataCacheDisposition::Revalidated;
        Some(Arc::new(fetched))
    }

    pub(crate) fn stale(&self, candidate: &RefreshCandidate) -> Option<Arc<Fetched>> {
        self.store.stale(candidate).map(|response| {
            let mut fetched = Fetched::clone(&response);
            fetched.cache = MetadataCacheDisposition::Stale;
            Arc::new(fetched)
        })
    }

    /// Drop the response under `key` after the source refused it outright.
    pub(crate) fn forget(&self, key: &CacheKey) {
        self.store.forget(key);
    }

    pub(crate) fn invalidate_generation(&self, generation: u64) {
        self.store.refuse(generation);
    }

    /// Drop what a refused credential fetched.
    pub(crate) fn observe(
        &self,
        generation: Option<u64>,
        result: &Result<Arc<Fetched>, CalloutFailure>,
    ) {
        if let Some(generation) = generation.filter(|_| credential_refused(result)) {
            self.store.refuse(generation);
        }
    }
}

/// Whether the source refused the credential, answered or not.
fn credential_refused(result: &Result<Arc<Fetched>, CalloutFailure>) -> bool {
    match result {
        Ok(fetched) => fetched.accepted_status == http::StatusCode::UNAUTHORIZED,
        Err(failure) => failure.credential_refused(),
    }
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
impl MetadataCache {
    pub(crate) fn retains(&self, key: &CacheKey) -> bool {
        self.store.get(key).is_some()
    }
}

impl SecretRotationObserver for MetadataCache {
    fn rotating(&self, next: u64) {
        self.store.retire_before(next);
    }
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
#[expect(clippy::expect_used, reason = "tests")]
pub(crate) mod tests {
    use chrono::Utc;
    use praxis_policy_core::extensions::AcquiredFacts;
    use praxis_policy_core::metadata_callout::MetadataCalloutErrorCode;
    use serde_json::{Value, json};

    use super::*;
    use crate::plugins::metadata_common::ResponseCounts;
    use crate::plugins::metadata_common::response::ParsedResponse;

    #[test]
    fn a_kept_record_carries_no_evaluation_disposition() {
        let cache = cache();
        let mut response = Fetched::clone(&fetched(json!(1)));
        response.cache = MetadataCacheDisposition::Miss;
        cache.insert(key(1), Arc::new(response), cache.departure(Some(0)));

        let first = fresh(&cache, 1);
        let second = fresh(&cache, 1);
        assert!(Arc::ptr_eq(&first, &second), "a hit serves the kept record");
        assert_eq!(first.cache, MetadataCacheDisposition::Disabled);
        assert_eq!(
            first.response.facts.cache(),
            MetadataCacheDisposition::Disabled,
            "the stored record carries no evaluation's disposition"
        );
    }

    #[test]
    fn only_a_refusal_drops_what_the_credential_fetched() {
        let refusal = Arc::new(Fetched {
            accepted_status: http::StatusCode::UNAUTHORIZED,
            ..Fetched::clone(&fetched(json!("who are you")))
        });
        for (result, kept) in [
            (
                Err(CalloutFailure::new(MetadataCalloutErrorCode::AuthFailed)),
                true,
            ),
            (
                Err(CalloutFailure::new(MetadataCalloutErrorCode::AuthFailed)
                    .with_credential_refused()),
                false,
            ),
            (Ok(refusal), false),
        ] {
            let cache = cache();
            cache.insert(key(1), fetched(json!(1)), cache.departure(Some(0)));
            cache.observe(None, &result);
            assert!(cache.retains(&key(1)), "no generation identifies it");
            cache.observe(Some(0), &result);
            assert_eq!(cache.retains(&key(1)), kept, "{result:?}");
        }
    }

    #[test]
    fn a_volatile_source_is_kept_for_at_most_thirty_seconds() {
        for (ttl, volatile, expected) in [(600, true, 30), (10, true, 10), (600, false, 600)] {
            let config = cache_config(&json!({"ttl_seconds": ttl, "volatile": volatile}));
            assert_eq!(config.ttl_seconds(), expected);
        }
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    pub(super) fn cache_config(overrides: &Value) -> CacheConfig {
        let mut config = json!({
            "key": ["meta.entity_name"],
            "scope": {
                "principal": "subject.id",
                "tenant": "claim.tenant",
                "credential": "secret.source-key"
            }
        });
        config
            .as_object_mut()
            .expect("config")
            .extend(overrides.as_object().expect("overrides").clone());
        serde_json::from_value(config).expect("cache config")
    }

    fn fresh(cache: &MetadataCache, id: u8) -> Arc<Fetched> {
        match cache.lookup(&key(id)) {
            CacheLookup::Fresh(response) => Some(response),
            CacheLookup::NeedsRefresh(_) | CacheLookup::Miss => None,
        }
        .expect("kept and fresh")
    }

    pub(super) const fn key(id: u8) -> CacheKey {
        CacheKey::test(id)
    }

    pub(crate) fn fetched(value: Value) -> Arc<Fetched> {
        Arc::new(Fetched {
            accepted_status: http::StatusCode::OK,
            response: ParsedResponse {
                counts: ResponseCounts::default(),
                facts: AcquiredFacts::success(
                    value,
                    Utc::now(),
                    MetadataCacheDisposition::Disabled,
                ),
            },
            etag: None,
            max_age: None,
            attempts: 1,
            cache: MetadataCacheDisposition::Disabled,
            breaker_transition: None,
        })
    }

    fn cache() -> MetadataCache {
        let request = serde_json::from_value(json!({
            "method": "GET",
            "url": "https://metadata.example",
            "path_segments": ["{meta.entity_name}"]
        }))
        .expect("request");
        let plugin = PluginConfig {
            capabilities: ["read_subject", "read_claims"].map(str::to_owned).into(),
            ..PluginConfig::default()
        };
        let compiled = CompiledRequest::compile(
            &request,
            &plugin.capabilities,
            false,
            &std::collections::BTreeSet::new(),
        )
        .expect("compiles");
        MetadataCache::compile(
            &cache_config(&json!({})),
            &compiled,
            Some("source-key"),
            &plugin,
        )
        .expect("cache")
    }
}

#[cfg(all(test, feature = "fips"))]
#[expect(clippy::expect_used, reason = "tests")]
mod fips_tests {
    use std::collections::BTreeSet;

    use serde_json::json;

    use super::*;

    #[test]
    fn a_backend_without_hmac_refuses_the_cache() {
        let request = serde_json::from_value(json!({
            "method": "GET",
            "url": "https://metadata.example"
        }))
        .expect("request");
        let plugin = PluginConfig::default();
        let compiled =
            CompiledRequest::compile(&request, &plugin.capabilities, false, &BTreeSet::new())
                .expect("compiles");
        let invariant = json!({"invariant": true, "reason": "public"});
        let config: CacheConfig = serde_json::from_value(json!({
            "key": [],
            "scope": {"principal": invariant, "tenant": invariant, "credential": invariant}
        }))
        .expect("config");
        let error = MetadataCache::compile(&config, &compiled, None, &plugin)
            .err()
            .expect("there is no HMAC to key with");
        assert!(error.contains("cannot be keyed"), "{error}");
    }
}
