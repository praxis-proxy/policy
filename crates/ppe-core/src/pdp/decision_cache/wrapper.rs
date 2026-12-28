// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `CachedPdpResolver` — wrap any `PdpResolver` with an opt-in decision cache.
//
// Caches eligible Allow and Deny results. Dispatch errors are not stored.
// The map key is a digest, so request attributes never sit in the cache. A PPE
// config generation bump drops every entry so a reload cannot reuse a previous
// policy's answers.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use async_trait::async_trait;

use praxis_policy_apl_core::attributes::AttributeBag;
use praxis_policy_apl_core::route::StructuredInput;
use praxis_policy_apl_core::step::{
    PdpCall, PdpDecision, PdpDialect, PdpError, PdpResolver, StructuredInputAvailability,
};

use crate::engine::PolicyEngine;

use super::config::DecisionCacheConfig;
use super::key::CacheKey;
use super::store::{Insert, Lookup, Store};

/// Hit / miss / expiry / eviction counters. Values only; no keys, no bag.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecisionCacheStats {
    /// Backend was skipped because a live entry matched.
    pub hits: u64,
    /// No live entry; the backend ran (or a dispatch error returned).
    pub misses: u64,
    /// An entry existed but its TTL had elapsed, so it was dropped.
    pub expiries: u64,
    /// An insert dropped the oldest live entry to stay inside the bound.
    pub evictions: u64,
}

/// PDP resolver that reuses Allow/Deny for identical digest keys.
pub struct CachedPdpResolver {
    inner: Arc<dyn PdpResolver>,
    config: DecisionCacheConfig,
    store: Mutex<Store>,
    /// The engine's config generation counter, shared rather than read
    /// through the engine so a router built without an `Arc` engine still
    /// tracks it.
    config_generation: Option<Arc<AtomicU64>>,
    hits: AtomicU64,
    misses: AtomicU64,
    expiries: AtomicU64,
    evictions: AtomicU64,
}

impl CachedPdpResolver {
    /// Wrap `inner`. `engine` is used only to read [`PolicyEngine::config_generation`].
    #[must_use]
    pub fn wrap(
        inner: Arc<dyn PdpResolver>,
        config: DecisionCacheConfig,
        engine: Weak<PolicyEngine>,
    ) -> Arc<Self> {
        Self::tracking(
            inner,
            config,
            engine.upgrade().map(|mgr| mgr.generation_counter()),
        )
    }

    /// Wrap `inner`, dropping cached answers whenever `config_generation` moves.
    pub(crate) fn tracking(
        inner: Arc<dyn PdpResolver>,
        config: DecisionCacheConfig,
        config_generation: Option<Arc<AtomicU64>>,
    ) -> Arc<Self> {
        let generation = current(config_generation.as_deref());
        Arc::new(Self {
            inner,
            config,
            store: Mutex::new(Store::new(config.entry_bound(), generation)),
            config_generation,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            expiries: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        })
    }

    /// Snapshot of counters. Safe to log: no digest, no attributes.
    #[must_use]
    pub fn stats(&self) -> DecisionCacheStats {
        DecisionCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            expiries: self.expiries.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
        }
    }

    fn lock_store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The answer for `key`, and the generation it was looked up under.
    ///
    /// The generation is read *after* the `store` lock is held. One sampled
    /// before the lock can be older than one another thread already stored;
    /// applying it would clear the newer entries and write that older
    /// generation back.
    fn lookup(&self, key: &CacheKey) -> (Lookup, u64) {
        let mut store = self.lock_store();
        let generation = current(self.config_generation.as_deref());
        (store.lookup(key, Instant::now(), generation), generation)
    }

    /// Store `decision` unless the generation moved since `asked`.
    fn insert_if_generation(&self, key: CacheKey, decision: PdpDecision, asked: u64) {
        let now = Instant::now();
        let Some(expires_at) = now.checked_add(self.config.ttl()) else {
            return;
        };
        let outcome = {
            let mut store = self.lock_store();
            let generation = current(self.config_generation.as_deref());
            store.insert(key, decision, expires_at, now, asked, generation)
        };
        if matches!(outcome, Insert::Evicted) {
            self.evictions.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                alarm = "pdp_decision_cache",
                event = "eviction",
                "PDP decision cache evicted the oldest entry to stay inside max_entries"
            );
        }
    }
}

/// The generation that `counter` shows. A cache without one never changes.
fn current(counter: Option<&AtomicU64>) -> u64 {
    counter.map_or(0, |counter| counter.load(Ordering::Acquire))
}

#[async_trait]
impl PdpResolver for CachedPdpResolver {
    fn dialect(&self) -> PdpDialect {
        self.inner.dialect()
    }

    fn requires_metadata(&self, call: &PdpCall) -> bool {
        self.inner.requires_metadata(call)
    }

    fn validate_call(&self, call: &PdpCall) -> Result<(), String> {
        self.inner.validate_call(call)
    }

    fn validate_call_with_input(
        &self,
        call: &PdpCall,
        input: StructuredInputAvailability,
    ) -> Result<(), String> {
        self.inner.validate_call_with_input(call, input)
    }

    fn condition_variables(&self, call: &PdpCall) -> Result<Vec<String>, String> {
        self.inner.condition_variables(call)
    }

    /// Never cached: an authentication condition reads request headers, so
    /// its key would be derived from the caller's credentials.
    async fn evaluate_condition(
        &self,
        call: &PdpCall,
        bag: &AttributeBag,
        structured: &StructuredInput,
    ) -> Result<bool, PdpError> {
        self.inner.evaluate_condition(call, bag, structured).await
    }

    async fn evaluate(&self, call: &PdpCall, bag: &AttributeBag) -> Result<PdpDecision, PdpError> {
        self.evaluate_structured(call, bag, &StructuredInput::default())
            .await
    }

    async fn evaluate_structured(
        &self,
        call: &PdpCall,
        bag: &AttributeBag,
        structured: &StructuredInput,
    ) -> Result<PdpDecision, PdpError> {
        let key = CacheKey::for_evaluation(call, bag, structured).map_err(|error| {
            tracing::error!(alarm = "policy_crypto_failure", op = "pdp_cache_key", %error);
            PdpError::Dispatch("PDP cache key hashing failed".to_owned())
        })?;
        let (lookup, generation) = self.lookup(&key);
        match lookup {
            Lookup::Hit(decision) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    alarm = "pdp_decision_cache",
                    event = "hit",
                    "PDP decision cache hit"
                );
                return Ok(decision);
            },
            Lookup::Expired => {
                self.expiries.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    alarm = "pdp_decision_cache",
                    event = "expiry",
                    "PDP decision cache dropped an expired entry"
                );
            },
            Lookup::Miss => {},
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(
            alarm = "pdp_decision_cache",
            event = "miss",
            "PDP decision cache miss"
        );

        // Use the generation observed with the miss under the cache lock.
        // `insert_if_generation` drops the decision if a reload landed since.
        let result = self.inner.evaluate_structured(call, bag, structured).await;
        if let Ok(decision) = &result
            && decision.cacheable
        {
            self.insert_if_generation(key, decision.clone(), generation);
        }
        result
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use std::collections::HashSet;
    use std::num::NonZeroUsize;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use async_trait::async_trait;
    use praxis_policy_apl_core::attributes::{AttributeBag, AttributeValue};
    use praxis_policy_apl_core::evaluator::Decision;
    use praxis_policy_apl_core::route::StructuredInput;
    use praxis_policy_apl_core::step::{PdpCall, PdpDecision, PdpDialect, PdpError, PdpResolver};
    use serde_json::json;

    use crate::engine::PolicyEngine;

    use super::super::config::DecisionCacheConfig;
    use super::super::key::CacheKey;
    use super::{CachedPdpResolver, DecisionCacheStats, Lookup};

    fn config() -> DecisionCacheConfig {
        DecisionCacheConfig::new(Duration::from_secs(60), NonZeroUsize::MIN).expect("positive ttl")
    }

    fn call() -> PdpCall {
        PdpCall {
            dialect: PdpDialect::Cel,
            args: serde_yaml::Value::Null,
        }
    }

    struct CountingResolver {
        calls: Arc<AtomicU64>,
    }

    #[async_trait]
    impl PdpResolver for CountingResolver {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cel
        }

        fn requires_metadata(&self, _call: &PdpCall) -> bool {
            false
        }

        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(PdpDecision {
                cacheable: true,
                decision: Decision::Allow,
                diagnostics: Vec::new(),
            })
        }

        fn condition_variables(&self, _call: &PdpCall) -> Result<Vec<String>, String> {
            Ok(vec!["http".to_owned()])
        }

        async fn evaluate_condition(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
            _structured: &StructuredInput,
        ) -> Result<bool, PdpError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        }
    }

    #[tokio::test]
    async fn conditions_reach_the_inner_resolver_every_time() {
        let calls = Arc::new(AtomicU64::new(0));
        let cache = CachedPdpResolver::wrap(
            Arc::new(CountingResolver {
                calls: Arc::clone(&calls),
            }),
            config(),
            Default::default(),
        );

        assert_eq!(
            cache.condition_variables(&call()),
            Ok(vec!["http".to_owned()])
        );
        for _ in 0..2 {
            let holds = cache
                .evaluate_condition(
                    &call(),
                    &AttributeBag::default(),
                    &StructuredInput::default(),
                )
                .await
                .expect("the inner resolver evaluates conditions");
            assert!(holds);
        }

        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a condition is never cached"
        );
        assert_eq!(cache.stats(), DecisionCacheStats::default());
    }

    #[test]
    fn metadata_dependency_delegates_to_the_inner_resolver() {
        let mgr = Arc::new(PolicyEngine::default());
        let cache = CachedPdpResolver::wrap(
            Arc::new(CountingResolver {
                calls: Arc::new(AtomicU64::new(0)),
            }),
            config(),
            Arc::downgrade(&mgr),
        );

        assert!(!cache.requires_metadata(&call()));
    }

    /// Two requests that share an entry share a decision, so a part of the
    /// question that the key leaves out can let one of them go on as the other.
    #[tokio::test]
    async fn only_the_same_question_is_answered_from_the_cache() {
        let bag = |key: &str, value: AttributeValue| {
            let mut bag = AttributeBag::new();
            bag.set(key, value);
            bag
        };
        let label = |label: &str| {
            let labels = HashSet::from([label.to_owned()]);
            bag("session.labels", AttributeValue::StringSet(labels))
        };
        let step = |args: &str| PdpCall {
            dialect: PdpDialect::Cel,
            args: args.into(),
        };
        let order = |amount: i64| Arc::new(json!({ "items": [{ "amount": amount }] }));
        let none = || Arc::new(json!({}));
        let plain = StructuredInput::default;
        let empty = AttributeBag::new;
        let questions = [
            (call(), empty(), plain()),
            (step("a"), empty(), plain()),
            (step("b"), empty(), plain()),
            (call(), bag("subject.id", "alice".into()), plain()),
            (call(), bag("subject.id", "bob".into()), plain()),
            (call(), label("pii"), plain()),
            (call(), label("hr"), plain()),
            (call(), empty(), StructuredInput::new(None, Some(order(1)))),
            (call(), empty(), StructuredInput::new(None, Some(order(2)))),
            (call(), empty(), StructuredInput::new(Some(order(1)), None)),
            (call(), empty(), StructuredInput::new(Some(order(2)), None)),
            (
                call(),
                empty(),
                plain().with_metadata(order(1), none(), none()),
            ),
            (
                call(),
                empty(),
                plain().with_metadata(order(2), none(), none()),
            ),
            (
                call(),
                empty(),
                plain().with_metadata(none(), order(1), none()),
            ),
            (
                call(),
                empty(),
                plain().with_metadata(none(), none(), order(1)),
            ),
        ];
        let calls = Arc::new(AtomicU64::new(0));
        let entries = NonZeroUsize::new(questions.len()).expect("there are questions");
        let cache = CachedPdpResolver::wrap(
            Arc::new(CountingResolver {
                calls: Arc::clone(&calls),
            }),
            DecisionCacheConfig::new(Duration::from_secs(60), entries).expect("positive ttl"),
            Default::default(),
        );

        // The second time, every question has an answer in the cache.
        for new_answers in [1, 0] {
            for (index, (call, bag, structured)) in questions.iter().enumerate() {
                let before = calls.load(Ordering::SeqCst);
                cache
                    .evaluate_structured(call, bag, structured)
                    .await
                    .expect("the inner resolver answers");
                assert_eq!(
                    calls.load(Ordering::SeqCst) - before,
                    new_answers,
                    "question {index}"
                );
            }
        }
    }

    /// Serving an old allow while the decision point is down would let a caller
    /// go on after the policy could have changed its mind.
    #[tokio::test]
    async fn an_expired_answer_does_not_stand_in_for_a_failure() {
        struct AllowsOnce(AtomicU64);
        #[async_trait]
        impl PdpResolver for AllowsOnce {
            fn dialect(&self) -> PdpDialect {
                PdpDialect::Cel
            }
            async fn evaluate(
                &self,
                _call: &PdpCall,
                _bag: &AttributeBag,
            ) -> Result<PdpDecision, PdpError> {
                if self.0.fetch_add(1, Ordering::SeqCst) > 0 {
                    return Err(PdpError::Dispatch("down".to_owned()));
                }
                Ok(PdpDecision {
                    cacheable: true,
                    decision: Decision::Allow,
                    diagnostics: Vec::new(),
                })
            }
        }
        let ttl = Duration::from_millis(20);
        let config = DecisionCacheConfig::new(ttl, NonZeroUsize::MIN).expect("positive ttl");
        let resolver = CachedPdpResolver::wrap(
            Arc::new(AllowsOnce(AtomicU64::new(0))),
            config,
            Default::default(),
        );
        let ask = || async { resolver.evaluate(&call(), &AttributeBag::new()).await };

        assert_eq!(ask().await.expect("it answers").decision, Decision::Allow);
        tokio::time::sleep(ttl * 2).await;
        // The second time, no expired answer is left.
        for _ in 0..2 {
            assert!(matches!(ask().await, Err(PdpError::Dispatch(_))));
        }
    }

    fn allow() -> PdpDecision {
        PdpDecision {
            cacheable: true,
            decision: Decision::Allow,
            diagnostics: Vec::new(),
        }
    }

    /// Give another thread time to reach the lock that this one holds.
    #[expect(
        clippy::disallowed_methods,
        reason = "the test holds a blocking lock, and there is no runtime to block"
    )]
    fn wait_for(time: Duration) {
        std::thread::sleep(time);
    }

    /// A cache that follows the counter it comes with.
    fn following() -> (Arc<CachedPdpResolver>, Arc<AtomicU64>) {
        let generation = Arc::new(AtomicU64::new(0));
        let inner = Arc::new(CountingResolver {
            calls: Arc::new(AtomicU64::new(0)),
        });
        let cache = CachedPdpResolver::tracking(inner, config(), Some(Arc::clone(&generation)));
        (cache, generation)
    }

    #[test]
    fn a_decision_is_kept_for_the_configured_time() {
        let (cache, _) = following();
        let key = CacheKey::for_call(&call(), &AttributeBag::new());
        let ttl = config().ttl();

        let before = Instant::now();
        cache.insert_if_generation(key, allow(), 0);
        let after = Instant::now();

        let store = cache.lock_store();
        let expires_at = store.entries.get(&key).expect("it is held").expires_at;
        assert!((before + ttl..=after + ttl).contains(&expires_at));
    }

    /// A time read before the wait for the store could show a decision as live
    /// that ran out during the wait.
    #[test]
    fn a_decision_that_expires_while_a_lookup_waits_is_not_used() {
        let (cache, _) = following();
        let key = CacheKey::for_call(&call(), &AttributeBag::new());
        cache.insert_if_generation(key, allow(), 0);

        let mut store = cache.lock_store();
        let wait = Duration::from_millis(200);
        store.entries.get_mut(&key).expect("it is held").expires_at = Instant::now() + wait;
        std::thread::scope(|scope| {
            let lookup = scope.spawn(|| cache.lookup(&key).0);
            wait_for(wait * 2);
            drop(store);
            assert!(matches!(
                lookup.join().expect("it answers"),
                Lookup::Expired
            ));
        });
    }

    #[test]
    fn a_reload_while_a_lookup_waits_is_noticed() {
        let (cache, generation) = following();
        let key = CacheKey::for_call(&call(), &AttributeBag::new());
        cache.insert_if_generation(key, allow(), 0);

        let store = cache.lock_store();
        std::thread::scope(|scope| {
            let lookup = scope.spawn(|| cache.lookup(&key));
            wait_for(Duration::from_millis(200));
            generation.store(1, Ordering::Release);
            drop(store);
            let (found, seen) = lookup.join().expect("it answers");
            assert!(matches!(found, Lookup::Miss));
            assert_eq!(seen, 1);
        });
    }

    #[test]
    fn a_reload_while_an_insert_waits_is_noticed() {
        let (cache, generation) = following();
        let key = CacheKey::for_call(&call(), &AttributeBag::new());

        let store = cache.lock_store();
        std::thread::scope(|scope| {
            let insert = scope.spawn(|| cache.insert_if_generation(key, allow(), 0));
            wait_for(Duration::from_millis(200));
            generation.store(1, Ordering::Release);
            drop(store);
            insert.join().expect("it returns");
        });
        let store = cache.lock_store();
        assert!(store.entries.is_empty());
        assert_eq!(store.generation, 1);
    }

    /// A caller that keeps asking must not keep an old allow alive.
    #[tokio::test]
    async fn using_an_answer_does_not_extend_its_time() {
        let inner = Arc::new(FixedResolver {
            calls: AtomicU64::new(0),
            outcome: PdpDecision {
                cacheable: true,
                decision: Decision::Allow,
                diagnostics: Vec::new(),
            },
        });
        let ttl = Duration::from_millis(200);
        let config = DecisionCacheConfig::new(ttl, NonZeroUsize::MIN).expect("positive ttl");
        let wrapped = Arc::clone(&inner);
        let resolver = CachedPdpResolver::wrap(wrapped, config, Default::default());

        // Far longer than the answer lasts, so a slow machine changes nothing.
        let started = std::time::Instant::now();
        while inner.calls.load(Ordering::SeqCst) < 2 {
            assert!(started.elapsed() < ttl * 25, "it never asked again");
            resolver
                .evaluate(&call(), &AttributeBag::new())
                .await
                .expect("it answers");
            tokio::time::sleep(ttl / 40).await;
        }
    }

    #[tokio::test]
    async fn decision_cacheability_controls_reuse_for_allow_and_deny() {
        for decision in [
            Decision::Allow,
            Decision::Deny {
                reason: Some("policy denied".to_owned()),
                rule_source: "test".to_owned(),
            },
        ] {
            for cacheable in [false, true] {
                let outcome = PdpDecision {
                    cacheable,
                    decision: decision.clone(),
                    diagnostics: vec!["backend diagnostic".to_owned()],
                };
                let inner = Arc::new(FixedResolver {
                    calls: AtomicU64::new(0),
                    outcome: outcome.clone(),
                });
                let cache = CachedPdpResolver::wrap(inner.clone(), config(), Default::default());

                let first = cache
                    .evaluate(&call(), &AttributeBag::default())
                    .await
                    .expect("the first evaluation succeeds");
                let second = cache
                    .evaluate(&call(), &AttributeBag::default())
                    .await
                    .expect("the second evaluation succeeds");

                assert_eq!(
                    first, outcome,
                    "the current decision and diagnostics are preserved"
                );
                assert_eq!(
                    second, outcome,
                    "reuse preserves the decision and diagnostics"
                );
                assert_eq!(
                    inner.calls.load(Ordering::SeqCst),
                    if cacheable { 1 } else { 2 },
                    "only eligible decisions skip the next backend call: {outcome:?}"
                );
                assert_eq!(
                    cache.stats().hits,
                    u64::from(cacheable),
                    "only eligible decisions produce cache hits"
                );
            }
        }
    }

    struct GatedResolver {
        calls: Arc<AtomicU64>,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl PdpResolver for GatedResolver {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cel
        }

        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                self.entered.notify_one();
                self.release.notified().await;
            }
            Ok(PdpDecision {
                cacheable: true,
                decision: Decision::Allow,
                diagnostics: Vec::new(),
            })
        }
    }

    struct CountingFactory {
        calls: Arc<AtomicU64>,
    }

    impl crate::pdp::PdpFactory for CountingFactory {
        fn kind(&self) -> &str {
            "counting"
        }

        fn build(
            &self,
            _config: &serde_yaml::Value,
            _services: &crate::pdp::PdpHostServices,
        ) -> Result<Arc<dyn PdpResolver>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(Arc::new(CountingResolver {
                calls: Arc::clone(&self.calls),
            }))
        }
    }

    /// A file load has no `Arc` engine to hand the cache, and must still drop
    /// its answers when the generation moves.
    #[tokio::test]
    async fn a_file_loaded_cache_drops_its_answers_when_the_generation_moves() {
        let calls = Arc::new(AtomicU64::new(0));
        let mgr = PolicyEngine::default();
        mgr.register_pdp_factory(Arc::new(CountingFactory {
            calls: Arc::clone(&calls),
        }));
        let path = std::env::temp_dir().join(format!(
            "ppe-pdp-cache-file-{}-{}.yaml",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::write(
            &path,
            "global:\n  pdp:\n    - kind: counting\n      cache: { ttl_seconds: 60, max_entries: 10 }\n",
        )
        .expect("the config file is written");
        let loaded = mgr.load_config_file(&path);
        std::fs::remove_file(&path).expect("the config file is removed");
        loaded.expect("the file loads");

        let router = mgr.pdp_router();
        let bag = AttributeBag::default();
        router.evaluate(&call(), &bag).await.expect("evaluates");
        router.evaluate(&call(), &bag).await.expect("evaluates");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "the second call is a hit");

        mgr.load_config(
            crate::config::parse_config("engine_settings:\n  dispatch: hooks\n").expect("parses"),
        )
        .expect("reload bumps generation");
        router.evaluate(&call(), &bag).await.expect("evaluates");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a generation bump sends the next call to the backend"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_miss_keeps_its_generation_when_another_lookup_observes_a_reload() {
        let mgr = Arc::new(PolicyEngine::default());
        let cache = CachedPdpResolver::wrap(
            Arc::new(CountingResolver {
                calls: Arc::new(AtomicU64::new(0)),
            }),
            config(),
            Arc::downgrade(&mgr),
        );
        let key = CacheKey::for_call(&call(), &AttributeBag::default());
        let (lookup, old_generation) = cache.lookup(&key);
        assert!(matches!(lookup, Lookup::Miss));

        mgr.load_config_yaml("engine_settings:\n  dispatch: hooks\n")
            .expect("reload bumps generation");
        let (lookup, new_generation) = cache.lookup(&key);
        assert!(matches!(lookup, Lookup::Miss));
        assert_ne!(old_generation, new_generation);

        let decision = PdpDecision {
            cacheable: true,
            decision: Decision::Allow,
            diagnostics: Vec::new(),
        };
        cache.insert_if_generation(key, decision.clone(), old_generation);
        assert!(
            matches!(cache.lookup(&key).0, Lookup::Miss),
            "the old evaluation must not be cached under the new generation"
        );
        cache.insert_if_generation(key, decision, new_generation);
        assert!(matches!(cache.lookup(&key).0, Lookup::Hit(_)));
    }

    #[tokio::test]
    async fn a_decision_in_flight_across_a_reload_is_not_cached() {
        let mgr = Arc::new(PolicyEngine::default());
        let calls = Arc::new(AtomicU64::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let cache = CachedPdpResolver::wrap(
            Arc::new(GatedResolver {
                calls: Arc::clone(&calls),
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            }),
            config(),
            Arc::downgrade(&mgr),
        );
        let inflight = tokio::spawn({
            let cache = Arc::clone(&cache);
            async move { cache.evaluate(&call(), &AttributeBag::default()).await }
        });
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("the backend was entered");
        mgr.load_config_yaml("engine_settings:\n  dispatch: hooks\n")
            .expect("reload bumps generation");
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), inflight)
            .await
            .expect("in-flight evaluate finished")
            .expect("join")
            .expect("allow");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        cache
            .evaluate(&call(), &AttributeBag::default())
            .await
            .expect("post-reload evaluate");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a decision computed before the bump must not be stored"
        );
        cache
            .evaluate(&call(), &AttributeBag::default())
            .await
            .expect("cached at the new generation");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the re-evaluated decision is reused"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_reloads_do_not_serve_a_pre_bump_decision_as_current() {
        let mgr = Arc::new(PolicyEngine::default());
        let calls = Arc::new(AtomicU64::new(0));
        let cache = CachedPdpResolver::wrap(
            Arc::new(CountingResolver {
                calls: Arc::clone(&calls),
            }),
            config(),
            Arc::downgrade(&mgr),
        );
        cache
            .evaluate(&call(), &AttributeBag::default())
            .await
            .expect("seed");

        let mut joins = Vec::new();
        for _ in 0..4 {
            let cache = Arc::clone(&cache);
            joins.push(tokio::spawn(async move {
                for _ in 0..20 {
                    cache
                        .evaluate(&call(), &AttributeBag::default())
                        .await
                        .expect("evaluate");
                    tokio::task::yield_now().await;
                }
            }));
        }
        let reloader = {
            let mgr = Arc::clone(&mgr);
            tokio::spawn(async move {
                for _ in 0..10 {
                    mgr.load_config_yaml("engine_settings:\n  dispatch: hooks\n")
                        .expect("reload");
                    tokio::task::yield_now().await;
                }
            })
        };
        for join in joins {
            join.await.expect("worker");
        }
        reloader.await.expect("reloader");

        let before = calls.load(Ordering::SeqCst);
        mgr.load_config_yaml("engine_settings:\n  dispatch: hooks\n")
            .expect("final reload");
        cache
            .evaluate(&call(), &AttributeBag::default())
            .await
            .expect("after final reload");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            before + 1,
            "a generation bump drops cached decisions"
        );
        cache
            .evaluate(&call(), &AttributeBag::default())
            .await
            .expect("hit at the new generation");
        assert_eq!(calls.load(Ordering::SeqCst), before + 1);
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    struct FixedResolver {
        calls: AtomicU64,
        outcome: PdpDecision,
    }

    #[async_trait]
    impl PdpResolver for FixedResolver {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cel
        }

        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.outcome.clone())
        }
    }
}
