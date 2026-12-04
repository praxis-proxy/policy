// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The cache in front of the delegated-verification backend.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use praxis_policy_builtins::plugins::identity_basic::{
    BasicCredential, CacheConfig, CachingDirectory, CredentialDirectory, DirectoryError,
    HttpUserDirectory, StoredVerifier, UserRecord, codes,
};
use praxis_policy_core::host::HostServices;
use praxis_policy_core::http::HttpResponse;
use praxis_policy_core::http_testing::{FakeTransport, granting};

use crate::support::{
    VERIFY_URL, basic_header, denial_code, extract_and_decode, http_block, resolve_over_http,
    resolver, verify_service,
};

const VALID: &str = r#"{"valid": true, "team": "platform"}"#;
const REFUSED: &str = r#"{"valid": false}"#;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn a_repeated_lookup_is_answered_from_the_cache() -> Result<(), DirectoryError> {
    let transport = verify_service(200, VALID);
    let services = granting(Arc::clone(&transport));
    let cache = cache(serde_json::json!({ "ttl_secs": 60 }));
    let alice = credential("alice", "pw");

    let first = cache.lookup(&alice, &services).await?;
    let second = cache.lookup(&alice, &services).await?;

    assert!(first.is_some() && second.is_some(), "both resolve");
    assert_eq!(transport.call_count(), 1, "the second answer is cached");
    assert_eq!(cache.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_refusal_outlives_only_its_own_shorter_ttl() -> Result<(), DirectoryError> {
    let transport = Arc::new(
        FakeTransport::new().respond_with("verify.example", |request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let answer = if body["password"] == "pw" {
                VALID
            } else {
                REFUSED
            };
            Ok(HttpResponse::new(200, answer.into()))
        }),
    );
    let services = granting(Arc::clone(&transport));
    let cache = cache(serde_json::json!({ "ttl_secs": 60, "negative_ttl_secs": 1 }));
    let good = credential("alice", "pw");
    let bad = credential("alice", "guess");

    cache.lookup(&good, &services).await?;
    cache.lookup(&bad, &services).await?;
    cache.lookup(&bad, &services).await?;
    assert_eq!(
        transport.call_count(),
        2,
        "a repeated refusal is cached too"
    );
    assert_eq!(cache.negative_len(), 1);

    tokio::time::sleep(Duration::from_millis(1_100)).await;
    cache.lookup(&good, &services).await?;
    assert_eq!(
        transport.call_count(),
        2,
        "the acceptance outlives the negative TTL"
    );

    cache.lookup(&bad, &services).await?;
    assert_eq!(
        transport.call_count(),
        3,
        "after the negative TTL the refusal is asked again"
    );
    Ok(())
}

#[tokio::test]
async fn an_acceptance_older_than_a_stored_refusal_is_not_cached() -> Result<(), DirectoryError> {
    let backend = Arc::new(DisabledMidLookup::default());
    let inner: Arc<dyn CredentialDirectory> = Arc::<DisabledMidLookup>::clone(&backend);
    let cache = CachingDirectory::new(
        inner,
        serde_json::from_value(serde_json::json!({ "ttl_secs": 60, "negative_ttl_secs": 30 }))
            .expect("the cache config parses"),
    )
    .expect("the cache builds");
    let services = granting(Arc::new(FakeTransport::new()));
    let alice = credential("alice", "pw");

    let (stale, fresh) = tokio::join!(
        cache.lookup(&alice, &services),
        cache.lookup(&alice, &services)
    );
    assert!(
        stale?.is_some() && fresh?.is_none(),
        "the first lookup began before the disable and the second after it"
    );
    assert_eq!(
        (cache.len(), cache.negative_len()),
        (0, 1),
        "only the newer refusal is held"
    );

    let after = cache.lookup(&alice, &services).await?;
    assert!(after.is_none(), "the disabled credential stays refused");
    assert_eq!(
        backend.calls.load(Ordering::SeqCst),
        2,
        "the refusal is answered from the cache"
    );
    Ok(())
}

#[tokio::test]
async fn an_acceptance_older_than_an_uncached_refusal_is_not_cached() -> Result<(), DirectoryError>
{
    let backend = Arc::new(DisabledMidLookup::default());
    let inner: Arc<dyn CredentialDirectory> = Arc::<DisabledMidLookup>::clone(&backend);
    let cache = CachingDirectory::new(
        inner,
        serde_json::from_value(serde_json::json!({ "ttl_secs": 60 }))
            .expect("the cache config parses"),
    )
    .expect("the cache builds");
    let services = granting(Arc::new(FakeTransport::new()));
    let alice = credential("alice", "pw");

    let (stale, fresh) = tokio::join!(
        cache.lookup(&alice, &services),
        cache.lookup(&alice, &services)
    );
    assert!(
        stale?.is_some() && fresh?.is_none(),
        "the first lookup began before the disable and the second after it"
    );
    assert_eq!(
        (cache.len(), cache.negative_len()),
        (0, 0),
        "a refusal never held in the negative cache still keeps the older acceptance out"
    );

    let after = cache.lookup(&alice, &services).await?;
    assert!(after.is_none(), "the disabled credential stays refused");
    assert_eq!(
        backend.calls.load(Ordering::SeqCst),
        3,
        "the next lookup asks the backend again"
    );
    Ok(())
}

#[tokio::test]
async fn an_answer_slower_than_its_ttl_is_still_cached() -> Result<(), DirectoryError> {
    let backend = Arc::new(SlowRefusal::default());
    let inner: Arc<dyn CredentialDirectory> = Arc::<SlowRefusal>::clone(&backend);
    let cache = CachingDirectory::new(
        inner,
        serde_json::from_value(serde_json::json!({ "ttl_secs": 60, "negative_ttl_secs": 1 }))
            .expect("the cache config parses"),
    )
    .expect("the cache builds");
    let services = granting(Arc::new(FakeTransport::new()));
    let bad = credential("alice", "guess");

    cache.lookup(&bad, &services).await?;
    cache.lookup(&bad, &services).await?;

    assert_eq!(
        backend.calls.load(Ordering::SeqCst),
        1,
        "the refusal's lifetime starts when the backend answers, not when it was asked"
    );
    Ok(())
}

#[tokio::test]
async fn refusals_are_not_cached_without_a_negative_ttl() -> Result<(), DirectoryError> {
    let transport = verify_service(200, REFUSED);
    let services = granting(Arc::clone(&transport));
    let cache = cache(serde_json::json!({ "ttl_secs": 60 }));
    let bad = credential("alice", "guess");

    cache.lookup(&bad, &services).await?;
    cache.lookup(&bad, &services).await?;

    assert_eq!(transport.call_count(), 2, "each refusal asks again");
    assert_eq!(cache.negative_len(), 0);
    Ok(())
}

#[tokio::test]
async fn a_failure_is_never_cached() -> Result<(), DirectoryError> {
    let transport = Arc::new(FakeTransport::new().json("verify.example", 500, "{}").json(
        "verify.example",
        200,
        VALID,
    ));
    let services = granting(Arc::clone(&transport));
    let cache = cache(serde_json::json!({ "ttl_secs": 60, "negative_ttl_secs": 60 }));
    let alice = credential("alice", "pw");

    let failed = cache.lookup(&alice, &services).await;
    assert!(
        matches!(failed, Err(DirectoryError::Unavailable(_))),
        "got {failed:?}"
    );
    let recovered = cache.lookup(&alice, &services).await?;

    assert!(
        recovered.is_some(),
        "the service is asked again and answers"
    );
    assert_eq!(
        cache.len() + cache.negative_len(),
        1,
        "only the answer is held"
    );
    Ok(())
}

#[tokio::test]
async fn a_flood_of_guesses_cannot_evict_a_live_entry() -> Result<(), DirectoryError> {
    let transport = Arc::new(
        FakeTransport::new().respond_with("verify.example", |request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let answer = if body["password"] == "pw" {
                VALID
            } else {
                REFUSED
            };
            Ok(HttpResponse::new(200, answer.into()))
        }),
    );
    let services = granting(Arc::clone(&transport));
    let cache = cache(serde_json::json!({
        "ttl_secs": 60,
        "negative_ttl_secs": 60,
        "max_entries": 10,
        "max_negative_entries": 2,
    }));
    let alice = credential("alice", "pw");

    cache.lookup(&alice, &services).await?;
    for n in 0..5 {
        cache
            .lookup(&credential("alice", &format!("guess{n}")), &services)
            .await?;
    }
    let calls = transport.call_count();
    let still = cache.lookup(&alice, &services).await?;

    assert_eq!(
        cache.negative_len(),
        2,
        "refusals stop at their own ceiling"
    );
    assert!(still.is_some(), "the accepted credential still resolves");
    assert_eq!(
        transport.call_count(),
        calls,
        "and is still answered from the cache"
    );
    Ok(())
}

#[tokio::test]
async fn pairs_that_concatenate_identically_do_not_share_an_entry() -> Result<(), DirectoryError> {
    let transport = Arc::new(
        FakeTransport::new().respond_with("verify.example", |request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let answer = if body["user_id"] == "a" {
                VALID
            } else {
                REFUSED
            };
            Ok(HttpResponse::new(200, answer.into()))
        }),
    );
    let services = granting(Arc::clone(&transport));
    let cache = cache(serde_json::json!({ "ttl_secs": 60 }));

    let first = cache.lookup(&credential("a", "bc"), &services).await?;
    let second = cache.lookup(&credential("ab", "c"), &services).await?;

    assert!(first.is_some(), "the service accepts the first pair");
    assert!(
        second.is_none(),
        "the second pair must not be served the first pair's answer"
    );
    assert_eq!(transport.call_count(), 2, "each pair asked the service");
    Ok(())
}

#[tokio::test]
async fn the_cache_holds_no_bare_digest_of_the_credential() -> Result<(), DirectoryError> {
    let services = granting(verify_service(200, VALID));
    let cache = cache(serde_json::json!({ "ttl_secs": 60 }));

    cache
        .lookup(&credential("alice", "hunter2"), &services)
        .await?;

    let printed = format!("{cache:?}");
    for input in ["alice:hunter2", "alicehunter2", "hunter2"] {
        let digest = praxis_policy_core::crypto::sha256(input.as_bytes())
            .map_err(|e| DirectoryError::Unavailable(e.to_string()))?;
        assert!(
            !printed.contains(&format!("{digest:?}")),
            "the cache must not be keyed by an unkeyed digest of {input:?}"
        );
    }
    assert!(
        !printed.contains("hunter2"),
        "nor print the password, got: {printed}"
    );
    Ok(())
}

#[tokio::test]
async fn each_cache_keys_by_its_own_secret() -> Result<(), DirectoryError> {
    let services = granting(verify_service(200, VALID));
    let alice = credential("alice", "hunter2");
    let first = cache(serde_json::json!({ "ttl_secs": 60 }));
    let second = cache(serde_json::json!({ "ttl_secs": 60 }));

    first.lookup(&alice, &services).await?;
    second.lookup(&alice, &services).await?;

    let (first_key, second_key) = (held_key(&first), held_key(&second));
    assert_ne!(
        first_key, second_key,
        "a fixed MAC key would give every process the same verifier for a password"
    );
    Ok(())
}

#[test]
fn a_cache_that_caches_nothing_fails_at_load() {
    for block in [
        serde_json::json!({ "ttl_secs": 0 }),
        serde_json::json!({ "ttl_secs": 60, "max_entries": 0 }),
    ] {
        let config: CacheConfig = serde_json::from_value(block.clone()).expect("parses");
        let error = config.validate().expect_err("caches nothing");
        assert!(error.contains("cache:"), "{block} got: {error}");
    }
}

#[tokio::test]
async fn the_resolver_reuses_a_cached_verdict() {
    let resolver = resolver(http_block(
        serde_json::json!({ "cache": { "ttl_secs": 60 } }),
    ))
    .expect("the resolver builds");
    let transport = verify_service(200, VALID);

    for _ in 0..3 {
        let result = resolve_over_http(
            &resolver,
            &basic_header("alice", "pw"),
            Arc::clone(&transport),
        )
        .await;
        assert!(result.violation.is_none(), "got {:?}", result.violation);
    }

    assert_eq!(transport.call_count(), 1, "one call serves three requests");
}

#[tokio::test]
async fn an_expired_answer_is_not_cached_so_a_renewal_is_seen() {
    let resolver = resolver(http_block(
        serde_json::json!({ "cache": { "ttl_secs": 60 } }),
    ))
    .expect("the resolver builds");
    let renewed = Arc::new(AtomicBool::new(false));
    let transport = Arc::new(FakeTransport::new().respond_with("verify.example", {
        let renewed = Arc::clone(&renewed);
        move |_request| {
            let answer = if renewed.load(Ordering::SeqCst) {
                r#"{"valid": true, "expires_at": "2999-01-01T00:00:00Z"}"#
            } else {
                r#"{"valid": true, "expires_at": "2020-01-01T00:00:00Z"}"#
            };
            Ok(HttpResponse::new(200, answer.into()))
        }
    }));

    let expired = resolve_over_http(
        &resolver,
        &basic_header("alice", "pw"),
        Arc::clone(&transport),
    )
    .await;
    assert_eq!(
        denial_code(&expired).as_deref(),
        Some(codes::CREDENTIAL_EXPIRED)
    );

    renewed.store(true, Ordering::SeqCst);
    let after_renewal = resolve_over_http(
        &resolver,
        &basic_header("alice", "pw"),
        Arc::clone(&transport),
    )
    .await;
    assert!(
        after_renewal.violation.is_none(),
        "the renewal is seen at once, got {:?}",
        after_renewal.violation
    );
    assert_eq!(
        transport.call_count(),
        2,
        "the expired answer was not reused"
    );
}

#[tokio::test]
async fn an_entry_does_not_outlive_its_records_expiry() -> Result<(), DirectoryError> {
    let expires_at = (chrono::Utc::now() + chrono::TimeDelta::seconds(1)).to_rfc3339();
    let transport = verify_service(
        200,
        &format!(r#"{{"valid": true, "expires_at": "{expires_at}"}}"#),
    );
    let services = granting(Arc::clone(&transport));
    let cache = cache(serde_json::json!({ "ttl_secs": 60 }));
    let alice = credential("alice", "pw");

    cache.lookup(&alice, &services).await?;
    cache.lookup(&alice, &services).await?;
    assert_eq!(transport.call_count(), 1, "reused before the expiry");

    tokio::time::sleep(Duration::from_millis(1_100)).await;
    cache.lookup(&alice, &services).await?;
    assert_eq!(
        transport.call_count(),
        2,
        "past the record's expiry the service is asked again, well inside the TTL"
    );
    Ok(())
}

#[test]
fn the_resolver_rejects_an_empty_cache_at_load() {
    let error = resolver(http_block(
        serde_json::json!({ "cache": { "ttl_secs": 0 } }),
    ))
    .expect_err("a zero TTL caches nothing");
    assert!(error.contains("cache.ttl_secs"), "got: {error}");
}

#[tokio::test]
async fn the_cache_forwards_initialization_and_kind_to_its_backend() {
    let backend: praxis_policy_builtins::plugins::identity_basic::HttpUserConfig =
        serde_json::from_value(serde_json::json!({
            "url": VERIFY_URL,
            "service_auth": { "secret": "verifier_token" },
        }))
        .expect("parses");
    let cache = CachingDirectory::new(
        Arc::new(HttpUserDirectory::new(backend).expect("builds")),
        serde_json::from_value(serde_json::json!({ "ttl_secs": 60 })).expect("parses"),
    )
    .expect("the cache builds");

    assert_eq!(cache.kind(), "http", "the cache reports its backend's kind");
    let error = cache
        .initialize(&praxis_policy_core::host::InitExtensions::new())
        .expect_err("the backend's grant is missing");
    assert!(error.contains("read_secret:verifier_token"), "got: {error}");
}

#[tokio::test]
async fn a_full_cache_of_expired_entries_admits_a_new_one() -> Result<(), DirectoryError> {
    let transport = verify_service(200, VALID);
    let services = granting(Arc::clone(&transport));
    let cache = cache(serde_json::json!({ "ttl_secs": 1, "max_entries": 1 }));
    let bob = credential("bob", "pw");

    assert!(cache.is_empty(), "a new cache holds nothing");
    cache.lookup(&credential("alice", "pw"), &services).await?;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    cache.lookup(&bob, &services).await?;
    let calls = transport.call_count();
    cache.lookup(&bob, &services).await?;

    assert_eq!(cache.len(), 1, "the expired entry made room");
    assert_eq!(
        transport.call_count(),
        calls,
        "the new entry is answered from the cache"
    );
    Ok(())
}

#[tokio::test]
async fn the_cache_verifies_through_its_backend() -> Result<(), DirectoryError> {
    let services = granting(verify_service(200, VALID));
    let cache = cache(serde_json::json!({ "ttl_secs": 60 }));
    let alice = credential("alice", "pw");

    let record = cache.lookup(&alice, &services).await?;

    assert!(
        cache.verify(record.as_ref(), &alice, &services).await?,
        "a cached acceptance verifies"
    );
    assert!(
        !cache.verify(None, &alice, &services).await?,
        "a miss does not verify"
    );
    Ok(())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// A directory whose first lookup accepts, but answers only after a second
/// lookup, begun once the credential was disabled, has refused it.
#[derive(Debug, Default)]
struct DisabledMidLookup {
    calls: AtomicUsize,
    refused: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl CredentialDirectory for DisabledMidLookup {
    async fn lookup(
        &self,
        _credential: &BasicCredential,
        _services: &dyn HostServices,
    ) -> Result<Option<UserRecord>, DirectoryError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            self.refused.notified().await;
            return Ok(Some(UserRecord::new(
                std::collections::HashMap::new(),
                StoredVerifier::Delegated { valid: true },
                None,
            )));
        }
        self.refused.notify_one();
        Ok(None)
    }

    async fn verify(
        &self,
        record: Option<&UserRecord>,
        _credential: &BasicCredential,
        _services: &dyn HostServices,
    ) -> Result<bool, DirectoryError> {
        Ok(record.is_some())
    }

    fn kind(&self) -> &'static str {
        "disabled-mid-lookup"
    }
}

/// A backend that refuses every credential after a delay longer than the
/// shortest negative TTL the cache accepts.
#[derive(Debug, Default)]
struct SlowRefusal {
    calls: AtomicUsize,
}

#[async_trait::async_trait]
impl CredentialDirectory for SlowRefusal {
    async fn lookup(
        &self,
        _credential: &BasicCredential,
        _services: &dyn HostServices,
    ) -> Result<Option<UserRecord>, DirectoryError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        Ok(None)
    }

    async fn verify(
        &self,
        _record: Option<&UserRecord>,
        _credential: &BasicCredential,
        _services: &dyn HostServices,
    ) -> Result<bool, DirectoryError> {
        Ok(false)
    }

    fn kind(&self) -> &'static str {
        "slow-refusal"
    }
}

fn cache(config: serde_json::Value) -> CachingDirectory {
    let backend: praxis_policy_builtins::plugins::identity_basic::HttpUserConfig =
        serde_json::from_value(serde_json::json!({ "url": VERIFY_URL })).expect("parses");
    let inner = Arc::new(HttpUserDirectory::new(backend).expect("builds"));
    CachingDirectory::new(
        inner,
        serde_json::from_value(config).expect("the cache config parses"),
    )
    .expect("the cache builds")
}

/// The one accepted-credential key `cache` holds, as its `Debug` prints it.
fn held_key(cache: &CachingDirectory) -> String {
    let printed = format!("{cache:?}");
    let after_hits = printed
        .split_once("hits: ")
        .map(|(_, rest)| rest)
        .expect("the cache prints its accepted map");
    let key = after_hits
        .split_once('[')
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(key, _)| key.to_owned())
        .expect("the accepted map holds one key");
    assert_eq!(cache.len(), 1, "exactly one key is held");
    key
}

fn credential(user_id: &str, password: &str) -> BasicCredential {
    match extract_and_decode(&basic_header(user_id, password)) {
        Ok(credential) => credential,
        Err(_) => panic!("the fixture credential decodes"),
    }
}
