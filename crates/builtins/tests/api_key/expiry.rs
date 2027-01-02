// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Who enforces a record's expiry.

use std::sync::Arc;

use praxis_policy_core::http_testing::FakeTransport;

use crate::support::{
    RecordFile, denial_code, file_config, hash, resolve_over_http, resolve_with_header, resolver,
};

fn file_with_expiry(expires_at: &str) -> RecordFile {
    RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    expires_at: {expires_at}\n    user: alice\n",
        hash("sk-oai-secret")
    ))
}

/// The default. Nothing else is positioned to enforce it on the file path.
#[tokio::test]
async fn an_expired_record_denies_by_default() {
    let file = file_with_expiry("2020-01-01T00:00:00Z");
    let resolver = resolver(file_config(file.path(), None)).expect("the config builds");

    let result = resolve_with_header(&resolver, "sk-oai-secret").await;

    assert_eq!(denial_code(&result).as_deref(), Some("auth.key_expired"));
}

/// Expired is not unknown. The credential was recognized, and an operator
/// chasing a denial needs to know the record exists.
#[tokio::test]
async fn expired_is_a_different_code_from_unknown() {
    let file = file_with_expiry("2020-01-01T00:00:00Z");
    let resolver = resolver(file_config(file.path(), None)).expect("the config builds");

    let expired = resolve_with_header(&resolver, "sk-oai-secret").await;
    let unknown = resolve_with_header(&resolver, "sk-oai-never-issued").await;

    assert_ne!(denial_code(&expired), denial_code(&unknown));
}

#[tokio::test]
async fn a_record_expiring_in_the_future_resolves() {
    let file = file_with_expiry("2099-01-01T00:00:00Z");
    let resolver = resolver(file_config(file.path(), None)).expect("the config builds");

    let result = resolve_with_header(&resolver, "sk-oai-secret").await;

    assert!(
        denial_code(&result).is_none(),
        "an unexpired record must resolve"
    );
}

/// A file directory never enforces expiry itself, so delegating enforcement
/// to it would allow an expired key to authenticate.
#[test]
fn expiry_directory_with_file_fails_at_config_load() {
    let file = file_with_expiry("2020-01-01T00:00:00Z");
    let mut config = file_config(file.path(), None);
    config["expiry"] = serde_json::Value::String("directory".to_owned());
    let error = resolver(config).expect_err("the file backend cannot enforce expiry");
    assert!(error.contains("file backend does not"), "got: {error}");
}

/// A record with no expiry is not expired.
#[tokio::test]
async fn a_record_with_no_expiry_resolves() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n",
        hash("sk-oai-secret")
    ));
    let resolver = resolver(file_config(file.path(), None)).expect("the config builds");

    let result = resolve_with_header(&resolver, "sk-oai-secret").await;

    assert!(
        denial_code(&result).is_none(),
        "no expiry means no expiry check"
    );
}

/// What a request gets when the HTTP directory accepts its key and answers
/// with `expiry`, under the resolver settings `extra`.
async fn answer_with_expiry(expiry: &str, extra: &serde_json::Value) -> Option<String> {
    let mut config = serde_json::json!({
        "credential": { "kind": "header", "name": "Authorization" },
        "provider": { "kind": "http", "url": "https://keys.example/validate" },
        "record_map": { "subject": { "id": "username" } },
    });
    if let (Some(config), Some(extra)) = (config.as_object_mut(), extra.as_object()) {
        config.extend(extra.clone());
    }
    let resolver = resolver(config).expect("the config builds");
    let body = format!(r#"{{"valid": true, "username": "alice", "expires_at": {expiry}}}"#);
    let transport = Arc::new(FakeTransport::new().json("validate", 200, &body));
    // Twice, so a cached answer is held to the same rule.
    let first = resolve_over_http(&resolver, "sk-oai-secret", Arc::clone(&transport)).await;
    let second = resolve_over_http(&resolver, "sk-oai-secret", transport).await;
    assert_eq!(denial_code(&first), denial_code(&second), "{expiry}");
    denial_code(&second)
}

/// The directory accepted the key, but its own date says that it has expired.
#[tokio::test]
async fn an_expiry_from_an_http_directory_is_enforced() {
    for extra in [
        serde_json::json!({}),
        serde_json::json!({ "cache": { "ttl_secs": 60 } }),
        serde_json::json!({ "cache": { "ttl_secs": 60, "negative_ttl_secs": 30 } }),
    ] {
        for (expiry, denial) in [
            ("\"2020-01-01T00:00:00Z\"", Some("auth.key_expired")),
            ("\"2099-01-01T00:00:00Z\"", None),
            // Present and unreadable is not "never expires".
            ("null", Some("auth.directory_unavailable")),
            ("1577836800", Some("auth.directory_unavailable")),
            ("\"tomorrow\"", Some("auth.directory_unavailable")),
        ] {
            assert_eq!(
                answer_with_expiry(expiry, &extra).await.as_deref(),
                denial,
                "{expiry} with {extra}"
            );
        }
    }
}

/// How long to wait for `time` to have passed. The requests before it have
/// seconds to finish, since a busy machine can take a while for them.
fn until_after(time: chrono::DateTime<chrono::Utc>) -> std::time::Duration {
    let left = time - chrono::Utc::now() + chrono::Duration::milliseconds(50);
    left.to_std().unwrap_or_default()
}

#[tokio::test]
async fn a_key_that_expires_while_cached_stops_working() {
    let soon = chrono::Utc::now() + chrono::Duration::seconds(3);
    let resolver = resolver(serde_json::json!({
        "credential": { "kind": "header", "name": "Authorization" },
        "provider": { "kind": "http", "url": "https://keys.example/validate" },
        "record_map": { "subject": { "id": "username" } },
        "cache": { "ttl_secs": 60 },
    }))
    .expect("the config builds");
    let body = format!(
        r#"{{"valid": true, "username": "alice", "expires_at": "{}"}}"#,
        soon.to_rfc3339()
    );
    let transport = Arc::new(FakeTransport::new().json("validate", 200, &body));

    let before = resolve_over_http(&resolver, "sk-oai-secret", Arc::clone(&transport)).await;
    tokio::time::sleep(until_after(soon)).await;
    let after = resolve_over_http(&resolver, "sk-oai-secret", Arc::clone(&transport)).await;

    assert_eq!(denial_code(&before), None);
    assert_eq!(denial_code(&after).as_deref(), Some("auth.key_expired"));
    assert_eq!(transport.call_count(), 2, "the directory is asked again");
}

/// The directory renews the key. The record that the cache holds says otherwise.
#[tokio::test]
async fn a_key_that_is_renewed_while_cached_keeps_working() {
    let resolver = resolver(serde_json::json!({
        "credential": { "kind": "header", "name": "Authorization" },
        "provider": { "kind": "http", "url": "https://keys.example/validate" },
        "record_map": { "subject": { "id": "username" } },
        "cache": { "ttl_secs": 60 },
    }))
    .expect("the config builds");
    let directory = |expires_at: chrono::DateTime<chrono::Utc>| {
        let body = format!(
            r#"{{"valid": true, "username": "alice", "expires_at": "{}"}}"#,
            expires_at.to_rfc3339()
        );
        Arc::new(FakeTransport::new().json("validate", 200, &body))
    };
    let soon = chrono::Utc::now() + chrono::Duration::seconds(3);
    let before = resolve_over_http(&resolver, "sk-oai-secret", directory(soon)).await;
    tokio::time::sleep(until_after(soon)).await;

    let renewed = directory(soon + chrono::Duration::days(365));
    let after = resolve_over_http(&resolver, "sk-oai-secret", Arc::clone(&renewed)).await;
    let again = resolve_over_http(&resolver, "sk-oai-secret", Arc::clone(&renewed)).await;

    for result in [before, after, again] {
        assert_eq!(denial_code(&result), None);
    }
    assert_eq!(renewed.call_count(), 1, "the renewed record is cached");
}

/// `expiry: directory` leaves the date to the directory, and the field to the
/// map.
#[tokio::test]
async fn an_expiry_left_to_the_http_directory_is_not_read() {
    let extra = serde_json::json!({ "expiry": "directory" });
    for expiry in ["\"2020-01-01T00:00:00Z\"", "null", "1577836800"] {
        assert_eq!(answer_with_expiry(expiry, &extra).await, None, "{expiry}");
    }
}
