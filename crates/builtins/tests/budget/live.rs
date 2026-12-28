// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Live reads against a real Valkey, `#[ignore]`d so unit runs need no Docker.
// Uses `VALKEY_TEST_URL` when set, else a testcontainers `valkey/valkey`; with
// neither it fails, unless `VALKEY_TESTS_OPTIONAL=1` asks to skip.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "live test setup"
)]

use std::sync::Arc;

use metering_admission::{Identity, Resource, Subject as CrateSubject, build_admission_keys};
use praxis_policy_builtins::plugins::budget::backend::{
    AdmissionBackend as _, AdmissionIdentity, AdmissionState, ResourceDimensions, Subject,
    SubjectKind,
};
use praxis_policy_builtins::plugins::budget::config::Connection;
use praxis_policy_builtins::plugins::budget::metering::MeteringBackend;
use praxis_policy_builtins::plugins::budget::store::ValkeyFlagStore;
use testcontainers_modules::testcontainers::ContainerAsync;
use testcontainers_modules::testcontainers::runners::AsyncRunner as _;
use testcontainers_modules::valkey::{VALKEY_PORT, Valkey};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs Valkey: VALKEY_TEST_URL or Docker"]
async fn flags_written_under_the_crate_keys_are_read_verbatim() {
    let Some(target) = target().await else { return };
    let tenant = format!("budget-live-{}", std::process::id());
    let identity = AdmissionIdentity {
        subjects: vec![
            subject(SubjectKind::User, "alice"),
            subject(SubjectKind::Group, "research/eng"),
            subject(SubjectKind::Organization, "acme"),
        ],
        tenant: tenant.clone(),
    };
    let resource = ResourceDimensions {
        model: Some("gpt-4o".to_owned()),
        provider: Some("openai".to_owned()),
    };
    let backend = backend(&target.url);

    let empty = backend
        .check(&identity, &resource)
        .await
        .expect("an empty store reads");
    write_flag(&target.url, &identity, &resource, 1, "over").await;
    let over = backend
        .check(&identity, &resource)
        .await
        .expect("the over flag reads");
    write_flag(&target.url, &identity, &resource, 0, "deny").await;
    let denied = backend
        .check(&identity, &resource)
        .await
        .expect("the deny flag reads");

    assert!(
        empty.all_keys_missed && empty.state == AdmissionState::Allowed,
        "no flags read as a full-miss allow: {empty:?}"
    );
    assert_eq!(
        over.state,
        AdmissionState::Over,
        "the slash group's flag is found verbatim"
    );
    assert_eq!(
        denied.state,
        AdmissionState::Denied,
        "deny outranks over across levels"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

pub(super) struct Target {
    pub(super) url: String,
    _container: Option<ContainerAsync<Valkey>>,
}

pub(super) async fn target() -> Option<Target> {
    if let Ok(url) = std::env::var("VALKEY_TEST_URL") {
        return Some(Target {
            url,
            _container: None,
        });
    }
    match Valkey::default().start().await {
        Ok(node) => {
            let host = node.get_host().await.expect("container host");
            let port = node
                .get_host_port_ipv4(VALKEY_PORT)
                .await
                .expect("container port");
            Some(Target {
                url: format!("redis://{host}:{port}"),
                _container: Some(node),
            })
        },
        Err(error) if std::env::var("VALKEY_TESTS_OPTIONAL").as_deref() == Ok("1") => {
            eprintln!("SKIPPED: no Valkey available ({error})");
            None
        },
        Err(error) => panic!(
            "no Valkey: set VALKEY_TEST_URL, start Docker, or set \
                              VALKEY_TESTS_OPTIONAL=1 ({error})"
        ),
    }
}

fn backend(url: &str) -> MeteringBackend {
    let connection: Connection =
        serde_json::from_value(serde_json::json!({ "endpoint": url })).expect("connection parses");
    MeteringBackend::new(Arc::new(
        ValkeyFlagStore::new(&connection).expect("store builds"),
    ))
}

/// Writes `value` under the crate's `index`th key for this identity, as the
/// Metering Service would.
pub(super) async fn write_flag(
    url: &str,
    identity: &AdmissionIdentity,
    resource: &ResourceDimensions,
    index: usize,
    value: &str,
) {
    let crate_identity = Identity {
        subjects: identity
            .subjects
            .iter()
            .map(|s| CrateSubject {
                id: s.id.clone(),
                kind: s.kind.as_str().to_owned(),
            })
            .collect(),
        tenant: identity.tenant.clone(),
    };
    let crate_resource: Resource<'_> = [
        ("model", resource.model.as_deref()),
        ("provider", resource.provider.as_deref()),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some((name, value?)))
    .collect();
    let keys = build_admission_keys(&identity.tenant, &crate_identity, &crate_resource);
    let key = keys.all().get(index).expect("the key exists");

    let client = redis::Client::open(url).expect("client");
    let mut conn = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect");
    redis::cmd("SET")
        .arg(key)
        .arg(value)
        .query_async::<()>(&mut conn)
        .await
        .expect("SET");
}

pub(super) fn subject(kind: SubjectKind, id: &str) -> Subject {
    Subject {
        id: id.to_owned(),
        kind,
    }
}
