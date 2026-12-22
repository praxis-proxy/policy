// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Record fields onto the identity slots, through the shared mapper.

use crate::support::{RecordFile, denial_code, file_config, hash, resolve_with_header, resolver};

#[tokio::test]
async fn a_record_fills_the_subject_slot() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n    groups: [reader, writer]\n    tenant: acme\n",
        hash("sk-oai-secret")
    ));
    let mut config = file_config(file.path(), None);
    config["claims"] = serde_json::json!({ "include": ["tenant"] });
    let resolver = resolver(config).expect("the config builds");

    let result = resolve_with_header(&resolver, "sk-oai-secret").await;

    let payload = result
        .modified_payload
        .expect("a resolved credential modifies the payload");
    let subject = payload.subject.expect("the subject slot is filled");
    assert_eq!(subject.id.as_deref(), Some("alice"));
    let mut roles: Vec<&str> = subject.roles.iter().map(String::as_str).collect();
    roles.sort_unstable();
    assert_eq!(roles, vec!["reader", "writer"]);
    assert_eq!(
        subject
            .claims
            .get("tenant")
            .and_then(serde_json::Value::as_str),
        Some("acme")
    );
}

/// The JWT default drops the registered claim names from the bag. A directory
/// record means its own thing by a field called `iss`, so this resolver clears
/// that list and the field survives.
#[tokio::test]
async fn a_record_field_named_like_a_jwt_claim_survives() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n    iss: maas-api\n",
        hash("sk-oai-secret")
    ));
    let resolver = resolver(file_config(file.path(), None)).expect("the config builds");

    let result = resolve_with_header(&resolver, "sk-oai-secret").await;

    let subject = result
        .modified_payload
        .expect("the payload is modified")
        .subject
        .expect("the subject slot is filled");
    assert_eq!(
        subject
            .claims
            .get("iss")
            .and_then(serde_json::Value::as_str),
        Some("maas-api"),
        "a record's own `iss` must not be dropped as though it were a JWT's"
    );
}

/// A policy gating on how an identity was established has to be told the
/// truth: the mapper's default attestor is `jwt`, which is not what this
/// resolver verified.
#[tokio::test]
async fn a_workload_records_this_resolver_as_its_attestor() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    workload_id: \"spiffe://corp.example/ns/prod/sa/batch\"\n",
        hash("sk-oai-secret")
    ));
    let mut config = file_config(file.path(), None);
    config["role"] = serde_json::Value::String("caller_workload".to_owned());
    config["record_map"] = serde_json::json!({ "workload": { "spiffe_id": "workload_id" } });
    let resolver = resolver(config).expect("the config builds");

    let result = resolve_with_header(&resolver, "sk-oai-secret").await;

    let workload = result
        .modified_payload
        .expect("the payload is modified")
        .caller_workload
        .expect("the workload slot is filled");
    assert_eq!(workload.attestor.as_deref(), Some("api_key"));
    assert_eq!(workload.trust_domain.as_deref(), Some("corp.example"));
}

/// A record the map cannot project denies, and says so as a mapping failure
/// rather than as an unknown credential: the credential was recognized.
#[tokio::test]
async fn a_record_missing_the_anchor_denies_as_a_mapping_failure() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    groups: [reader]\n",
        hash("sk-oai-secret")
    ));
    let resolver = resolver(file_config(file.path(), None)).expect("the config builds");

    let result = resolve_with_header(&resolver, "sk-oai-secret").await;

    assert_eq!(denial_code(&result).as_deref(), Some("auth.mapping_failed"));
}

/// A map with no section for the configured role projects nothing on every
/// request. That is a configuration fault, so it fails at load rather than
/// denying each caller with a message that names a record.
#[test]
fn a_map_with_no_section_for_the_role_fails_at_config_load() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n",
        hash("sk-oai-secret")
    ));
    let mut config = file_config(file.path(), None);
    config["role"] = serde_json::Value::String("client".to_owned());

    let error = resolver(config).expect_err("a map with no client section must not build");

    assert!(
        error.contains("no section for"),
        "the error must name the missing section: {error}"
    );
}

#[tokio::test]
async fn the_presented_credential_never_reaches_raw_credentials() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n",
        hash("sk-oai-secret")
    ));
    let resolver = resolver(file_config(file.path(), None)).expect("the config builds");

    let result = resolve_with_header(&resolver, "sk-oai-secret").await;

    let payload = result.modified_payload.expect("the payload is modified");
    assert!(
        payload.raw_credentials.is_none(),
        "the resolver must not stash the key for forwarding"
    );

    let subject = payload.subject.expect("the subject slot is filled");
    let projected = serde_json::to_string(&subject).expect("the subject serializes");
    assert!(
        !projected.contains("sk-oai-secret"),
        "the credential must not reach anything this resolver writes: {projected}"
    );
}

/// `role: client` is a supported setting, so the branch that fills the client
/// slot needs exercising rather than assuming it mirrors the subject one.
#[tokio::test]
async fn a_record_fills_the_client_slot() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    app: billing-service\n    scopes: [invoices.read]\n",
        hash("sk-oai-secret")
    ));
    let mut config = file_config(file.path(), None);
    config["role"] = serde_json::Value::String("client".to_owned());
    config["record_map"] = serde_json::json!({
        "client": { "client_id": "app", "authorized_scopes": "scopes" }
    });
    let resolver = resolver(config).expect("the config builds");

    let result = resolve_with_header(&resolver, "sk-oai-secret").await;

    let client = result
        .modified_payload
        .expect("the payload is modified")
        .client
        .expect("the client slot is filled");
    assert_eq!(client.client_id, "billing-service");
    assert_eq!(client.authorized_scopes, vec!["invoices.read"]);
}

/// A record the map cannot project fails the same way for every role, and the
/// message names which slot could not be filled.
#[tokio::test]
async fn a_mapping_failure_names_the_slot_for_each_role() {
    for (role, map) in [
        (
            "client",
            serde_json::json!({ "client": { "client_id": "absent" } }),
        ),
        (
            "caller_workload",
            serde_json::json!({ "workload": { "spiffe_id": "absent" } }),
        ),
    ] {
        let file = RecordFile::write(&format!(
            "keys:\n  - hash: \"{}\"\n    user: alice\n",
            hash("sk-oai-secret")
        ));
        let mut config = file_config(file.path(), None);
        config["role"] = serde_json::Value::String(role.to_owned());
        config["record_map"] = map;
        let resolver = resolver(config).expect("the config builds");

        let result = resolve_with_header(&resolver, "sk-oai-secret").await;

        assert_eq!(
            denial_code(&result).as_deref(),
            Some("auth.mapping_failed"),
            "role {role} must deny as a mapping failure"
        );
    }
}

/// Two automation jobs under one account map a per-key field to the session
/// id, so each keeps its own session-scoped taint history.
#[tokio::test]
async fn a_record_field_maps_to_the_session_id_and_separates_sessions() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: ci\n    job: nightly\n  - hash: \"{}\"\n    user: ci\n    job: release\n",
        hash("sk-nightly"),
        hash("sk-release")
    ));
    let mut config = file_config(file.path(), None);
    config["record_map"]["subject"]["session_id"] = serde_json::json!("job");
    let resolver = resolver(config).expect("the config builds");

    let mut keys = Vec::new();
    for (key, job) in [("sk-nightly", "nightly"), ("sk-release", "release")] {
        let subject = resolve_with_header(&resolver, key)
            .await
            .modified_payload
            .expect("the payload is modified")
            .subject
            .expect("the subject slot is filled");
        assert_eq!(subject.id.as_deref(), Some("ci"));
        assert_eq!(subject.session_id.as_deref(), Some(job));
        let ext = praxis_policy_core::extensions::Extensions {
            security: Some(std::sync::Arc::new(
                praxis_policy_core::extensions::SecurityExtension {
                    subject: Some(subject),
                    ..Default::default()
                },
            )),
            ..Default::default()
        };
        let (store_key, source) =
            praxis_policy_apl_runtime::session_resolver::resolve_session(&ext)
                .expect("hashing succeeds")
                .expect("a session resolves");
        assert_eq!(
            source,
            praxis_policy_apl_runtime::session_resolver::SessionSource::Credential
        );
        keys.push(store_key);
    }
    assert_ne!(keys[0], keys[1], "one account, two jobs, two sessions");
}

/// The factory reports where the session id comes from without reading the
/// directory, so the engine can compare an override with its base at load.
#[test]
fn the_factory_reports_the_session_id_mapping_without_reading_the_directory() {
    use praxis_policy_builtins::plugins::identity_api_key::{ApiKeyIdentityFactory, KIND};
    use praxis_policy_core::factory::PluginFactory as _;
    use praxis_policy_core::plugin::PluginConfig;

    let mapping = |session_id: Option<&str>| {
        let mut block = file_config("/nonexistent/keys.yaml", None);
        if let Some(field) = session_id {
            block["record_map"]["subject"]["session_id"] = serde_json::json!(field);
        }
        ApiKeyIdentityFactory
            .session_id_mapping(&PluginConfig {
                name: "api-keys".into(),
                kind: KIND.into(),
                hooks: vec!["identity.resolve".to_owned()],
                config: Some(block),
                ..Default::default()
            })
            .expect("the settings are valid")
    };
    assert_eq!(mapping(None), None);
    assert!(mapping(Some("job")).is_some());
    assert_ne!(mapping(Some("job")), mapping(Some("team")));
}
