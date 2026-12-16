// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The cache key is the isolation boundary: two requests that may not share an
// answer must not share a key. Everything that can tell them apart is encoded,
// and a request missing any of it has no key and is not cached.

use std::collections::{BTreeMap, BTreeSet, HashSet};
#[cfg(feature = "valkey")]
use std::fmt::Write as _;
use std::sync::OnceLock;

use praxis_policy_apl_core::{AttributeBag, AttributeValue};
use praxis_policy_core::crypto::{hmac_sha256, random_bytes, sha256};
use praxis_policy_core::plugin::PluginConfig;
use serde_json::Value;
use zeroize::Zeroizing;

use super::config::{CacheConfig, Dimension};
use crate::plugins::metadata_common::request::{
    CompiledRequest, is_credential_reference, validate_reference_capabilities,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Changes with the encoding, so two encodings never meet.
const DOMAIN: &[u8] = b"ppe.metadata.cache.v2";

/// Keys mean nothing outside the process that made them.
static PROCESS_SECRET: OnceLock<Zeroizing<[u8; 32]>> = OnceLock::new();

/// An opaque cache key. Holds no request material.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(crate) struct CacheKey([u8; 32]);

/// What a source's keys are derived from, fixed at load.
pub(crate) struct KeySpec {
    attributes: BTreeSet<String>,
    credential_scoped: bool,
    exempt: BTreeMap<String, String>,
    /// Domain, instance and configuration, already encoded.
    prefix: Vec<u8>,
    principal: Dimension,
    secret: &'static [u8; 32],
    shared_hmac_secret: Option<String>,
    tenant: Dimension,
}

impl CacheKey {
    #[cfg(feature = "valkey")]
    pub(crate) fn hex(&self) -> String {
        let mut encoded = String::with_capacity(self.0.len() * 2);
        for byte in self.0 {
            let _ = write!(encoded, "{byte:02x}");
        }
        encoded
    }
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
impl CacheKey {
    pub(super) const fn test(id: u8) -> Self {
        Self([id; 32])
    }
}

impl KeySpec {
    /// Check that nothing the request depends on can be missing from its key.
    pub(crate) fn compile(
        config: &CacheConfig,
        request: &CompiledRequest,
        auth_secret: Option<&str>,
        plugin: &PluginConfig,
    ) -> Result<Self, String> {
        config.validate()?;
        validate_coverage(config, request)?;
        let credential_scoped = validate_credential_scope(&config.scope.credential, auth_secret)?;
        validate_attributes(config, &plugin.capabilities)?;
        let shared_hmac_secret = config.shared_hmac_secret().map(str::to_owned);
        if let Some(name) = &shared_hmac_secret {
            let capability = praxis_policy_core::host::secret_capability(name);
            if !plugin.capabilities.contains(&capability) {
                return Err(format!(
                    "`cache.store.hmac_secret` reads `{name}`, which requires capability `{capability}`"
                ));
            }
        }
        Ok(Self {
            attributes: config.key.clone(),
            credential_scoped,
            exempt: config.key_exempt.clone(),
            prefix: encode_prefix(plugin)?,
            principal: config.scope.principal.clone(),
            secret: process_secret()?,
            shared_hmac_secret,
            tenant: config.scope.tenant.clone(),
        })
    }

    /// The template references this source's keys do not cover.
    pub(crate) fn exempt(&self) -> &BTreeMap<String, String> {
        &self.exempt
    }

    pub(crate) fn shared_hmac_secret(&self) -> Option<&str> {
        self.shared_hmac_secret.as_deref()
    }

    #[cfg(feature = "valkey")]
    pub(crate) fn shared_namespace(&self) -> Result<String, String> {
        let digest = sha256(&self.prefix)
            .map_err(|_error| "could not derive the metadata cache namespace".to_owned())?;
        let mut namespace = String::with_capacity(digest.len() * 2);
        for byte in digest {
            let _ = write!(namespace, "{byte:02x}");
        }
        Ok(namespace)
    }

    /// The key for one request, or `None` when it must not be cached.
    ///
    /// `generation` is the outbound credential's, and `None` when it has no
    /// reliable one.
    pub(crate) fn derive(
        &self,
        bag: &AttributeBag,
        generation: Option<u64>,
        shared_hmac_secret: Option<&str>,
        credential_value: Option<&str>,
    ) -> Option<CacheKey> {
        let secret = match &self.shared_hmac_secret {
            Some(_) => shared_hmac_secret?.as_bytes(),
            None => self.secret.as_slice(),
        };
        let mut encoder = Encoder(Zeroizing::new(self.prefix.clone()));
        encoder.dimension(&self.principal, bag)?;
        encoder.dimension(&self.tenant, bag)?;
        if self.credential_scoped {
            encoder.bytes(&generation?.to_be_bytes());
            if self.shared_hmac_secret.is_some() {
                let credential = credential_value?;
                encoder.bytes(&hmac_sha256(secret, credential.as_bytes()).ok()?);
            }
        } else {
            encoder.bytes(&[]);
        }
        for attribute in &self.attributes {
            encoder.bytes(attribute.as_bytes());
            encoder.value(bag.get(attribute)?)?;
        }
        hmac_sha256(secret, &encoder.0).ok().map(CacheKey)
    }
}

// -----------------------------------------------------------------------------
// Load-time validation
// -----------------------------------------------------------------------------

fn validate_coverage(config: &CacheConfig, request: &CompiledRequest) -> Result<(), String> {
    if request.uses_credential_interpolation() {
        return Err(
            "`cache` cannot be combined with credential interpolation, which has no stable credential generation"
                .to_owned(),
        );
    }
    for reference in request.references() {
        if !config.key.contains(reference) && !config.key_exempt.contains_key(reference) {
            return Err(format!(
                "template reference `{reference}` varies the request; add it to `cache.key`, or to `cache.key_exempt` with a reason"
            ));
        }
    }
    for reference in config.key_exempt.keys() {
        if !request.references().contains(reference) {
            return Err(format!(
                "`cache.key_exempt` names `{reference}`, which no template references"
            ));
        }
    }
    Ok(())
}

/// Whether keys follow the outbound credential.
fn validate_credential_scope(
    declared: &Dimension,
    auth_secret: Option<&str>,
) -> Result<bool, String> {
    match (declared.attribute(), auth_secret) {
        (Some(path), Some(secret)) if path.strip_prefix("secret.") == Some(secret) => Ok(true),
        (_, Some(secret)) => Err(format!(
            "`cache.scope.credential` must be `secret.{secret}`, the credential `auth` attaches"
        )),
        (Some(path), None) => Err(format!(
            "`cache.scope.credential` names `{path}`, but the source attaches no credential"
        )),
        (None, None) => Ok(false),
    }
}

fn validate_attributes(config: &CacheConfig, capabilities: &HashSet<String>) -> Result<(), String> {
    let mut attributes = config.key.clone();
    attributes.extend(
        [&config.scope.principal, &config.scope.tenant]
            .into_iter()
            .filter_map(|dimension| dimension.attribute().map(str::to_owned)),
    );
    if let Some(credential) = attributes
        .iter()
        .find(|attribute| is_credential_reference(attribute))
    {
        return Err(format!(
            "`cache` cannot key on `{credential}`, which carries a credential"
        ));
    }
    validate_reference_capabilities(&attributes, capabilities)
}

// -----------------------------------------------------------------------------
// Canonical encoding
// -----------------------------------------------------------------------------

/// Length-delimited and typed, so distinct inputs never share an encoding.
struct Encoder(Zeroizing<Vec<u8>>);

impl Encoder {
    fn tag(&mut self, tag: u8) {
        self.0.push(tag);
    }

    fn bytes(&mut self, bytes: &[u8]) {
        let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.0.extend_from_slice(&length.to_be_bytes());
        self.0.extend_from_slice(bytes);
    }

    fn dimension(&mut self, dimension: &Dimension, bag: &AttributeBag) -> Option<()> {
        match dimension {
            Dimension::Invariant(_) => {
                self.tag(0);
                Some(())
            },
            Dimension::Attribute(attribute) => {
                let value = bag.get(attribute)?;
                // An empty identity is an unknown one.
                if matches!(value, AttributeValue::String(value) if value.trim().is_empty()) {
                    return None;
                }
                self.tag(1);
                self.bytes(attribute.as_bytes());
                self.value(value)
            },
        }
    }

    fn value(&mut self, value: &AttributeValue) -> Option<()> {
        match value {
            AttributeValue::Bool(value) => {
                self.tag(1);
                self.tag(u8::from(*value));
            },
            AttributeValue::Int(value) => {
                self.tag(2);
                self.0.extend_from_slice(&value.to_be_bytes());
            },
            AttributeValue::Float(value) => {
                self.tag(3);
                self.0.extend_from_slice(&value.to_bits().to_be_bytes());
            },
            AttributeValue::String(value) => {
                self.tag(4);
                self.bytes(value.as_bytes());
            },
            AttributeValue::StringSet(values) => {
                self.tag(5);
                let values: BTreeSet<_> = values.iter().collect();
                self.count(values.len());
                for value in values {
                    self.bytes(value.as_bytes());
                }
            },
            AttributeValue::NonScalar => return None,
        }
        Some(())
    }

    fn json(&mut self, value: &Value) {
        match value {
            Value::Null => self.tag(0),
            Value::Bool(value) => {
                self.tag(1);
                self.tag(u8::from(*value));
            },
            Value::Number(value) => {
                self.tag(2);
                self.bytes(value.to_string().as_bytes());
            },
            Value::String(value) => {
                self.tag(3);
                self.bytes(value.as_bytes());
            },
            Value::Array(values) => {
                self.tag(4);
                self.count(values.len());
                for value in values {
                    self.json(value);
                }
            },
            Value::Object(values) => {
                self.tag(5);
                self.count(values.len());
                for (key, value) in values.iter().collect::<BTreeMap<_, _>>() {
                    self.bytes(key.as_bytes());
                    self.json(value);
                }
            },
        }
    }

    fn count(&mut self, count: usize) {
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        self.0.extend_from_slice(&count.to_be_bytes());
    }
}

/// Everything about the instance that no request changes.
fn encode_prefix(plugin: &PluginConfig) -> Result<Vec<u8>, String> {
    let mut config = Encoder(Zeroizing::default());
    config.json(plugin.config.as_ref().unwrap_or(&Value::Null));
    for capability in plugin.capabilities.iter().collect::<BTreeSet<_>>() {
        config.bytes(capability.as_bytes());
    }
    let fingerprint =
        sha256(&config.0).map_err(|error| format!("`cache` cannot be keyed: {error}"))?;
    let mut prefix = Encoder(Zeroizing::default());
    prefix.bytes(DOMAIN);
    prefix.bytes(plugin.kind.as_bytes());
    prefix.bytes(plugin.name.as_bytes());
    prefix.bytes(&fingerprint);
    Ok(prefix.0.to_vec())
}

fn process_secret() -> Result<&'static [u8; 32], String> {
    if let Some(secret) = PROCESS_SECRET.get() {
        return Ok(secret);
    }
    let mut secret = Zeroizing::new([0_u8; 32]);
    random_bytes(secret.as_mut_slice())
        .map_err(|error| format!("`cache` cannot be keyed: {error}"))?;
    hmac_sha256(secret.as_slice(), DOMAIN)
        .map_err(|error| format!("`cache` cannot be keyed: {error}"))?;
    Ok(PROCESS_SECRET.get_or_init(|| secret))
}

#[cfg(all(test, feature = "crypto-rustcrypto"))]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use std::collections::HashMap;

    use serde_json::json;

    use super::super::tests::cache_config;
    use super::*;

    #[test]
    fn every_input_that_can_change_the_answer_changes_the_key() {
        let base = || Fixture::default();
        let reference = base().derive().expect("a complete request has a key");
        assert!(base().derive() == Some(reference), "keys are deterministic");
        for (name, fixture) in [
            ("principal", base().attribute("subject.id", "bob")),
            ("tenant", base().attribute("claim.tenant", "other")),
            ("attribute", base().attribute("meta.entity_name", "other")),
            ("generation", base().generation(Some(1))),
            ("instance", base().instance("another")),
            ("config", base().timeout(1_400)),
            ("capabilities", base().capability("read_headers")),
        ] {
            let key = fixture.derive().expect("a key");
            assert!(key != reference, "{name} must partition the cache");
        }
    }

    #[test]
    fn shared_keys_partition_on_generation_and_credential_material() {
        let shared = || {
            Fixture::default()
                .cache(json!({
                    "store": {
                        "kind": "valkey",
                        "endpoint": "localhost:6379",
                        "hmac_secret": "metadata-cache-hmac"
                    }
                }))
                .capability("read_secret:metadata-cache-hmac")
        };
        let derive = |fixture: Fixture, hmac: &str, credential: &str| {
            let mut bag = AttributeBag::new();
            for (name, value) in &fixture.attributes {
                bag.set(name, value.clone());
            }
            fixture.compile().expect("shared cache compiles").derive(
                &bag,
                fixture.generation,
                Some(hmac),
                Some(credential),
            )
        };

        let key =
            derive(shared(), "stable-cache-key", "source-token-v1").expect("complete shared key");
        assert!(
            derive(shared(), "stable-cache-key", "source-token-v1") == Some(key),
            "separate processes with equal inputs derive the same shared key"
        );
        for (name, fixture, hmac, credential) in [
            (
                "HMAC secret",
                shared(),
                "rotated-cache-key",
                "source-token-v1",
            ),
            (
                "credential",
                shared(),
                "stable-cache-key",
                "source-token-v2",
            ),
            (
                "generation",
                shared().generation(Some(1)),
                "stable-cache-key",
                "source-token-v1",
            ),
        ] {
            let changed = derive(fixture, hmac, credential)
                .expect("each valid rotation case derives a cache key");
            assert!(changed != key, "{name} changes the shared key");
        }
    }

    #[test]
    #[cfg(feature = "valkey")]
    fn shared_namespaces_partition_on_instance_and_configuration() {
        let namespace = Fixture::default()
            .compile()
            .expect("base key spec")
            .shared_namespace()
            .expect("base namespace");
        for fixture in [
            Fixture::default().instance("another"),
            Fixture::default().timeout(1_400),
            Fixture::default().capability("read_headers"),
        ] {
            assert_ne!(
                fixture
                    .compile()
                    .expect("key spec")
                    .shared_namespace()
                    .expect("namespace"),
                namespace,
                "instance, config, and capabilities are isolated"
            );
        }
    }

    #[test]
    fn an_unknown_partition_has_no_key() {
        for (name, fixture) in [
            ("principal", Fixture::default().without("subject.id")),
            (
                "blank principal",
                Fixture::default().attribute("subject.id", " "),
            ),
            ("tenant", Fixture::default().without("claim.tenant")),
            ("attribute", Fixture::default().without("meta.entity_name")),
            ("generation", Fixture::default().generation(None)),
            (
                "non-scalar",
                Fixture::default().value("meta.entity_name", AttributeValue::NonScalar),
            ),
        ] {
            assert!(fixture.derive().is_none(), "{name} must bypass the cache");
        }
    }

    #[test]
    fn attributes_do_not_concatenate_into_one_another() {
        let samples = [
            "", "a", "ab", "b", "a\0", "\0a", "a,b", "\u{1}", "0", "true",
        ];
        let mut seen = HashMap::new();
        for principal in samples.iter().filter(|value| !value.trim().is_empty()) {
            for tenant in samples.iter().filter(|value| !value.trim().is_empty()) {
                for name in samples {
                    let key = Fixture::default()
                        .attribute("subject.id", principal)
                        .attribute("claim.tenant", tenant)
                        .attribute("meta.entity_name", name)
                        .derive()
                        .expect("a key");
                    let tuple = (*principal, *tenant, name);
                    assert_eq!(seen.insert(key.0, tuple), None, "{tuple:?} collides");
                }
            }
        }
    }

    #[test]
    fn values_of_different_types_never_share_a_key() {
        let set = |values: &[&str]| {
            AttributeValue::StringSet(values.iter().map(|value| (*value).to_owned()).collect())
        };
        let values = [
            AttributeValue::Bool(true),
            AttributeValue::Bool(false),
            AttributeValue::Int(1),
            AttributeValue::Int(0),
            AttributeValue::Float(1.0),
            AttributeValue::String("1".to_owned()),
            AttributeValue::String("true".to_owned()),
            AttributeValue::String(String::new()),
            set(&[]),
            set(&[""]),
            set(&["1"]),
            set(&["a", "b"]),
            set(&["ab"]),
            set(&["a", "b", ""]),
            set(&["ab", "c"]),
            set(&["a", "bc"]),
            set(&["abc", ""]),
        ];
        let mut seen = HashMap::new();
        for value in values {
            let key = Fixture::default()
                .value("meta.entity_name", value.clone())
                .derive()
                .expect("a key");
            assert_eq!(
                seen.insert(key.0, value.clone()),
                None,
                "{value:?} collides"
            );
        }
        let ordered = Fixture::default().value("meta.entity_name", set(&["b", "a"]));
        assert!(
            ordered.derive()
                == Fixture::default()
                    .value("meta.entity_name", set(&["a", "b"]))
                    .derive(),
            "a set has no order"
        );
    }

    #[test]
    fn configuration_order_does_not_change_the_key() {
        let encode = |value: &str| {
            let plugin = PluginConfig {
                config: Some(serde_json::from_str(value).expect("JSON")),
                ..PluginConfig::default()
            };
            encode_prefix(&plugin).expect("prefix")
        };
        assert_eq!(
            encode(r#"{"a":1,"b":{"c":2,"d":3}}"#),
            encode(r#"{"b":{"d":3,"c":2},"a":1}"#)
        );
        for other in [
            r#"{"a":1,"b":{"c":2}}"#,
            r#"{"a":"1","b":{"c":2,"d":3}}"#,
            "[]",
            "{}",
        ] {
            assert_ne!(
                encode(r#"{"a":1,"b":{"c":2,"d":3}}"#),
                encode(other),
                "{other}"
            );
        }
    }

    #[test]
    fn invariant_dimensions_need_no_attribute() {
        let invariant = json!({"invariant": true, "reason": "one tenant"});
        let fixture = Fixture::default()
            .cache(json!({"scope": {
                "principal": "subject.id",
                "tenant": invariant,
                "credential": "secret.source-key"
            }}))
            .without("claim.tenant");
        assert!(fixture.derive().is_some());
    }

    #[test]
    fn incomplete_declarations_fail_at_load() {
        let scope = |overrides: Value| {
            let mut scope = json!({
                "principal": "subject.id",
                "tenant": "claim.tenant",
                "credential": "secret.source-key"
            });
            scope
                .as_object_mut()
                .expect("scope")
                .extend(overrides.as_object().expect("overrides").clone());
            json!({"scope": scope})
        };
        for (cache, reason) in [
            (json!({"key": ["subject.id"]}), "meta.entity_name"),
            (
                json!({"key": ["subject.id"], "key_exempt": {"meta.entity_name": " "}}),
                "no reason",
            ),
            (json!({"key_exempt": {"meta.entity_name": "why"}}), "both"),
            (
                json!({"key_exempt": {"meta.entity_type": "why"}}),
                "no template references",
            ),
            (
                json!({"key": ["meta.entity_name", "http.request_headers.cookie"]}),
                "carries a credential",
            ),
            (
                json!({"key": ["meta.entity_name", "http.authorization.credentials"]}),
                "carries a credential",
            ),
            (
                json!({"key": ["meta.entity_name", "http.request_headers.x-team"]}),
                "read_headers",
            ),
            (scope(json!({"principal": ""})), "scope.principal"),
            (
                scope(json!({"tenant": {"invariant": true, "reason": ""}})),
                "scope.tenant",
            ),
            (
                scope(json!({"tenant": {"invariant": false, "reason": "r"}})),
                "scope.tenant",
            ),
            (
                scope(json!({"credential": "secret.other"})),
                "secret.source-key",
            ),
            (
                scope(json!({"credential": {"invariant": true, "reason": "r"}})),
                "secret.source-key",
            ),
            (json!({"max_bytes": 0}), "max_bytes"),
            (json!({"max_entries": 0}), "max_entries"),
            (json!({"ttl_seconds": 0}), "ttl_seconds"),
            (json!({"ttl_seconds": 86_401}), "ttl_seconds"),
        ] {
            let error = Fixture::default()
                .cache(cache.clone())
                .compile()
                .err()
                .expect("the declaration is incomplete");
            assert!(error.contains(reason), "{cache}: {error}");
        }
        for (secret, credential) in [
            (None, json!("secret.source-key")),
            (Some("source-key"), json!("subject.id")),
        ] {
            let mut fixture = Fixture::default().cache(scope(json!({"credential": credential})));
            fixture.secret = secret;
            assert!(fixture.compile().is_err(), "{secret:?} {credential}");
        }
        for missing in ["principal", "tenant", "credential"] {
            let mut dimensions = scope(json!({}))
                .pointer("/scope")
                .and_then(Value::as_object)
                .expect("scope")
                .clone();
            dimensions.remove(missing);
            let config = json!({"key": [], "scope": dimensions});
            assert!(
                serde_json::from_value::<CacheConfig>(config).is_err(),
                "{missing} must be declared"
            );
        }
    }

    #[test]
    fn credential_interpolation_cannot_be_cached() {
        let fixture = Fixture {
            request: json!({
                "method": "GET",
                "url": "https://metadata.example",
                "path_segments": ["{meta.entity_name}"],
                "headers": {"x-t": "{http.request_headers.authorization}"}
            }),
            ..Fixture::default()
        };
        let request = serde_json::from_value(fixture.request.clone()).expect("request");
        let capabilities = fixture
            .plugin
            .capabilities
            .iter()
            .cloned()
            .chain(["read_headers".to_owned()])
            .collect();
        let compiled = CompiledRequest::compile(
            &request,
            &capabilities,
            true,
            &BTreeSet::from(["request.headers.x-t".to_owned()]),
        )
        .expect("interpolation is approved");
        let error = KeySpec::compile(
            &cache_config(&fixture.cache),
            &compiled,
            fixture.secret,
            &fixture.plugin,
        )
        .err()
        .expect("no stable generation");
        assert!(error.contains("credential interpolation"), "{error}");
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    struct Fixture {
        attributes: HashMap<String, AttributeValue>,
        cache: Value,
        generation: Option<u64>,
        plugin: PluginConfig,
        request: Value,
        secret: Option<&'static str>,
    }

    impl Default for Fixture {
        fn default() -> Self {
            let text = |value: &str| AttributeValue::String(value.to_owned());
            Self {
                attributes: HashMap::from([
                    ("subject.id".to_owned(), text("alice")),
                    ("claim.tenant".to_owned(), text("acme")),
                    ("meta.entity_name".to_owned(), text("report")),
                ]),
                cache: json!({}),
                generation: Some(0),
                plugin: PluginConfig {
                    name: "source".to_owned(),
                    capabilities: ["perform_http", "read_subject", "read_claims"]
                        .map(str::to_owned)
                        .into(),
                    config: Some(json!({"request": {"attempt_timeout_milliseconds": 1_500}})),
                    ..PluginConfig::default()
                },
                request: json!({
                    "method": "GET",
                    "url": "https://metadata.example",
                    "path_segments": ["{meta.entity_name}"]
                }),
                secret: Some("source-key"),
            }
        }
    }

    impl Fixture {
        fn attribute(self, name: &str, value: &str) -> Self {
            self.value(name, AttributeValue::String(value.to_owned()))
        }

        fn cache(mut self, cache: Value) -> Self {
            self.cache = cache;
            self
        }

        fn capability(mut self, capability: &str) -> Self {
            self.plugin.capabilities.insert(capability.to_owned());
            self
        }

        fn generation(mut self, generation: Option<u64>) -> Self {
            self.generation = generation;
            self
        }

        fn instance(mut self, name: &str) -> Self {
            name.clone_into(&mut self.plugin.name);
            self
        }

        fn timeout(mut self, milliseconds: u64) -> Self {
            self.plugin.config =
                Some(json!({"request": {"attempt_timeout_milliseconds": milliseconds}}));
            self
        }

        fn value(mut self, name: &str, value: AttributeValue) -> Self {
            self.attributes.insert(name.to_owned(), value);
            self
        }

        fn without(mut self, name: &str) -> Self {
            self.attributes.remove(name);
            self
        }

        fn compile(&self) -> Result<KeySpec, String> {
            let request = serde_json::from_value(self.request.clone()).expect("request");
            let compiled = CompiledRequest::compile(
                &request,
                &self.plugin.capabilities,
                false,
                &BTreeSet::new(),
            )?;
            KeySpec::compile(
                &cache_config(&self.cache),
                &compiled,
                self.secret,
                &self.plugin,
            )
        }

        fn derive(&self) -> Option<CacheKey> {
            let mut bag = AttributeBag::new();
            for (name, value) in &self.attributes {
                bag.set(name, value.clone());
            }
            self.compile()
                .expect("compiles")
                .derive(&bag, self.generation, None, None)
        }
    }
}
