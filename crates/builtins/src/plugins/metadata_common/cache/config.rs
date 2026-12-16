// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
#[cfg(feature = "valkey")]
use serde_yaml::Value as YamlValue;

#[cfg(feature = "valkey")]
use crate::session::valkey::ValkeyConfig;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

const DEFAULT_MAX_BYTES: usize = 67_108_864; // 64 MiB
const HARD_MAX_BYTES: usize = 1_073_741_824; // 1 GiB
const DEFAULT_MAX_ENTRY_BYTES: usize = 1_048_576; // 1 MiB
const DEFAULT_MAX_ENTRIES: usize = 10_000;
const HARD_MAX_ENTRIES: usize = 1_000_000;
const DEFAULT_TTL_SECONDS: u64 = 30;
const HARD_MAX_TTL_SECONDS: u64 = 86_400; // one day
const HARD_MAX_STALE_SECONDS: u64 = 86_400; // one day
const VOLATILE_MAX_TTL_SECONDS: u64 = 30;

fn default_max_bytes() -> usize {
    DEFAULT_MAX_BYTES
}

fn default_max_entries() -> usize {
    DEFAULT_MAX_ENTRIES
}

fn default_max_entry_bytes() -> usize {
    DEFAULT_MAX_ENTRY_BYTES
}

fn default_ttl_seconds() -> u64 {
    DEFAULT_TTL_SECONDS
}

// -----------------------------------------------------------------------------
// Configuration
// -----------------------------------------------------------------------------

/// A response cache. A source without this block caches nothing.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CacheConfig {
    /// Attributes that distinguish one request from another.
    pub(crate) key: BTreeSet<String>,
    /// Template references left out of `key`, each with a reason.
    #[serde(default)]
    pub(crate) key_exempt: BTreeMap<String, String>,
    #[serde(default = "default_max_bytes")]
    pub(crate) max_bytes: usize,
    #[serde(default = "default_max_entry_bytes")]
    pub(crate) max_entry_bytes: usize,
    #[serde(default = "default_max_entries")]
    pub(crate) max_entries: usize,
    #[serde(default)]
    pub(crate) on_oversize: OversizeBehavior,
    /// Optional shared store configuration. Without it, entries are local.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) store: Option<CacheStoreConfig>,
    pub(crate) scope: ScopeConfig,
    #[serde(default = "default_ttl_seconds")]
    ttl_seconds: u64,
    /// Honor an eligible upstream `Cache-Control: max-age` as a tighter bound.
    #[serde(default = "default_true")]
    pub(crate) respect_cache_control: bool,
    /// How long a last-good value may be used after freshness expires.
    #[serde(default)]
    pub(crate) max_stale_seconds: u64,
    /// The source varies on something the request does not carry.
    #[serde(default)]
    volatile: bool,
}

/// Disposition when a successful projected value exceeds the entry bound.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OversizeBehavior {
    /// Publish the complete value and bypass this cache insertion.
    #[default]
    BypassCache,
    /// Return a normalized response-size error without publishing a value.
    Reject,
}

/// Who a retained response may be reused for. Every dimension is declared.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScopeConfig {
    pub(crate) credential: Dimension,
    pub(crate) principal: Dimension,
    pub(crate) tenant: Dimension,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum Dimension {
    Attribute(String),
    Invariant(Invariant),
}

/// A dimension the source's answers cannot vary on.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Invariant {
    invariant: bool,
    reason: String,
}

impl CacheConfig {
    pub(crate) fn validate(&self) -> Result<(), String> {
        validate_bound("cache.max_bytes", self.max_bytes, HARD_MAX_BYTES)?;
        validate_bound(
            "cache.max_entry_bytes",
            self.max_entry_bytes,
            HARD_MAX_BYTES,
        )?;
        validate_bound("cache.max_entries", self.max_entries, HARD_MAX_ENTRIES)?;
        if let Some(store) = &self.store {
            match store {
                CacheStoreConfig::Valkey(config) => config.validate()?,
            }
        }
        if !(1..=HARD_MAX_TTL_SECONDS).contains(&self.ttl_seconds) {
            return Err(format!(
                "`cache.ttl_seconds` must be between 1 and {HARD_MAX_TTL_SECONDS}"
            ));
        }
        if self.max_stale_seconds > HARD_MAX_STALE_SECONDS {
            return Err(format!(
                "`cache.max_stale_seconds` must not exceed {HARD_MAX_STALE_SECONDS}"
            ));
        }
        if self.volatile && self.max_stale_seconds != 0 {
            return Err("volatile caches cannot serve stale values".to_owned());
        }
        for (reference, reason) in &self.key_exempt {
            if reason.trim().is_empty() {
                return Err(format!(
                    "`cache.key_exempt` gives no reason for `{reference}`"
                ));
            }
            if self.key.contains(reference) {
                return Err(format!(
                    "`{reference}` is in both `cache.key` and `cache.key_exempt`"
                ));
            }
        }
        for (name, dimension) in self.scope.dimensions() {
            dimension.validate(name)?;
        }
        Ok(())
    }

    /// How long a response may be reused, in seconds.
    pub(crate) fn ttl_seconds(&self) -> u64 {
        if self.volatile {
            self.ttl_seconds.min(VOLATILE_MAX_TTL_SECONDS)
        } else {
            self.ttl_seconds
        }
    }

    pub(crate) fn shared_hmac_secret(&self) -> Option<&str> {
        match self.store.as_ref()? {
            CacheStoreConfig::Valkey(config) => Some(&config.hmac_secret),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum CacheStoreConfig {
    Valkey(ValkeyCacheStoreConfig),
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ValkeyCacheStoreConfig {
    hmac_secret: String,
    endpoint: String,
    #[serde(default)]
    tls: bool,
    username: Option<String>,
    password: Option<ValkeyPasswordConfig>,
    key_prefix: Option<String>,
    connect_timeout_ms: Option<u64>,
    command_timeout_ms: Option<u64>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum ValkeyPasswordConfig {
    Inline(String),
    Env(ValkeyEnvPassword),
    File(ValkeyFilePassword),
}

impl std::fmt::Debug for ValkeyPasswordConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inline(_) => f.write_str("Inline([REDACTED])"),
            Self::Env(source) => f.debug_struct("Env").field("env", &source.env).finish(),
            Self::File(source) => f.debug_struct("File").field("file", &source.file).finish(),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ValkeyEnvPassword {
    env: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ValkeyFilePassword {
    file: std::path::PathBuf,
}

impl std::fmt::Debug for ValkeyCacheStoreConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValkeyCacheStoreConfig")
            .field("hmac_secret", &"[REDACTED]")
            .field("endpoint", &"[REDACTED]")
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("key_prefix", &self.key_prefix)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("command_timeout_ms", &self.command_timeout_ms)
            .finish()
    }
}

impl ValkeyCacheStoreConfig {
    #[cfg(feature = "valkey")]
    pub(crate) fn valkey_config(&self) -> Result<ValkeyConfig, String> {
        let mut fields = serde_yaml::Mapping::new();
        insert_yaml(&mut fields, "endpoint", &self.endpoint)?;
        insert_yaml(&mut fields, "tls", &self.tls)?;
        if let Some(username) = &self.username {
            insert_yaml(&mut fields, "username", username)?;
        }
        if let Some(password) = &self.password {
            let value = match password {
                ValkeyPasswordConfig::Inline(secret) => YamlValue::String(secret.clone()),
                ValkeyPasswordConfig::Env(source) => {
                    YamlValue::Mapping(serde_yaml::Mapping::from_iter([(
                        YamlValue::String("env".to_owned()),
                        YamlValue::String(source.env.clone()),
                    )]))
                },
                ValkeyPasswordConfig::File(source) => {
                    YamlValue::Mapping(serde_yaml::Mapping::from_iter([(
                        YamlValue::String("file".to_owned()),
                        YamlValue::String(source.file.to_string_lossy().into_owned()),
                    )]))
                },
            };
            fields.insert(YamlValue::String("password".to_owned()), value);
        }
        insert_yaml(
            &mut fields,
            "key_prefix",
            self.key_prefix.as_deref().unwrap_or("metadata:v1"),
        )?;
        if let Some(timeout) = self.connect_timeout_ms {
            insert_yaml(&mut fields, "connect_timeout_ms", &timeout)?;
        }
        if let Some(timeout) = self.command_timeout_ms {
            insert_yaml(&mut fields, "command_timeout_ms", &timeout)?;
        }
        let value = YamlValue::Mapping(fields);
        ValkeyConfig::from_value(&value)
            .map_err(|error| format!("invalid metadata cache Valkey config: {error}"))
    }

    #[cfg(feature = "valkey")]
    pub(crate) fn key_prefix(&self) -> &str {
        self.key_prefix.as_deref().unwrap_or("metadata:v1")
    }

    fn validate(&self) -> Result<(), String> {
        if self.hmac_secret.trim().is_empty() {
            return Err("`cache.store.hmac_secret` must name a declared secret".to_owned());
        }
        if self.endpoint.trim().is_empty() {
            return Err("`cache.store.endpoint` is required".to_owned());
        }
        if self
            .key_prefix
            .as_deref()
            .is_some_and(|prefix| prefix.trim().is_empty())
        {
            return Err("`cache.store.key_prefix` must not be empty".to_owned());
        }
        Ok(())
    }
}

#[cfg(feature = "valkey")]
fn insert_yaml<T: serde::Serialize + ?Sized>(
    fields: &mut serde_yaml::Mapping,
    key: &str,
    value: &T,
) -> Result<(), String> {
    let value = serde_yaml::to_value(value)
        .map_err(|_error| "Valkey configuration could not be prepared".to_owned())?;
    fields.insert(YamlValue::String(key.to_owned()), value);
    Ok(())
}

const fn default_true() -> bool {
    true
}

impl ScopeConfig {
    fn dimensions(&self) -> [(&'static str, &Dimension); 3] {
        [
            ("credential", &self.credential),
            ("principal", &self.principal),
            ("tenant", &self.tenant),
        ]
    }
}

impl Dimension {
    pub(crate) fn attribute(&self) -> Option<&str> {
        match self {
            Self::Attribute(attribute) => Some(attribute),
            Self::Invariant(_) => None,
        }
    }

    fn validate(&self, name: &str) -> Result<(), String> {
        match self {
            Self::Attribute(attribute) if attribute.trim().is_empty() => {
                Err(format!("`cache.scope.{name}` must name an attribute"))
            },
            Self::Invariant(declared)
                if !declared.invariant || declared.reason.trim().is_empty() =>
            {
                Err(format!(
                    "`cache.scope.{name}` must name an attribute, or set `invariant: true` with a reason"
                ))
            },
            Self::Attribute(_) | Self::Invariant(_) => Ok(()),
        }
    }
}

fn validate_bound(name: &str, value: usize, hard: usize) -> Result<(), String> {
    if !(1..=hard).contains(&value) {
        return Err(format!("`{name}` must be between 1 and {hard}"));
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "tests assert fixed valid and invalid YAML fixtures"
)]
mod tests {
    use super::*;

    #[test]
    fn shared_store_config_is_typed_and_debug_redacts_credentials() {
        let config: CacheStoreConfig = serde_yaml::from_str(
            "kind: valkey\nhmac_secret: cache-key-secret\nendpoint: localhost:6379\npassword: inline-secret\n",
        )
        .expect("valid Valkey cache config");
        let debug = format!("{config:?}");
        assert!(!debug.contains("cache-key-secret"), "{debug}");
        assert!(!debug.contains("inline-secret"), "{debug}");

        #[cfg(feature = "valkey")]
        {
            let CacheStoreConfig::Valkey(store) = config;
            assert_eq!(store.key_prefix(), "metadata:v1");
            store
                .valkey_config()
                .expect("connection settings use Valkey's shared validation");
        }
    }

    #[test]
    fn shared_store_config_rejects_unknown_fields() {
        let error = serde_yaml::from_str::<CacheStoreConfig>(
            "kind: valkey\nhmac_secret: cache-key-secret\nendpoint: localhost:6379\nkey_prefx: typo\n",
        )
        .expect_err("known store fields are typed");
        assert!(error.to_string().contains("key_prefx"));
    }
}
