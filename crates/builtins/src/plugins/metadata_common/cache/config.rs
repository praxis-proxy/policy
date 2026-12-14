// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_yaml::Value as YamlValue;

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
    pub(crate) store: Option<YamlValue>,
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
            validate_store_config(store)?;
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
        self.store
            .as_ref()?
            .get("hmac_secret")
            .and_then(YamlValue::as_str)
    }
}

fn validate_store_config(value: &YamlValue) -> Result<(), String> {
    let YamlValue::Mapping(fields) = value else {
        return Err("`cache.store` must be a mapping".to_owned());
    };
    let allowed = [
        "kind",
        "hmac_secret",
        "endpoint",
        "tls",
        "username",
        "password",
        "key_prefix",
        "connect_timeout_ms",
        "command_timeout_ms",
    ];
    for key in fields.keys().filter_map(YamlValue::as_str) {
        if !allowed.contains(&key) {
            return Err(format!("unknown `cache.store` field `{key}`"));
        }
    }
    if fields
        .get(YamlValue::String("kind".to_owned()))
        .and_then(YamlValue::as_str)
        != Some("valkey")
    {
        return Err("`cache.store.kind` must be `valkey`".to_owned());
    }
    let key = fields
        .get(YamlValue::String("hmac_secret".to_owned()))
        .and_then(YamlValue::as_str)
        .ok_or_else(|| "`cache.store.hmac_secret` must name a declared secret".to_owned())?;
    if key.trim().is_empty() {
        return Err("`cache.store.hmac_secret` must not be empty".to_owned());
    }
    if fields
        .get(YamlValue::String("endpoint".to_owned()))
        .and_then(YamlValue::as_str)
        .is_none_or(str::is_empty)
    {
        return Err("`cache.store.endpoint` is required".to_owned());
    }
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
