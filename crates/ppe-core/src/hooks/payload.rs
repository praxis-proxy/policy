// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// PluginPayload trait and Extensions stub.
//
// PluginPayload is the base trait for all hook payloads. Every payload
// implements it, giving the executor and registry a common bound for type
// safety.
//
// The trait is object-safe — the executor works with `Box<dyn PluginPayload>`
// instead of `Box<dyn Any>`, catching type errors at compile time.
// Downcasting to concrete types uses the `as_any()` method.
//
// Extensions is the typed container for all message extensions
// (security, delegation, HTTP, meta, etc.). It is always passed
// as a separate parameter to handlers — never inside the payload.
// This allows per-plugin capability filtering and independent
// modification without copying the payload.

use std::any::Any;
use std::fmt;

// Re-export Extensions and OwnedExtensions from the extensions module.
// These are the typed containers for all extension data. They live in
// extensions/container.rs but are re-exported here for backward
// compatibility with existing code that imports from hooks::payload.
pub use crate::extensions::{Extensions, Guarded, MetaExtension, OwnedExtensions, WriteToken};

/// Base trait for all hook payloads.
///
/// payload type in the framework implements this trait. The executor
/// and registry use `Box<dyn PluginPayload>` (not `Box<dyn Any>`)
/// for type-safe dispatch.
///
/// The trait is **object-safe** — it can be used behind `Box`, `&`,
/// and `Arc` without knowing the concrete type. This is achieved by
/// providing `clone_boxed()` instead of requiring `Clone` directly
/// (which is not object-safe), and `as_any()` / `as_any_mut()` for
/// downcasting to the concrete type when needed.
///
/// Payloads are:
/// - Cloneable via `clone_boxed()` — the executor uses this for COW
///   when a modifying plugin (Sequential or Transform) needs ownership.
/// - `Send + Sync` — payloads may be shared across threads for
///   Concurrent mode plugins.
/// - `'static` — payloads must be owned types (no borrowed references).
///
/// Extensions are **not** part of the payload. They are passed as a
/// separate `&Extensions` parameter to handlers.
///
/// # Examples
///
/// ```
/// use praxis_policy_core::hooks::payload::PluginPayload;
///
/// #[derive(Debug, Clone)]
/// struct RateLimitPayload {
///     client_id: String,
///     request_count: u64,
/// }
///
/// impl PluginPayload for RateLimitPayload {
///     fn clone_boxed(&self) -> Box<dyn PluginPayload> {
///         Box::new(self.clone())
///     }
///     fn as_any(&self) -> &dyn std::any::Any { self }
///     fn as_any_mut(&mut self) -> &mut dyn std::any::Any { self }
/// }
/// ```
pub trait PluginPayload: Send + Sync + 'static {
    /// Clone this payload into a new `Box<dyn PluginPayload>`.
    ///
    /// Used by the executor for copy-on-write: read-only modes borrow
    /// the payload, modifying modes receive a clone via this method.
    fn clone_boxed(&self) -> Box<dyn PluginPayload>;

    /// Downcast to a concrete type via `&dyn Any`.
    ///
    /// Used by typed handler wrappers to recover the concrete payload
    /// type from `Box<dyn PluginPayload>`.
    fn as_any(&self) -> &dyn Any;

    /// Downcast to a concrete type via `&mut dyn Any`.
    fn as_any_mut(&mut self) -> &mut dyn Any;

    /// Canonical bytes of this payload for content-addressed audit
    /// provenance, or `None` for a payload that cannot or should not be
    /// serialized, which is the default.
    ///
    /// The bytes feed a content hash and only the digest is kept, never the
    /// bytes, so a node's provenance is recorded without re-spilling content
    /// a redaction plugin exists to remove. Computed only when content
    /// provenance is enabled, so the default costs nothing.
    ///
    /// What a consumer may assume: `impl_plugin_payload!(_, audit_serialize)`
    /// derives this through [`canonical_audit_bytes`], which sorts object keys
    /// at every level, so identical content gives identical bytes across runs
    /// and processes and two equal digests mean the same content within a
    /// deployment.
    ///
    /// The sorting is explicit rather than inherited from `serde_json::Map`.
    /// This workspace resolves `serde_json` with `preserve_order`, so its
    /// `Map` keeps insertion order, and a payload holding a `HashMap` would
    /// otherwise serialize differently run to run and read as changed content
    /// when nothing changed.
    ///
    /// This is sorted-key JSON, not RFC 8785. Number formatting follows
    /// `serde_json` and is stable within a version but is not guaranteed
    /// across toolchains, so do not treat a digest as a cross-toolchain
    /// canonical form. A hand-written `audit_bytes` must preserve the same
    /// property or its hashes will not compare.
    fn audit_bytes(&self) -> Option<Vec<u8>> {
        None
    }
}

/// Canonical bytes for a serializable payload: JSON with object keys sorted
/// at every level.
///
/// Sorting cannot be left to `serde_json::Map`. This workspace resolves
/// `serde_json` with `preserve_order`, so a `Map` keeps insertion order and a
/// payload holding a `HashMap` would encode differently on each run. Two
/// digests of identical content would then differ, and a consumer would read
/// a change that never happened.
///
/// Returns `None` when the value does not serialize.
#[must_use]
pub fn canonical_audit_bytes<T: serde::Serialize>(value: &T) -> Option<Vec<u8>> {
    fn sort_keys(value: serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Object(map) => {
                let mut entries: Vec<(String, serde_json::Value)> = map.into_iter().collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                serde_json::Value::Object(
                    entries
                        .into_iter()
                        .map(|(k, v)| (k, sort_keys(v)))
                        .collect(),
                )
            },
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.into_iter().map(sort_keys).collect())
            },
            other => other,
        }
    }

    let value = serde_json::to_value(value).ok()?;
    serde_json::to_vec(&sort_keys(value)).ok()
}

/// The key audit content provenance digests a payload under.
///
/// Two digests are comparable only when taken under the same key, so every
/// digest names its key: `hmac-sha256:<key_id>:<hex>` for a keyed digest and
/// `sha256:<hex>` for an unkeyed one. A reader comparing digests across a key
/// rotation sees two key ids and knows not to compare them, rather than
/// reading the rotation as the content changing.
///
/// The key is deployment-scoped rather than per record so that equal content
/// gives equal digests across requests, which is what lets a reader spot the
/// same payload replayed. A per-record salt would keep the within-record
/// comparison and lose that.
#[derive(Debug, Clone)]
pub enum ContentKey {
    /// Plain SHA-256, chosen explicitly with `content_provenance_key: unkeyed`.
    ///
    /// Anyone holding a record can test a guess at the payload against it, so
    /// a short or templated message carrying a redacted value can be
    /// enumerated back out of the digest.
    Unkeyed,
    /// HMAC-SHA256 under an operator secret in `RustCrypto` builds. Read on
    /// every digest, so a refresh that rotates the secret takes effect without
    /// a reload.
    Keyed(crate::secrets::SecretRef),
}

/// The shortest secret accepted as a content provenance key: the HMAC-SHA256
/// block of strength. A shorter key is the weak point an attacker brute-forces
/// instead of the content.
pub const MIN_CONTENT_KEY_BYTES: usize = 32;

/// What the key id is the MAC of. Fixed, so the id is stable across restarts
/// and changes only when the key does.
const KEY_ID_LABEL: &[u8] = b"praxis-policy/content-provenance/key-id";

impl ContentKey {
    /// A keyed digest under `secret`.
    ///
    /// # Errors
    ///
    /// Returns a message naming the minimum when the secret is shorter than
    /// [`MIN_CONTENT_KEY_BYTES`].
    pub fn keyed(secret: crate::secrets::SecretRef) -> Result<Self, String> {
        validate_content_key(&secret.get())?;
        Ok(Self::Keyed(secret))
    }

    pub(crate) fn capture(&self) -> Result<CapturedContentKey, InvalidContentKey> {
        match self {
            Self::Unkeyed => Ok(CapturedContentKey::Unkeyed),
            Self::Keyed(secret) => {
                let snapshot = secret.snapshot();
                validate_content_key(snapshot.value()).map_err(|reason| InvalidContentKey {
                    generation: snapshot.generation(),
                    reason,
                })?;
                Ok(CapturedContentKey::Keyed(snapshot.into_value()))
            },
        }
    }

    /// Digest `bytes`, prefixed with the scheme and, for a keyed digest, the
    /// key id.
    ///
    /// `None` when the selected crypto provider cannot digest the bytes.
    /// Handled rather than asserted, since a panic here would take the request
    /// down over an audit field.
    #[must_use]
    pub fn digest(&self, bytes: &[u8]) -> Option<String> {
        match self {
            Self::Unkeyed => unkeyed_digest(bytes),
            Self::Keyed(secret) => keyed_digest(secret.get().as_bytes(), bytes),
        }
    }
}

#[derive(Clone)]
pub(crate) enum CapturedContentKey {
    Unkeyed,
    Keyed(zeroize::Zeroizing<String>),
}

impl CapturedContentKey {
    pub(crate) fn digest(&self, bytes: &[u8]) -> Option<String> {
        match self {
            Self::Unkeyed => unkeyed_digest(bytes),
            Self::Keyed(key) => keyed_digest(key.as_bytes(), bytes),
        }
    }
}

pub(crate) struct InvalidContentKey {
    pub(crate) generation: u64,
    pub(crate) reason: String,
}

fn validate_content_key(key: &str) -> Result<(), String> {
    let len = key.len();
    if len < MIN_CONTENT_KEY_BYTES {
        return Err(format!(
            "the content provenance key is {len} bytes; it needs at least \
             {MIN_CONTENT_KEY_BYTES}"
        ));
    }
    Ok(())
}

fn keyed_digest(key: &[u8], bytes: &[u8]) -> Option<String> {
    let id = crate::crypto::hmac_sha256(key, KEY_ID_LABEL)
        .inspect_err(|error| tracing::error!(%error, "content digest failed"))
        .ok()?;
    let digest = crate::crypto::hmac_sha256(key, bytes)
        .inspect_err(|error| tracing::error!(%error, "content digest failed"))
        .ok()?;
    Some(format!(
        "hmac-sha256:{}:{}",
        hex(id.get(..8).unwrap_or_default()),
        hex(&digest)
    ))
}

fn unkeyed_digest(bytes: &[u8]) -> Option<String> {
    let digest = crate::crypto::sha256(bytes)
        .inspect_err(|error| tracing::error!(%error, "content digest failed"))
        .ok()?;
    Some(format!("sha256:{}", hex(&digest)))
}

/// Lowercase hexadecimal, two characters per byte.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

impl fmt::Debug for dyn PluginPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("dyn PluginPayload")
    }
}

/// Implements `PluginPayload` for a type that is `Clone + Send + Sync + 'static`.
///
/// Saves boilerplate — instead of writing the three methods manually,
/// just invoke this macro:
///
/// ```
/// use praxis_policy_core::impl_plugin_payload;
///
/// #[derive(Debug, Clone)]
/// struct MyPayload { value: i32 }
///
/// impl_plugin_payload!(MyPayload);
/// ```
#[macro_export]
macro_rules! impl_plugin_payload {
    ($ty:ty) => {
        impl $crate::hooks::payload::PluginPayload for $ty {
            fn clone_boxed(&self) -> Box<dyn $crate::hooks::payload::PluginPayload> {
                Box::new(self.clone())
            }
            fn as_any(&self) -> &dyn std::any::Any {
                self
            }
            fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
                self
            }
        }
    };
    // `audit_serialize` opts a `Serialize` payload into content-provenance
    // hashing. `canonical_audit_bytes` sorts object keys, so the bytes are
    // stable across processes even when the payload holds a `HashMap`.
    // Without that, two identical payloads could hash differently and a
    // consumer comparing digests would read them as different content.
    ($ty:ty, audit_serialize) => {
        impl $crate::hooks::payload::PluginPayload for $ty {
            fn clone_boxed(&self) -> Box<dyn $crate::hooks::payload::PluginPayload> {
                Box::new(self.clone())
            }
            fn as_any(&self) -> &dyn std::any::Any {
                self
            }
            fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
                self
            }
            fn audit_bytes(&self) -> Option<Vec<u8>> {
                $crate::hooks::payload::canonical_audit_bytes(self)
            }
        }
    };
}

#[cfg(test)]
#[expect(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[derive(Debug, Clone, serde::Serialize)]
    struct Hashable {
        keys: std::collections::HashMap<String, u32>,
        name: String,
    }
    crate::impl_plugin_payload!(Hashable, audit_serialize);

    #[derive(Debug, Clone)]
    struct Plain;
    crate::impl_plugin_payload!(Plain);

    fn unkeyed(bytes: &[u8]) -> String {
        ContentKey::Unkeyed.digest(bytes).unwrap()
    }

    fn keyed(secret: &str) -> ContentKey {
        ContentKey::keyed(crate::secrets::SecretRef::fixed(secret)).unwrap()
    }

    const KEY_A: &str = "a-provenance-key-of-thirty-two-bytes-or-more";
    #[cfg(feature = "crypto-rustcrypto")]
    const KEY_B: &str = "another-provenance-key-of-thirty-two-bytes";

    #[test]
    fn failed_key_capture_identifies_the_snapshot_generation() {
        let secret = crate::secrets::SecretRef::fixed("short");
        let key = ContentKey::Keyed(secret.clone());
        let error = key
            .capture()
            .map(|_| ())
            .expect_err("a short key must fail capture");
        assert_eq!(error.generation, secret.snapshot().generation());
        assert!(
            error.reason.contains("5 bytes"),
            "capture must validate the rejected snapshot"
        );
    }

    #[test]
    fn an_unkeyed_digest_is_prefixed_deterministic_and_content_dependent() {
        let h = unkeyed(b"hello");

        assert!(h.starts_with("sha256:"));
        assert_eq!(h.len(), "sha256:".len() + 64);
        assert_eq!(unkeyed(b"hello"), h, "the same bytes hash the same");
        assert_ne!(unkeyed(b"world"), h);
    }

    #[test]
    fn the_unkeyed_digest_keeps_its_vector() {
        assert_eq!(
            unkeyed(b"hello"),
            "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[test]
    fn the_keyed_digest_keeps_its_vector() {
        assert_eq!(
            keyed(KEY_A).digest(b"hello").unwrap(),
            "hmac-sha256:60feaba87c33f47b:37e3d4bccba219bd861dd20b3aa3458fa081fbc56a48e5032b28e3bdb6e8f438"
        );
    }

    /// Config validation refuses keyed provenance under `fips`; a host that
    /// builds the key directly gets no digest rather than a non-FIPS one.
    #[cfg(feature = "fips")]
    #[test]
    fn a_keyed_digest_is_omitted_under_fips() {
        assert_eq!(keyed(KEY_A).digest(b"hello"), None);
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[expect(
        clippy::indexing_slicing,
        reason = "the test asserts the number of digest parts"
    )]
    #[test]
    fn a_keyed_digest_names_its_scheme_and_key() {
        let h = keyed(KEY_A).digest(b"hello").unwrap();
        let parts: Vec<&str> = h.split(':').collect();

        assert_eq!(parts.len(), 3, "scheme, key id, digest: {h}");
        assert_eq!(parts[0], "hmac-sha256");
        assert_eq!(parts[1].len(), 16);
        assert_eq!(parts[2].len(), 64);
    }

    /// Equal content under one key gives equal digests, which is what lets a
    /// reader spot a payload replayed across requests.
    #[cfg(feature = "crypto-rustcrypto")]
    #[test]
    fn the_same_key_and_content_digest_the_same() {
        assert_eq!(keyed(KEY_A).digest(b"hello"), keyed(KEY_A).digest(b"hello"));
        assert_ne!(keyed(KEY_A).digest(b"hello"), keyed(KEY_A).digest(b"world"));
    }

    /// A rotated key shows up as a different key id, so a reader does not
    /// compare digests across it and read the rotation as the content changing.
    #[cfg(feature = "crypto-rustcrypto")]
    #[test]
    fn a_different_key_has_a_different_id() {
        let id = |key: &str| {
            keyed(key)
                .digest(b"hello")
                .unwrap()
                .split(':')
                .nth(1)
                .unwrap()
                .to_owned()
        };
        assert_eq!(id(KEY_A), id(KEY_A), "the id is stable for one key");
        assert_ne!(id(KEY_A), id(KEY_B));
    }

    /// The keyed digest is not the plain hash of the content, which is the
    /// whole point: a guess cannot be checked without the key.
    #[cfg(feature = "crypto-rustcrypto")]
    #[test]
    fn a_keyed_digest_is_not_the_plain_hash() {
        let plain = unkeyed(b"hello");
        let keyed = keyed(KEY_A).digest(b"hello").unwrap();
        assert!(!keyed.ends_with(plain.trim_start_matches("sha256:")));
    }

    #[test]
    fn a_short_key_is_refused() {
        let err = ContentKey::keyed(crate::secrets::SecretRef::fixed("too-short")).unwrap_err();
        assert!(err.contains("at least 32"), "{err}");
    }

    /// A payload that did not opt in produces no bytes, so provenance costs it
    /// nothing even when an operator turns hashing on.
    #[test]
    fn a_payload_that_did_not_opt_in_has_no_audit_bytes() {
        assert!(Plain.audit_bytes().is_none());
    }

    /// The reason `audit_serialize` round-trips through `Value`: a `HashMap`
    /// iterates in an arbitrary order, so serializing the payload directly
    /// would hash the same content differently from run to run and a consumer
    /// comparing digests would see changes that never happened.
    #[test]
    fn the_same_content_hashes_the_same_despite_map_ordering() {
        let mut a = std::collections::HashMap::new();
        a.insert("zebra".to_owned(), 1);
        a.insert("apple".to_owned(), 2);
        a.insert("mango".to_owned(), 3);
        let mut b = std::collections::HashMap::new();
        b.insert("mango".to_owned(), 3);
        b.insert("apple".to_owned(), 2);
        b.insert("zebra".to_owned(), 1);

        let first = Hashable {
            keys: a,
            name: "x".to_owned(),
        };
        let second = Hashable {
            keys: b,
            name: "x".to_owned(),
        };

        let fh = unkeyed(&first.audit_bytes().expect("opted in"));
        let sh = unkeyed(&second.audit_bytes().expect("opted in"));
        assert_eq!(fh, sh, "insertion order must not change the digest");
    }

    /// Sorting has to reach nested objects too. A `HashMap` one level down
    /// would otherwise reintroduce exactly the instability the top-level sort
    /// removes.
    #[test]
    fn nested_objects_are_sorted_too() {
        let a = serde_json::json!({ "outer": { "z": 1, "a": 2 } });
        let b = serde_json::json!({ "outer": { "a": 2, "z": 1 } });

        assert_eq!(
            canonical_audit_bytes(&a).unwrap(),
            canonical_audit_bytes(&b).unwrap()
        );
    }

    /// Arrays are ordered data, so their order is content and must survive
    /// canonicalization.
    #[test]
    fn array_order_is_content_and_is_preserved() {
        let a = serde_json::json!({ "items": [1, 2, 3] });
        let b = serde_json::json!({ "items": [3, 2, 1] });

        assert_ne!(
            canonical_audit_bytes(&a).unwrap(),
            canonical_audit_bytes(&b).unwrap(),
            "reordering an array changes the content"
        );
    }

    #[test]
    fn different_content_hashes_differently() {
        let one = Hashable {
            keys: std::collections::HashMap::new(),
            name: "one".to_owned(),
        };
        let two = Hashable {
            keys: std::collections::HashMap::new(),
            name: "two".to_owned(),
        };

        assert_ne!(
            unkeyed(&one.audit_bytes().unwrap()),
            unkeyed(&two.audit_bytes().unwrap())
        );
    }
}
