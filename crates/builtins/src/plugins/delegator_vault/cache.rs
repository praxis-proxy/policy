// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};

use sha2::{Digest as _, Sha256};

use praxis_policy_core::delegation::DelegationSubject;
use praxis_policy_core::error::PluginViolation;
use praxis_policy_core::extensions::raw_credentials::RawDelegatedToken;

use super::config::CacheConfig;

/// What one Vault KV read produced.
pub(crate) struct Mint {
    pub token: RawDelegatedToken,
    pub secret_version: u64,
}

impl std::fmt::Debug for Mint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mint")
            .field("token", &"[REDACTED]")
            .field("secret_version", &self.secret_version)
            .finish()
    }
}

/// Whether a `Served` came from the cache or a fresh Vault read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    Cache,
    Mint,
}

/// The credential delivered to the handler, with provenance.
pub(crate) struct Served {
    pub mint: Mint,
    pub source: Source,
    pub minted_at: DateTime<Utc>,
}

impl std::fmt::Debug for Served {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Served")
            .field("mint", &self.mint)
            .field("source", &self.source)
            .field("minted_at", &self.minted_at)
            .finish()
    }
}

/// Bounded, coalescing credential cache keyed by subject, resolved path,
/// audience, and authenticated credential.
///
/// `try_get_with` coalesces concurrent requests for the same key:
/// one caller fetches from Vault while the others wait, and all
/// receive the same result. A failed fetch is not cached.
///
/// moka counts the TTL on a clock that stops while the host is suspended, so
/// each read also checks the token's `expires_at`. That is one TTL after the
/// secret was read and the login token revoked.
pub(crate) struct CredentialCache {
    inner: moka::future::Cache<String, CachedMint>,
}

#[derive(Clone)]
struct CachedMint {
    token: RawDelegatedToken,
    secret_version: u64,
    minted_at: DateTime<Utc>,
}

impl CredentialCache {
    /// Build a cache from config, or `None` if caching is disabled.
    pub(crate) fn new(config: &CacheConfig) -> Result<Option<Self>, String> {
        if !config.enabled {
            return Ok(None);
        }
        config.validate()?;

        let inner = moka::future::Cache::builder()
            .max_capacity(config.max_entries)
            .time_to_live(Duration::from_secs(config.ttl_seconds))
            .build();

        Ok(Some(Self { inner }))
    }

    /// Cache key combining subject variant, resolved Vault path, target
    /// audience, and the full SHA-256 digest of the authenticated credential.
    ///
    /// Including the credential hash prevents a JWT that Vault would
    /// reject from reusing another JWT's cached credential when the
    /// subject type, resolved path, and audience happen to match. Lengths
    /// separate the variable fields without relying on their contents.
    pub(crate) fn cache_key(
        subject: &DelegationSubject,
        resolved_path: &str,
        audience: &str,
        credential: &str,
    ) -> String {
        let tag = match subject {
            DelegationSubject::User => "u",
            DelegationSubject::Client => "c",
            DelegationSubject::CallerWorkload => "w",
            DelegationSubject::ThisWorkload => "t",
            _ => "?",
        };
        let hash = Sha256::digest(credential.as_bytes());
        let mut hex = String::with_capacity(64);
        for byte in hash {
            for nibble in [byte >> 4, byte & 0x0f] {
                let digit = if nibble < 10 {
                    b'0' + nibble
                } else {
                    b'a' + (nibble - 10)
                };
                hex.push(char::from(digit));
            }
        }
        format!(
            "{tag}:{}:{resolved_path}:{}:{audience}:{hex}",
            resolved_path.len(),
            audience.len()
        )
    }

    /// Get a cached credential or mint a new one.
    ///
    /// On cache hit, returns `Source::Cache`. On miss, or if the credential
    /// held has expired, evaluates `mint_fn` (coalesced with concurrent callers for the same key),
    /// stores the result, and returns `Source::Mint`.
    ///
    /// A failed mint propagates the error to all waiting callers and
    /// is not cached.
    pub(crate) async fn get_or_mint<F>(
        &self,
        key: String,
        mint_fn: F,
    ) -> Result<Served, Arc<PluginViolation>>
    where
        F: std::future::Future<Output = Result<Mint, PluginViolation>>,
    {
        if let Some(held) = self.inner.get(&key).await
            && held.token.expires_at <= Utc::now()
        {
            self.inner.invalidate(&key).await;
        }
        let entry = self
            .inner
            .entry(key)
            .or_try_insert_with(async {
                mint_fn.await.map(|mint| CachedMint {
                    token: mint.token,
                    secret_version: mint.secret_version,
                    minted_at: Utc::now(),
                })
            })
            .await?;

        let fresh = entry.is_fresh();
        let value = entry.into_value();

        Ok(Served {
            mint: Mint {
                token: value.token,
                secret_version: value.secret_version,
            },
            source: if fresh { Source::Mint } else { Source::Cache },
            minted_at: value.minted_at,
        })
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::panic, reason = "tests")]
mod tests {
    use super::*;

    fn test_config() -> CacheConfig {
        CacheConfig {
            enabled: true,
            ttl_seconds: 60,
            max_entries: 100,
        }
    }

    fn make_mint(token_value: &str) -> Mint {
        Mint {
            token: RawDelegatedToken::new(
                token_value,
                "Authorization",
                "https://api.test",
                Vec::new(),
                Utc::now() + chrono::Duration::seconds(60),
            ),
            secret_version: 1,
        }
    }

    #[test]
    fn disabled_returns_none() {
        let cfg = CacheConfig::default();
        assert!(CredentialCache::new(&cfg).unwrap().is_none());
    }

    #[test]
    fn enabled_returns_some() {
        assert!(CredentialCache::new(&test_config()).unwrap().is_some());
    }

    #[test]
    fn cache_key_includes_subject_tag() {
        let k1 = CredentialCache::cache_key(&DelegationSubject::User, "alice", "api", "jwt-a");
        let k2 = CredentialCache::cache_key(&DelegationSubject::Client, "alice", "api", "jwt-a");
        assert_ne!(k1, k2);
        assert!(k1.starts_with("u:"));
        assert!(k2.starts_with("c:"));
    }

    /// Texts that could pass for the end of one part and the start of the next.
    #[test]
    fn only_the_same_read_has_the_same_key() {
        const TEXTS: [&str; 8] = ["", "a", "1", ":", "1:", ":1:a", "0::0:", "a:1:a"];
        let subjects = [
            DelegationSubject::User,
            DelegationSubject::Client,
            DelegationSubject::CallerWorkload,
            DelegationSubject::ThisWorkload,
        ];
        let mut keys = std::collections::HashSet::new();
        for subject in &subjects {
            for path in TEXTS {
                for audience in TEXTS {
                    for credential in TEXTS {
                        let key = CredentialCache::cache_key(subject, path, audience, credential);
                        assert!(keys.insert(key));
                    }
                }
            }
        }
    }

    /// Two JWTs of one issuer agree on their header and much of their claims.
    #[test]
    fn a_credential_counts_to_its_last_byte() {
        let long = "e".repeat(8192);
        let keys = ["", "a", "b", "A"].map(|end| {
            let credential = format!("{long}{end}");
            CredentialCache::cache_key(&DelegationSubject::User, "alice", "api", &credential)
        });
        let distinct: std::collections::HashSet<_> = keys.iter().collect();
        assert_eq!(distinct.len(), keys.len());
    }

    /// Otherwise a secret in steady use would never be read again.
    #[tokio::test]
    async fn use_does_not_extend_the_life_of_an_entry() {
        let cache = CredentialCache::new(&test_config()).unwrap().unwrap();
        let mut times = Vec::new();
        for _ in 0..4 {
            let served = cache
                .get_or_mint("u:alice".into(), async { Ok(make_mint("ghp")) })
                .await
                .unwrap();
            times.push((served.minted_at, served.mint.token.expires_at));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        times.dedup();
        assert_eq!(times.len(), 1, "{times:?}");
    }

    #[test]
    fn cache_key_includes_audience() {
        let k1 = CredentialCache::cache_key(&DelegationSubject::User, "alice", "github", "jwt-a");
        let k2 = CredentialCache::cache_key(&DelegationSubject::User, "alice", "gitlab", "jwt-a");
        assert_ne!(k1, k2);
    }

    #[test]
    fn cache_key_includes_credential_hash() {
        let k1 =
            CredentialCache::cache_key(&DelegationSubject::User, "alice", "api", "jwt-alice-1");
        let k2 =
            CredentialCache::cache_key(&DelegationSubject::User, "alice", "api", "jwt-alice-2");
        assert_ne!(k1, k2, "different JWTs must produce different keys");
        assert_eq!(
            k1,
            "u:5:alice:3:api:fdf87dfe5625971f70bd08b615201852695ea83a3d2fb3c10c13acf6da9e9528"
        );
    }

    #[test]
    fn cache_key_same_credential_same_key() {
        let k1 = CredentialCache::cache_key(&DelegationSubject::User, "alice", "api", "jwt-alice");
        let k2 = CredentialCache::cache_key(&DelegationSubject::User, "alice", "api", "jwt-alice");
        assert_eq!(k1, k2);
    }

    #[tokio::test]
    async fn second_call_hits_cache() {
        let cache = CredentialCache::new(&test_config()).unwrap().unwrap();
        let key = "u:alice".to_owned();

        let call_count = std::sync::atomic::AtomicU32::new(0);

        let r1 = cache
            .get_or_mint(key.clone(), async {
                call_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(150)).await;
                Ok(make_mint("ghp_first"))
            })
            .await
            .unwrap();
        assert_eq!(r1.source, Source::Mint);
        assert_eq!(&*r1.mint.token.token, "ghp_first");

        let r2 = cache
            .get_or_mint(key, async {
                call_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(make_mint("ghp_second"))
            })
            .await
            .unwrap();
        assert_eq!(r2.source, Source::Cache);
        assert_eq!(&*r2.mint.token.token, "ghp_first");

        assert_eq!(call_count.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    /// As after a suspend, moka still holds what the wall clock says has expired.
    #[tokio::test]
    async fn an_expired_credential_is_read_again() {
        let cache = CredentialCache::new(&test_config()).unwrap().unwrap();
        let mut old = make_mint("ghp_old");
        old.token.expires_at = Utc::now();
        let first = cache
            .get_or_mint("u:alice".into(), async { Ok(old) })
            .await
            .unwrap();
        assert_eq!(first.source, Source::Mint);

        for expected in [Source::Mint, Source::Cache] {
            let served = cache
                .get_or_mint("u:alice".into(), async { Ok(make_mint("ghp_new")) })
                .await
                .unwrap();
            assert_eq!(served.source, expected);
            assert_eq!(&*served.mint.token.token, "ghp_new");
        }
    }

    #[tokio::test]
    async fn failed_mint_not_cached() {
        let cache = CredentialCache::new(&test_config()).unwrap().unwrap();
        let key = "u:bob".to_owned();

        let err = cache
            .get_or_mint(key.clone(), async {
                Err(PluginViolation::new("test.fail", "boom"))
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, "test.fail");

        let ok = cache
            .get_or_mint(key, async { Ok(make_mint("ghp_recovered")) })
            .await
            .unwrap();
        assert_eq!(&*ok.mint.token.token, "ghp_recovered");
    }

    #[tokio::test]
    async fn different_keys_isolated() {
        let cache = CredentialCache::new(&test_config()).unwrap().unwrap();

        cache
            .get_or_mint("u:alice".into(), async { Ok(make_mint("alice-token")) })
            .await
            .unwrap();

        cache
            .get_or_mint("u:bob".into(), async { Ok(make_mint("bob-token")) })
            .await
            .unwrap();

        let alice = cache
            .get_or_mint("u:alice".into(), async { panic!("should not be called") })
            .await
            .unwrap();
        let bob = cache
            .get_or_mint("u:bob".into(), async { panic!("should not be called") })
            .await
            .unwrap();

        assert_eq!(&*alice.mint.token.token, "alice-token");
        assert_eq!(&*bob.mint.token.token, "bob-token");
    }
}
