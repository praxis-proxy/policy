// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `PluginFactory` impl for the JWT identity resolver. Lives in this
// crate (not in any consuming integration) so that every host —
// Praxis filter, Envoy bridge, CLI test harness — wires it up the
// same way.
//
// Operators declare it in PPE YAML as:
//
//     plugins:
//       - name: jwt-resolver
//         kind: identity/jwt
//         hooks: [identity.resolve]
//         config:
//           trusted_issuers:
//             - issuer: https://idp.example.com
//               audiences: [my-api]
//               algorithms: [RS256]
//               decoding_key: { kind: jwks_url, url: ... }
//
// Claim mapping is configuration. Either name a shipped preset:
//
//           claim_mapper: keycloak
//
// or write a map, for a shape no preset covers. Beside `claim_mapper`, the map
// extends the preset field by field instead:
//
//           claim_map:
//             subject:
//               id: sub
//               roles:
//                 paths:
//                   - realm_access.roles
//                   - resource_access.my-api.roles
//                 merge: union
//               teams: 'https://my-app\.example\.com/teams'
//               permissions:
//                 paths: [{ path: permissions, array_only: true }, scope]
//                 split: whitespace
//             claims:
//               include: [iss]
//
// See `ClaimMapConfig` for the field forms and the backslash-quoting rules.
//
// The `kind: identity/jwt` string is part of this crate's public API.
// Hosts call `mgr.register_factory("identity/jwt", Box::new(JwtIdentityFactory))`
// before `load_config_yaml`.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use praxis_policy_core::{
    error::PluginError,
    factory::{PluginFactory, PluginInstance},
    hooks::TypedHandlerAdapter,
    identity::{HOOK_IDENTITY_RESOLVE, IdentityHook},
    plugin::PluginConfig,
};

use crate::plugins::identity_jwt::JwtIdentityResolver;
use crate::plugins::identity_jwt::dpop::{InMemoryReplayGuard, ReplayGuard};

/// The plugin `kind:` string operators write in PPE YAML to declare
/// a JWT identity resolver.
pub const KIND: &str = "identity/jwt";

/// Factory for `kind: identity/jwt` plugins. Instantiates a
/// `JwtIdentityResolver` from the `config:` block and registers it on
/// the `identity.resolve` hook.
///
/// Every resolver it builds, in any engine of the process, records `DPoP`
/// proofs in an in-memory replay store per configured issuer, shared by every
/// resolver that trusts that issuer. A route's `config:` override and a policy
/// reload therefore see the proofs the base instance accepted, and one
/// issuer's traffic cannot fill the store another issuer's proofs need.
///
/// The stores are process-global so that a host building a new engine on
/// reload still denies a proof the old engine accepted. Every engine in the
/// process that trusts an issuer therefore shares that issuer's store and its
/// [`DEFAULT_REPLAY_CAPACITY`] budget, so size for the sum of their proof
/// rates. Use [`Self::with_replay_guard`] to give an engine its own budget, or
/// to share one store across gateway instances.
///
/// [`DEFAULT_REPLAY_CAPACITY`]: crate::plugins::identity_jwt::dpop::DEFAULT_REPLAY_CAPACITY
pub struct JwtIdentityFactory;

impl JwtIdentityFactory {
    /// Use a host-owned replay guard for every resolver this factory creates.
    /// The host can retain the guard across policy reloads and share its
    /// backing store across gateway instances.
    pub fn with_replay_guard(replay: Arc<dyn ReplayGuard>) -> JwtIdentityFactoryWithReplay {
        JwtIdentityFactoryWithReplay { replay }
    }
}

/// JWT resolver factory using a host-owned replay guard.
pub struct JwtIdentityFactoryWithReplay {
    replay: Arc<dyn ReplayGuard>,
}

impl PluginFactory for JwtIdentityFactoryWithReplay {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let resolver = Arc::new(JwtIdentityResolver::with_replay_guard(
            config.clone(),
            Arc::clone(&self.replay),
        )?);
        let handler = Arc::new(TypedHandlerAdapter::<IdentityHook, _>::new(Arc::clone(
            &resolver,
        )));
        Ok(PluginInstance {
            plugin: resolver,
            handlers: vec![(HOOK_IDENTITY_RESOLVE, handler)],
        })
    }

    fn session_id_mapping(
        &self,
        config: &PluginConfig,
    ) -> Result<Option<String>, Box<PluginError>> {
        Ok(
            JwtIdentityResolver::with_replay_guard(config.clone(), Arc::clone(&self.replay))?
                .session_id_mapping(),
        )
    }
}

/// The replay stores of the resolvers [`JwtIdentityFactory`] builds, one per
/// configured `issuer`, each with the default capacities.
///
/// The key is the `issuer` string of a `trusted_issuers` entry, so the set is
/// bounded by configuration, never by requests. A resolver trusting several
/// issuers takes one store for each, and every entry names an issuer, OIDC
/// discovery included, so no resolver lacks a key. Sharing a store across the
/// resolvers of one issuer is safe: entries are keyed by issuer, signing key
/// and proof id, and a proof for another URL or method fails its checks before
/// it reaches the store.
///
/// There is no cap on the number of issuers: a reload naming new issuers adds
/// stores. A store no resolver holds is dropped once its proofs have expired,
/// so retired issuers do not accumulate.
#[derive(Default)]
struct IssuerReplayGuards {
    guards: Mutex<HashMap<String, Arc<InMemoryReplayGuard>>>,
}

impl IssuerReplayGuards {
    /// The store for `issuer`, created on first use. Every caller gets the same
    /// `Arc` for one issuer while any resolver holds it, which a request's
    /// proof record relies on to be reused from the gate to the route.
    fn get(&self, issuer: &str, now: i64) -> Arc<dyn ReplayGuard> {
        let mut guards = self.guards.lock().unwrap_or_else(PoisonError::into_inner);
        // Only this map clones a store, under this lock, so a count of one
        // cannot grow while the store is dropped.
        guards.retain(|_, guard| Arc::strong_count(guard) > 1 || !guard.is_idle(now));
        let guard = guards
            .entry(issuer.to_owned())
            .or_insert_with(|| Arc::new(InMemoryReplayGuard::default()));
        let shared: Arc<dyn ReplayGuard> = Arc::<InMemoryReplayGuard>::clone(guard);
        shared
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.guards
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// A resolver whose issuers use the process's replay stores.
fn default_resolver(config: &PluginConfig) -> Result<JwtIdentityResolver, Box<PluginError>> {
    static GUARDS: LazyLock<IssuerReplayGuards> = LazyLock::new(IssuerReplayGuards::default);
    JwtIdentityResolver::with_issuer_replay_guards(config.clone(), |issuer| {
        GUARDS.get(issuer, chrono::Utc::now().timestamp())
    })
}

impl PluginFactory for JwtIdentityFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let resolver = Arc::new(default_resolver(config)?);
        let handler = Arc::new(TypedHandlerAdapter::<IdentityHook, _>::new(Arc::clone(
            &resolver,
        )));
        Ok(PluginInstance {
            plugin: resolver,
            handlers: vec![(HOOK_IDENTITY_RESOLVE, handler)],
        })
    }

    fn session_id_mapping(
        &self,
        config: &PluginConfig,
    ) -> Result<Option<String>, Box<PluginError>> {
        Ok(default_resolver(config)?.session_id_mapping())
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests"
)]
mod tests {
    use super::*;

    /// An HS256 shared secret rather than a PEM: this test is about the factory
    /// wiring, and a secret keeps it free of key-generation setup.
    fn cfg(config: serde_json::Value) -> PluginConfig {
        PluginConfig {
            name: "jwt".into(),
            kind: KIND.into(),
            hooks: vec![HOOK_IDENTITY_RESOLVE.to_owned()],
            config: Some(config),
            ..Default::default()
        }
    }

    fn valid_config() -> serde_json::Value {
        serde_json::json!({
            "trusted_issuers": [{
                "issuer": "https://issuer.example",
                "audiences": ["test-aud"],
                "algorithms": ["HS256"],
                "decoding_key": { "kind": "secret", "secret": "test-secret" },
            }],
            "claim_mapper": "standard",
        })
    }

    /// The hook name is fixed in code rather than read from `config.hooks`, so
    /// this pins the registration point an operator's `hooks:` list has to match.
    #[test]
    fn registers_one_handler_on_the_identity_resolve_hook() {
        let inst = JwtIdentityFactory
            .create(&cfg(valid_config()))
            .expect("a valid issuer config must build");
        assert_eq!(inst.handlers.len(), 1, "one resolver, one handler");
        assert_eq!(
            inst.handlers[0].0, HOOK_IDENTITY_RESOLVE,
            "the resolver must land on the identity.resolve hook"
        );
    }

    /// A claim map the resolver rejects has to fail here too. The alternative is
    /// a registered resolver that denies every request, which reads as an outage
    /// rather than as the configuration mistake it is.
    #[test]
    fn a_claim_map_fault_fails_the_factory_rather_than_the_first_request() {
        let base = valid_config();
        let issuers = base
            .get("trusted_issuers")
            .expect("the base config declares issuers")
            .clone();

        for faulty in [
            serde_json::json!({"trusted_issuers": issuers.clone(), "claim_mapper": "made-up"}),
            serde_json::json!({
                "trusted_issuers": issuers.clone(),
                "claim_map": {"subject": {"roles": "realm_access..roles"}},
            }),
            serde_json::json!({
                "trusted_issuers": issuers.clone(),
                "claim_map": {"subject": {"id": "sub"}},
                "role": "client",
            }),
            serde_json::json!({
                "trusted_issuers": issuers,
                "claim_mapper": "keycloak",
                "claim_map": {"subject": {"roles": "realm_access..roles"}},
            }),
        ] {
            let err = JwtIdentityFactory
                .create(&cfg(faulty.clone()))
                .err()
                .unwrap_or_else(|| panic!("{faulty} must not build"));
            assert!(
                matches!(*err, PluginError::Config { .. }),
                "{faulty}: expected a config error, got {err:?}"
            );
        }
    }

    /// A route's `authentication:` override reaches the resolver through this
    /// factory with its `config:` merged over the base, so an override adding a
    /// `claim_map` to a base naming a preset extends that preset.
    #[test]
    fn a_claim_map_beside_a_preset_builds_through_the_factory() {
        let issuers = valid_config()
            .get("trusted_issuers")
            .expect("the base config declares issuers")
            .clone();
        let config = serde_json::json!({
            "trusted_issuers": issuers,
            "claim_mapper": "keycloak",
            "claim_map": {"subject": {"teams": "groups"}},
        });
        JwtIdentityFactory
            .create(&cfg(config))
            .unwrap_or_else(|e| panic!("an extended preset must build: {e:?}"));
    }

    /// The engine refuses an `authentication:` override whose answer differs
    /// from its base's, so the answer must tell the session id mappings apart
    /// and nothing else.
    #[test]
    fn the_session_id_mapping_names_where_the_session_id_comes_from() {
        let mapping = |extra: serde_json::Value| {
            let mut config = valid_config();
            let fields = config.as_object_mut().expect("an object");
            fields.insert("claim_mapper".into(), "keycloak".into());
            for (key, value) in extra.as_object().expect("an object") {
                fields.insert(key.clone(), value.clone());
            }
            JwtIdentityFactory
                .session_id_mapping(&cfg(config))
                .unwrap_or_else(|e| panic!("the config must build: {e:?}"))
        };
        let sid = mapping(serde_json::json!({"claim_map": {"subject": {"session_id": "sid"}}}));
        let preset = mapping(serde_json::json!({}));

        assert!(sid.is_some() && preset.is_some(), "both map a session id");
        assert_ne!(sid, preset, "`sid` is not the preset's `session_id`");
        assert_eq!(
            mapping(serde_json::json!({
                "claim_map": {"subject": {"session_id": "sid", "teams": "groups"}},
            })),
            sid,
            "another field leaves the session id where it was"
        );
        assert_eq!(
            mapping(serde_json::json!({"claim_map": {"subject": {"teams": "groups"}}})),
            preset,
            "a map without `session_id` falls back to the preset's"
        );
        assert_eq!(
            mapping(serde_json::json!({
                "claim_map": {"client": {"client_id": "azp"}},
                "role": "client",
            })),
            None,
            "a client resolver fills no subject"
        );
    }

    /// Every shipped preset is nameable through the factory, which is the path a
    /// host actually takes.
    #[test]
    fn every_shipped_preset_is_nameable_through_the_factory() {
        let issuers = valid_config()
            .get("trusted_issuers")
            .expect("the base config declares issuers")
            .clone();
        for name in crate::plugins::identity_jwt::presets::names() {
            let config = serde_json::json!({
                "trusted_issuers": issuers.clone(),
                "claim_mapper": name,
            });
            JwtIdentityFactory
                .create(&cfg(config))
                .unwrap_or_else(|_| panic!("'{name}' must build through the factory"));
        }
    }

    fn issuer_config(issuers: &[&str], claim_mapper: &str) -> PluginConfig {
        let trusted: Vec<_> = issuers
            .iter()
            .map(|issuer| {
                serde_json::json!({
                    "issuer": issuer,
                    "audiences": ["test-aud"],
                    "algorithms": ["HS256"],
                    "decoding_key": { "kind": "secret", "secret": "test-secret" },
                })
            })
            .collect();
        cfg(serde_json::json!({ "trusted_issuers": trusted, "claim_mapper": claim_mapper }))
    }

    fn guard_of(resolver: &JwtIdentityResolver, issuer: &str) -> Arc<dyn ReplayGuard> {
        Arc::clone(resolver.replay_guard(issuer).expect("a guard per issuer"))
    }

    /// Resolvers for one issuer, such as a base instance, a route override and a
    /// reloaded engine's, share its store by address, which is what lets a
    /// request's proof record carry from the gate to the route. Another issuer,
    /// even on the same resolver, has its own.
    #[test]
    fn resolvers_for_one_issuer_share_its_replay_store() {
        const A: &str = "https://shares-a.example";
        const B: &str = "https://shares-b.example";
        let base = default_resolver(&issuer_config(&[A], "standard")).expect("base");
        let route = default_resolver(&issuer_config(&[A], "keycloak")).expect("override");
        let both = default_resolver(&issuer_config(&[B, A], "standard")).expect("two issuers");

        let guard = guard_of(&base, A);
        assert!(Arc::ptr_eq(&guard, &guard_of(&route, A)), "route override");
        assert!(Arc::ptr_eq(&guard, &guard_of(&both, A)), "multi-issuer");
        assert!(!Arc::ptr_eq(&guard, &guard_of(&both, B)), "another issuer");
    }

    /// One issuer at its overall capacity, about ten signing keys at the per-key
    /// quota, must not deny proofs for another issuer.
    #[tokio::test]
    async fn a_full_store_for_one_issuer_leaves_another_issuers_proofs_alone() {
        use crate::plugins::identity_jwt::dpop::{
            DEFAULT_REPLAY_CAPACITY, DEFAULT_REPLAY_CAPACITY_PER_KEY,
        };
        const A: &str = "https://noisy.example";
        const B: &str = "https://quiet.example";
        let noisy = default_resolver(&issuer_config(&[A], "standard")).expect("noisy");
        let quiet = default_resolver(&issuer_config(&[B], "standard")).expect("quiet");
        let now = chrono::Utc::now().timestamp();

        let full = guard_of(&noisy, A);
        for n in 0..DEFAULT_REPLAY_CAPACITY {
            let scope = format!("{A}\u{1f}key-{}", n / DEFAULT_REPLAY_CAPACITY_PER_KEY);
            assert_eq!(
                full.first_use(&scope, &n.to_string(), now + 600, now).await,
                Ok(true)
            );
        }
        assert!(
            full.first_use(&format!("{A}\u{1f}fresh"), "1", now + 600, now)
                .await
                .is_err(),
            "the noisy issuer's store is full"
        );

        assert_eq!(
            guard_of(&quiet, B)
                .first_use(&format!("{B}\u{1f}key"), "1", now + 600, now)
                .await,
            Ok(true),
            "another issuer's new proof must still be recorded"
        );
    }

    /// A store no resolver holds is dropped once it holds no live proof, and
    /// kept while it does, so a reload still sees the proofs before it.
    #[tokio::test]
    async fn a_retired_issuers_store_is_dropped_once_its_proofs_expire() {
        let guards = IssuerReplayGuards::default();
        let kept = guards.get("https://kept.example", 0);
        let live = guards.get("https://live.example", 0);
        assert_eq!(live.first_use("s", "1", 100, 0).await, Ok(true));
        drop(live);
        drop(guards.get("https://idle.example", 0));

        let _other = guards.get("https://other.example", 50);
        assert_eq!(
            guards.len(),
            3,
            "the idle store is dropped, the live one kept"
        );
        assert_eq!(
            guards
                .get("https://live.example", 50)
                .first_use("s", "1", 100, 50)
                .await,
            Ok(false),
            "the retained store still holds its proof"
        );

        let _later = guards.get("https://other.example", 100);
        assert_eq!(guards.len(), 2, "the expired store is dropped");
        assert!(Arc::ptr_eq(&kept, &guards.get("https://kept.example", 100)));
    }

    /// The factory propagates construction failure rather than registering a
    /// resolver that would deny every request at runtime.
    #[test]
    fn a_config_the_resolver_rejects_fails_the_factory() {
        // `.err()` rather than `expect_err`: PluginInstance is not Debug.
        let err = JwtIdentityFactory
            .create(&cfg(serde_json::json!({ "trusted_issuers": [] })))
            .err()
            .expect("an empty issuer list must not build");
        assert!(
            matches!(*err, PluginError::Config { .. }),
            "expected a config error, got {err:?}"
        );
    }
}
