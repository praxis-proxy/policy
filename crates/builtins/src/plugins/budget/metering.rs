// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use metering_admission::{
    AdmissionClient, AdmissionError, AdmissionResult, Identity, KVStore, Resource, Subject,
};
use praxis_policy_core::crypto::IntervalLog;

use super::backend::{
    AdmissionBackend, AdmissionBackendError, AdmissionIdentity, AdmissionRead, AdmissionState,
    ResourceDimensions,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// A corrupt flag repeats on every request that reads it, so it is logged at
/// most once per interval.
const CORRUPT_STATE_LOG_INTERVAL_SECS: u64 = 60; // 1 minute

// -----------------------------------------------------------------------------
// Backend
// -----------------------------------------------------------------------------

/// Reads admission flags through the Metering Service's `metering-admission`
/// crate, over any [`KVStore`].
///
/// The crate computes every key and folds the flags most-restrictive; this
/// backend only translates the request and classifies failures. `Timeout`
/// and `Unavailable` are transient. `Backend` and `CorruptState` are
/// permanent, so a misconfiguration or a corrupt flag can never fail open.
pub struct MeteringBackend {
    corrupt_state_log: IntervalLog,
    store: Arc<dyn KVStore + Send + Sync>,
}

impl MeteringBackend {
    /// Creates a backend over `store`, which must return keys' values
    /// verbatim: no prefix, no hashing.
    #[must_use]
    pub fn new(store: Arc<dyn KVStore + Send + Sync>) -> Self {
        Self {
            corrupt_state_log: IntervalLog::new(CORRUPT_STATE_LOG_INTERVAL_SECS),
            store,
        }
    }

    fn classify(&self, error: AdmissionError) -> AdmissionBackendError {
        match error {
            AdmissionError::Timeout => AdmissionBackendError::Transient("timeout".to_owned()),
            AdmissionError::Unavailable(cause) => AdmissionBackendError::Transient(cause),
            AdmissionError::Backend(cause) => AdmissionBackendError::Permanent(cause),
            AdmissionError::CorruptState { key, value } => {
                if let Some(suppressed) = self.corrupt_state_log.admit() {
                    tracing::error!(%key, %value, suppressed, "budget.corrupt_state");
                }
                AdmissionBackendError::Permanent(format!("corrupt admission flag at {key}"))
            },
        }
    }
}

impl fmt::Debug for MeteringBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeteringBackend").finish_non_exhaustive()
    }
}

#[async_trait]
impl AdmissionBackend for MeteringBackend {
    async fn check(
        &self,
        identity: &AdmissionIdentity,
        resource: &ResourceDimensions,
    ) -> Result<AdmissionRead, AdmissionBackendError> {
        let identity = Identity {
            subjects: identity
                .subjects
                .iter()
                .map(|subject| Subject {
                    id: subject.id.clone(),
                    kind: subject.kind.as_str().to_owned(),
                })
                .collect(),
            tenant: identity.tenant.clone(),
        };
        let resource: Resource<'_> = [
            ("model", resource.model.as_deref()),
            ("provider", resource.provider.as_deref()),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
        .collect::<HashMap<_, _>>();

        // The crate reports only the folded state, so a per-read wrapper
        // records whether any key it asked for existed.
        let all_keys_missed = Arc::new(AtomicBool::new(false));
        let client = AdmissionClient::new_with_store(Box::new(MissRecorder {
            all_keys_missed: Arc::clone(&all_keys_missed),
            inner: Arc::clone(&self.store),
        }));

        let state = match client.check_admission(&identity, &resource).await {
            Ok(AdmissionResult::Allowed) => AdmissionState::Allowed,
            Ok(AdmissionResult::Over) => AdmissionState::Over,
            Ok(AdmissionResult::Denied) => AdmissionState::Denied,
            Err(error) => return Err(self.classify(error)),
        };
        Ok(AdmissionRead {
            all_keys_missed: all_keys_missed.load(Ordering::Relaxed),
            state,
        })
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

struct MissRecorder {
    all_keys_missed: Arc<AtomicBool>,
    inner: Arc<dyn KVStore + Send + Sync>,
}

#[async_trait]
impl KVStore for MissRecorder {
    async fn get(&self, keys: &[String]) -> Result<Vec<Option<String>>, AdmissionError> {
        let values = self.inner.get(keys).await?;
        self.all_keys_missed
            .store(values.iter().all(Option::is_none), Ordering::Relaxed);
        Ok(values)
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, PoisonError};

    use async_trait::async_trait;
    use metering_admission::{AdmissionError, Identity, KVStore, Resource, build_admission_keys};

    use super::MeteringBackend;
    use crate::plugins::budget::backend::{
        AdmissionBackend as _, AdmissionBackendError, AdmissionIdentity, AdmissionState,
        ResourceDimensions, Subject, SubjectKind,
    };

    #[tokio::test]
    async fn an_empty_store_allows_and_reports_all_missed() -> Result<(), AdmissionBackendError> {
        let read = backend(&MemoryStore::default())
            .check(&identity(), &resource())
            .await?;

        assert_eq!(read.state, AdmissionState::Allowed, "absence is allow");
        assert!(read.all_keys_missed, "every key missed");
        Ok(())
    }

    #[tokio::test]
    async fn a_user_flag_denies_through_the_crate_keys() -> Result<(), AdmissionBackendError> {
        let store = MemoryStore::default();
        store.flag(&only(user()), &resource(), Level::First, "deny");

        let read = backend(&store).check(&identity(), &resource()).await?;

        assert_eq!(
            read.state,
            AdmissionState::Denied,
            "the user's deny flag is read"
        );
        assert!(!read.all_keys_missed, "a key was hit");
        Ok(())
    }

    #[tokio::test]
    async fn flags_fold_most_restrictive() -> Result<(), AdmissionBackendError> {
        let store = MemoryStore::default();
        store.flag(&identity(), &resource(), Level::Tenant, "over");
        store.flag(&only(user()), &resource(), Level::First, "allow");

        let read = backend(&store).check(&identity(), &resource()).await?;

        assert_eq!(read.state, AdmissionState::Over, "over outranks allow");
        Ok(())
    }

    #[tokio::test]
    async fn groups_are_keyed_with_their_organization() -> Result<(), AdmissionBackendError> {
        let slash_group = AdmissionIdentity {
            subjects: vec![
                subject(SubjectKind::Group, "acme/eng"),
                subject(SubjectKind::Organization, "x"),
            ],
            tenant: "team-alpha".to_owned(),
        };
        let other_org = AdmissionIdentity {
            subjects: vec![
                subject(SubjectKind::Group, "eng"),
                subject(SubjectKind::Organization, "acme"),
            ],
            tenant: "team-alpha".to_owned(),
        };
        let store = MemoryStore::default();
        store.flag(&slash_group, &resource(), Level::First, "deny");

        let flagged = backend(&store).check(&slash_group, &resource()).await?;
        let unflagged = backend(&store).check(&other_org, &resource()).await?;

        assert_eq!(
            flagged.state,
            AdmissionState::Denied,
            "group acme/eng in x is read"
        );
        assert_eq!(
            unflagged.state,
            AdmissionState::Allowed,
            "group eng in acme must not collide with group acme/eng in x"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_absent_dimension_is_omitted_from_the_resource() -> Result<(), AdmissionBackendError>
    {
        let model_only = ResourceDimensions {
            model: Some("gpt-4o".to_owned()),
            provider: None,
        };
        let store = MemoryStore::default();
        store.flag(&identity(), &model_only, Level::Tenant, "deny");

        let without = backend(&store).check(&identity(), &model_only).await?;
        let with = backend(&store).check(&identity(), &resource()).await?;

        assert_eq!(
            without.state,
            AdmissionState::Denied,
            "the model-only resource is read"
        );
        assert_eq!(
            with.state,
            AdmissionState::Allowed,
            "adding the provider changes the key"
        );
        Ok(())
    }

    #[tokio::test]
    async fn store_errors_are_classified() {
        let cases = [
            (AdmissionError::Timeout, true),
            (AdmissionError::Unavailable("refused".to_owned()), true),
            (AdmissionError::Backend("NOAUTH".to_owned()), false),
        ];
        for (error, transient) in cases {
            let label = error.to_string();
            let backend = MeteringBackend::new(Arc::new(FailingStore(Mutex::new(Some(error)))));

            let result = backend.check(&identity(), &resource()).await;

            assert!(
                matches!(
                    (&result, transient),
                    (Err(AdmissionBackendError::Transient(_)), true)
                        | (Err(AdmissionBackendError::Permanent(_)), false)
                ),
                "{label} must be {}: {result:?}",
                if transient { "transient" } else { "permanent" }
            );
        }
    }

    #[tokio::test]
    async fn a_corrupt_flag_is_permanent() {
        let store = MemoryStore::default();
        store.flag(&identity(), &resource(), Level::Tenant, "maybe");

        let result = backend(&store).check(&identity(), &resource()).await;

        assert!(
            matches!(result, Err(AdmissionBackendError::Permanent(_))),
            "an unrecognized flag must never admit: {result:?}"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Which of the crate's keys a test flag is written under.
    enum Level {
        First,
        Tenant,
    }

    #[derive(Clone, Default)]
    struct MemoryStore(Arc<Mutex<HashMap<String, String>>>);

    impl MemoryStore {
        fn flag(
            &self,
            identity: &AdmissionIdentity,
            resource: &ResourceDimensions,
            level: Level,
            value: &str,
        ) {
            let identity = crate_identity(identity);
            let resource = crate_resource(resource);
            let keys = build_admission_keys(&identity.tenant, &identity, &resource);
            let key = match level {
                Level::First => keys.all().first(),
                Level::Tenant => keys.all().last(),
            };
            if let Some(key) = key {
                self.0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(key.clone(), value.to_owned());
            }
        }
    }

    #[async_trait]
    impl KVStore for MemoryStore {
        async fn get(&self, keys: &[String]) -> Result<Vec<Option<String>>, AdmissionError> {
            let flags = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            Ok(keys.iter().map(|key| flags.get(key).cloned()).collect())
        }
    }

    struct FailingStore(Mutex<Option<AdmissionError>>);

    #[async_trait]
    impl KVStore for FailingStore {
        async fn get(&self, _keys: &[String]) -> Result<Vec<Option<String>>, AdmissionError> {
            let error = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
            Err(error.unwrap_or(AdmissionError::Timeout))
        }
    }

    fn backend(store: &MemoryStore) -> MeteringBackend {
        MeteringBackend::new(Arc::new(store.clone()))
    }

    fn crate_identity(identity: &AdmissionIdentity) -> Identity {
        Identity {
            subjects: identity
                .subjects
                .iter()
                .map(|s| metering_admission::Subject {
                    id: s.id.clone(),
                    kind: s.kind.as_str().to_owned(),
                })
                .collect(),
            tenant: identity.tenant.clone(),
        }
    }

    fn crate_resource(resource: &ResourceDimensions) -> Resource<'_> {
        [
            ("model", resource.model.as_deref()),
            ("provider", resource.provider.as_deref()),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
        .collect()
    }

    fn identity() -> AdmissionIdentity {
        AdmissionIdentity {
            subjects: vec![
                user(),
                subject(SubjectKind::Group, "eng"),
                subject(SubjectKind::Organization, "acme"),
            ],
            tenant: "team-alpha".to_owned(),
        }
    }

    fn only(subject: Subject) -> AdmissionIdentity {
        AdmissionIdentity {
            subjects: vec![subject],
            tenant: "team-alpha".to_owned(),
        }
    }

    fn resource() -> ResourceDimensions {
        ResourceDimensions {
            model: Some("gpt-4o".to_owned()),
            provider: Some("openai".to_owned()),
        }
    }

    fn user() -> Subject {
        subject(SubjectKind::User, "alice")
    }

    fn subject(kind: SubjectKind, id: &str) -> Subject {
        Subject {
            id: id.to_owned(),
            kind,
        }
    }
}
