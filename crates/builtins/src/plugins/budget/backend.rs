// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

// -----------------------------------------------------------------------------
// Request Types
// -----------------------------------------------------------------------------

/// The identity dimension a [`Subject`] budgets on.
///
/// The tenant is not a subject kind: it is carried by [`AdmissionIdentity`]
/// and always read.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    /// One group the caller belongs to, as a plain name.
    Group,
    /// The caller's organization; qualifies every group key.
    Organization,
    /// The caller's own identity.
    User,
}

impl SubjectKind {
    /// The name the Metering Service uses for this kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Group => "group",
            Self::Organization => "organization",
            Self::User => "user",
        }
    }
}

/// One normalized identity value of a given kind.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Subject {
    /// The normalized value, never empty.
    pub id: String,
    /// The dimension the value budgets on.
    pub kind: SubjectKind,
}

/// Who a request is admitted for: the tenant plus every bound subject.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AdmissionIdentity {
    /// Every subject bound for this request; may be empty.
    pub subjects: Vec<Subject>,
    /// The tenant the document is bound to; always read.
    pub tenant: String,
}

/// What a request asks for. An absent dimension is omitted from the read.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResourceDimensions {
    /// The requested model, as the client named it.
    pub model: Option<String>,
    /// The provider configured for the serving route.
    pub provider: Option<String>,
}

// -----------------------------------------------------------------------------
// Result Types
// -----------------------------------------------------------------------------

/// The admission state the Metering Service wrote, folded most-restrictive
/// across every key read.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionState {
    /// Within budget, or no budget applies.
    Allowed,
    /// Over a soft budget: admitted and flagged.
    Over,
    /// Over a hard budget: refused.
    Denied,
}

/// A successful admission read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionRead {
    /// Whether no key the read asked for existed.
    ///
    /// An all-miss read is [`AdmissionState::Allowed`] by design, so this is
    /// the only signal that the two sides disagree on key material.
    pub all_keys_missed: bool,
    /// The folded admission state.
    pub state: AdmissionState,
}

/// A failed admission read, classified by whether it may recover.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AdmissionBackendError {
    /// A misconfiguration or corrupt state that no retry fixes; always denies.
    #[error("permanent admission read failure: {0}")]
    Permanent(String),
    /// An outage, such as a timeout or a refused connection; the plugin's
    /// `on_error` decides.
    #[error("transient admission read failure: {0}")]
    Transient(String),
}

// -----------------------------------------------------------------------------
// Backend
// -----------------------------------------------------------------------------

/// Reads the admission state for an identity and resource.
///
/// Key layout belongs to the backend: the plugin passes normalized values
/// and never names a key.
#[async_trait]
pub trait AdmissionBackend: std::fmt::Debug + Send + Sync {
    /// Reads and folds the admission flags for `identity` and `resource`.
    ///
    /// # Errors
    ///
    /// [`AdmissionBackendError`] when the read cannot complete; an absent
    /// flag is a successful [`AdmissionState::Allowed`], never an error.
    async fn check(
        &self,
        identity: &AdmissionIdentity,
        resource: &ResourceDimensions,
    ) -> Result<AdmissionRead, AdmissionBackendError>;
}

// -----------------------------------------------------------------------------
// Test Backend
// -----------------------------------------------------------------------------

/// In-memory [`AdmissionBackend`] for tests: flags per identity level and a
/// record of every read.
#[cfg(test)]
pub(crate) mod stub {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, PoisonError};

    use async_trait::async_trait;

    use super::{
        AdmissionBackend, AdmissionBackendError, AdmissionIdentity, AdmissionRead, AdmissionState,
        ResourceDimensions, Subject,
    };

    /// Which identity level a stub flag is written for.
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub(crate) enum Level {
        Subject(Subject),
        Tenant(String),
    }

    /// One read the stub served.
    pub(crate) type Read = (AdmissionIdentity, ResourceDimensions);

    #[derive(Clone, Debug, Default)]
    pub(crate) struct StubBackend {
        failure: Option<AdmissionBackendError>,
        flags: BTreeMap<Level, AdmissionState>,
        reads: Arc<Mutex<Vec<Read>>>,
        stall: bool,
    }

    impl StubBackend {
        pub(crate) fn failing(error: AdmissionBackendError) -> Self {
            Self {
                failure: Some(error),
                ..Self::default()
            }
        }

        /// A store that never answers.
        pub(crate) fn stalled() -> Self {
            Self {
                stall: true,
                ..Self::default()
            }
        }

        pub(crate) fn reads(&self) -> Vec<Read> {
            self.reads
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        pub(crate) fn with_flag(mut self, level: Level, state: AdmissionState) -> Self {
            self.flags.insert(level, state);
            self
        }
    }

    #[async_trait]
    impl AdmissionBackend for StubBackend {
        async fn check(
            &self,
            identity: &AdmissionIdentity,
            resource: &ResourceDimensions,
        ) -> Result<AdmissionRead, AdmissionBackendError> {
            self.reads
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((identity.clone(), resource.clone()));

            if self.stall {
                std::future::pending::<()>().await;
            }
            if let Some(error) = &self.failure {
                return Err(error.clone());
            }

            let levels = identity
                .subjects
                .iter()
                .cloned()
                .map(Level::Subject)
                .chain(std::iter::once(Level::Tenant(identity.tenant.clone())));
            let hits: Vec<AdmissionState> = levels
                .filter_map(|level| self.flags.get(&level).copied())
                .collect();

            Ok(AdmissionRead {
                all_keys_missed: hits.is_empty(),
                state: hits.into_iter().max().unwrap_or(AdmissionState::Allowed),
            })
        }
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::stub::{Level, StubBackend};
    use super::{
        AdmissionBackend as _, AdmissionBackendError, AdmissionIdentity, AdmissionRead,
        AdmissionState, ResourceDimensions, Subject, SubjectKind,
    };

    #[test]
    fn states_order_from_least_to_most_restrictive() {
        assert!(
            AdmissionState::Allowed < AdmissionState::Over
                && AdmissionState::Over < AdmissionState::Denied,
            "folding takes the maximum, so the order must be allowed < over < denied"
        );
    }

    #[test]
    fn subject_kinds_use_the_metering_service_names() {
        let names = [
            SubjectKind::Group,
            SubjectKind::Organization,
            SubjectKind::User,
        ]
        .map(SubjectKind::as_str);

        assert_eq!(
            names,
            ["group", "organization", "user"],
            "kind names are a wire contract"
        );
    }

    #[tokio::test]
    async fn stub_without_flags_allows_and_reports_all_missed() -> Result<(), AdmissionBackendError>
    {
        let read = StubBackend::default()
            .check(&identity(), &resource())
            .await?;

        assert_eq!(
            read,
            AdmissionRead {
                all_keys_missed: true,
                state: AdmissionState::Allowed,
            },
            "absence is allow, flagged as a full miss"
        );
        Ok(())
    }

    #[tokio::test]
    async fn stub_folds_hits_most_restrictive() -> Result<(), AdmissionBackendError> {
        let backend = StubBackend::default()
            .with_flag(Level::Tenant("team-alpha".to_owned()), AdmissionState::Over)
            .with_flag(Level::Subject(user()), AdmissionState::Denied);

        let read = backend.check(&identity(), &resource()).await?;

        assert_eq!(read.state, AdmissionState::Denied, "deny outranks over");
        assert!(!read.all_keys_missed, "a hit is not a miss");
        Ok(())
    }

    #[tokio::test]
    async fn stub_ignores_flags_for_subjects_not_in_the_request()
    -> Result<(), AdmissionBackendError> {
        let stranger = Subject {
            id: "bob".to_owned(),
            kind: SubjectKind::User,
        };
        let backend =
            StubBackend::default().with_flag(Level::Subject(stranger), AdmissionState::Denied);

        let read = backend.check(&identity(), &resource()).await?;

        assert_eq!(
            read.state,
            AdmissionState::Allowed,
            "another user's flag must not apply"
        );
        Ok(())
    }

    #[tokio::test]
    async fn stub_records_reads_and_returns_its_failure() {
        let backend = StubBackend::failing(AdmissionBackendError::Transient("timeout".to_owned()));

        let result = backend.check(&identity(), &resource()).await;

        assert_eq!(
            result,
            Err(AdmissionBackendError::Transient("timeout".to_owned())),
            "the scripted failure is returned"
        );
        assert_eq!(
            backend.reads(),
            vec![(identity(), resource())],
            "a failed read is still recorded"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    fn identity() -> AdmissionIdentity {
        AdmissionIdentity {
            subjects: vec![user()],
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
        Subject {
            id: "alice".to_owned(),
            kind: SubjectKind::User,
        }
    }
}
