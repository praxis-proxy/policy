// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Resolved values, the handles consumers hold, and refresh.
//
// A store exists only in the resolved state: `resolve` either returns one with
// every declared value read, or it returns the failure. There is no partially
// populated store and no "not yet" a consumer has to handle, which is what
// makes a read on the request path infallible and synchronous.
//
// Consumers hold a `SecretRef`, not a value. Refresh replaces what the ref
// points at, so a consumer that keeps the ref sees rotation and one that copies
// the value out at startup does not. That asymmetry is the single hazard in
// this module: copying compiles, passes every test with a static secret, and
// silently never rotates in production.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Weak};

use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use futures::lock::Mutex;
use zeroize::Zeroizing;

use super::config::SecretsConfig;
use super::error::{SecretError, SecretResolveError};
use super::provider::{SecretProvider, SecretProviderRegistry};

/// A value with its generation and rotation guarantee.
struct CellState {
    generation: u64,
    tracks_rotation: bool,
    value: Zeroizing<String>,
}

/// Told about a secret's rotation before its shared cell publishes it.
///
/// Register with [`SecretRef::observe_rotation`].
///
/// [`SecretRef::observe_rotation`]: SecretRef::observe_rotation
pub trait SecretRotationObserver: Send + Sync {
    /// The value or its rotation guarantee is about to change, and `next` is
    /// the generation it will carry.
    ///
    /// Called during refresh or reload, before the shared cell publishes its
    /// new state, so state derived from earlier generations can be dropped
    /// first. Must not block or refresh secrets. Unwinding panics are contained:
    /// remaining observers are notified and publication continues. Observer
    /// disposal and diagnostics follow committed writes outside publication
    /// locks. Cancelling a refresh cannot discard diagnostics for writes it
    /// already committed.
    fn rotating(&self, next: u64);
}

/// The shared location a [`SecretRef`] points at.
struct SecretCell {
    observers: std::sync::Mutex<Vec<Weak<dyn SecretRotationObserver>>>,
    state: ArcSwap<CellState>,
    /// Newest refresh ticket that committed a value to this cell.
    ///
    /// Provider tickets order health. Per-cell
    /// tickets let an older refresh still publish a binding that no newer
    /// refresh has committed, which is what keeps a cancelled newer pass from
    /// leaving another credential stale.
    applied: AtomicU64,
    /// Successful provider reads committed to this binding, including unchanged bytes.
    confirmed_at: arc_swap::ArcSwapOption<DateTime<Utc>>,
    key_capture_warned_generation: std::sync::Mutex<Option<u64>>,
}

impl SecretCell {
    #[cfg(any(test, feature = "test-util"))]
    fn tracked(value: Zeroizing<String>) -> Self {
        Self::new(value, true, None)
    }

    fn new(
        value: Zeroizing<String>,
        tracks_rotation: bool,
        confirmed_at: Option<DateTime<Utc>>,
    ) -> Self {
        Self {
            observers: std::sync::Mutex::default(),
            state: ArcSwap::from_pointee(CellState {
                value,
                generation: 0,
                tracks_rotation,
            }),
            applied: AtomicU64::new(0),
            confirmed_at: arc_swap::ArcSwapOption::from(confirmed_at.map(Arc::new)),
            key_capture_warned_generation: std::sync::Mutex::new(None),
        }
    }

    fn read_state(&self, view: Option<&PendingView>) -> arc_swap::Guard<Arc<CellState>> {
        // Clearing pending state follows the cell write. Load it first so a
        // reader seeing it cleared cannot fall back to a pre-write cell.
        let pending = view.and_then(|view| view.state.load_full());
        let current = self.state.load();
        if let Some(pending) = pending
            && view.is_some_and(|view| view.at_generation == current.generation)
        {
            return arc_swap::Guard::from_inner(pending);
        }
        current
    }

    /// Replace the value and guarantee, advancing the generation on a change.
    fn replace_if_changed(&self, value: Zeroizing<String>, tracks_rotation: bool) -> CellUpdate {
        let current = self.state.load();
        if current.value.as_str() == value.as_str() && current.tracks_rotation == tracks_rotation {
            return CellUpdate::default();
        }
        let generation = current.generation.saturating_add(1);
        // Held across the store, so an observer registered meanwhile either
        // hears about this rotation or reads the generation it produced.
        let mut observers = self
            .observers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut retained = Vec::new();
        let mut panics = Vec::new();
        observers.retain(|observer| match observer.upgrade() {
            Some(observer) => {
                // Host callback state is outside the store's invariants; a
                // failed notification must not interrupt publication.
                if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    observer.rotating(generation);
                })) {
                    panics.push(payload);
                }
                retained.push(observer);
                true
            },
            None => false,
        });
        self.state.store(Arc::new(CellState {
            generation,
            tracks_rotation,
            value,
        }));
        CellUpdate {
            changed: true,
            observers: retained,
            panics,
        }
    }

    /// Commit `value` when `ticket` is at least as new as this cell's last
    /// outcome. Returns the committed change and observer outcomes.
    fn commit_if_current(
        &self,
        ticket: u64,
        value: Zeroizing<String>,
        confirmed_at: DateTime<Utc>,
    ) -> Option<CellUpdate> {
        let applied = self.applied.load(AtomicOrdering::Acquire);
        if ticket < applied {
            return None;
        }
        let tracks_rotation = self.state.load().tracks_rotation;
        let changed = self.replace_if_changed(value, tracks_rotation);
        self.confirmed_at.store(Some(Arc::new(confirmed_at)));
        if ticket > applied {
            self.applied.store(ticket, AtomicOrdering::Release);
        }
        Some(changed)
    }

    /// Record that `ticket` observed an outcome for this binding without
    /// changing its bytes (a failed re-read). An older success must not write
    /// after that.
    fn observe_if_current(&self, ticket: u64) -> bool {
        let applied = self.applied.load(AtomicOrdering::Acquire);
        if ticket < applied {
            return false;
        }
        if ticket > applied {
            self.applied.store(ticket, AtomicOrdering::Release);
        }
        true
    }
}

/// A captured value with its generation and rotation guarantee.
///
/// Consumers may reuse state derived from this value only when
/// [`Self::tracks_rotation`] is true. Record [`Self::generation`] beside that
/// state and rebuild when a later snapshot's generation changes. Use the
/// guarantee captured here so a reload cannot associate a value from an
/// untracked provider with a tracked provider's guarantee.
///
/// [`Self::generation`]: Self::generation
/// [`Self::tracks_rotation`]: Self::tracks_rotation
pub struct SecretSnapshot {
    generation: u64,
    tracks_rotation: bool,
    value: Zeroizing<String>,
}

impl SecretSnapshot {
    /// The generation that this value and rotation guarantee belong to.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The captured value.
    pub(crate) fn into_value(self) -> Zeroizing<String> {
        self.value
    }

    /// Whether this captured value's generation reliably identifies its credential.
    ///
    /// When false, consumers must not reuse derived state on the strength of
    /// this snapshot's generation.
    #[must_use]
    pub fn tracks_rotation(&self) -> bool {
        self.tracks_rotation
    }

    /// The value this snapshot was taken at.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for SecretSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretSnapshot")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Replacement state retained until its shared cell catches up.
struct PendingView {
    at_generation: u64,
    state: arc_swap::ArcSwapOption<CellState>,
}

impl PendingView {
    fn new(cell: &SecretCell, value: Zeroizing<String>, tracks_rotation: bool) -> Self {
        let current = cell.state.load();
        let changed =
            current.value.as_str() != value.as_str() || current.tracks_rotation != tracks_rotation;
        Self {
            at_generation: current.generation,
            state: arc_swap::ArcSwapOption::from(Some(Arc::new(CellState {
                generation: current.generation.saturating_add(u64::from(changed)),
                tracks_rotation,
                value,
            }))),
        }
    }
}

/// A handle to one declared value.
///
/// Reads go through the handle, so the holder sees whatever the last refresh
/// wrote. Hold the `SecretRef`; do not call [`SecretRef::get`] once at startup
/// and keep what it returned.
#[derive(Clone)]
pub struct SecretRef {
    cell: Arc<SecretCell>,
    pending: Option<Arc<PendingView>>,
}

impl SecretRef {
    /// The current value.
    ///
    /// Returns an owned copy rather than a borrow so there is no guard to hold
    /// across an await, and so the call reads as "what is it now" at every use
    /// rather than as a one-time fetch.
    #[must_use]
    pub fn get(&self) -> Zeroizing<String> {
        self.read_state().value.clone()
    }

    /// A handle to a fixed value, for tests that need a secret without a
    /// provider behind it. Requires the `test-util` feature.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn fixed(value: &str) -> Self {
        Self {
            cell: Arc::new(SecretCell::tracked(Zeroizing::new(value.to_owned()))),
            pending: None,
        }
    }

    /// The current value, generation, and rotation guarantee, from one load.
    ///
    /// What a consumer that acts on rotation reads: a connection pool
    /// authenticated when it connected, so a new password reaches it only when
    /// it reconnects. Record [`SecretSnapshot::generation`] beside whatever was
    /// built from [`SecretSnapshot::value`], and rebuild when a later snapshot
    /// reports a higher one. Reuse derived state only when
    /// [`SecretSnapshot::tracks_rotation`] is true.
    ///
    /// Pair them from here rather than from [`Self::get`] and
    /// [`Self::generation`], which are two loads a refresh can land between.
    ///
    /// [`SecretSnapshot::generation`]: SecretSnapshot::generation
    /// [`SecretSnapshot::tracks_rotation`]: SecretSnapshot::tracks_rotation
    /// [`SecretSnapshot::value`]: SecretSnapshot::value
    /// [`Self::get`]: Self::get
    /// [`Self::generation`]: Self::generation
    #[must_use]
    pub fn snapshot(&self) -> SecretSnapshot {
        let state = self.read_state();
        SecretSnapshot {
            value: state.value.clone(),
            generation: state.generation,
            tracks_rotation: state.tracks_rotation,
        }
    }

    /// Tell `observer` about every later rotation of this value.
    ///
    /// Held weakly, so dropping the observer ends it.
    pub fn observe_rotation(&self, observer: Weak<dyn SecretRotationObserver>) {
        self.cell
            .observers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(observer);
    }

    /// Whether a change of credential always changes the generation.
    ///
    /// When false, nothing derived from this value may be reused on the
    /// strength of its generation. A reload can change this guarantee; do not
    /// keep its startup value. Use [`SecretSnapshot::tracks_rotation`] for a
    /// captured value. See [`SecretProvider::tracks_rotation`].
    ///
    /// [`SecretProvider::tracks_rotation`]: SecretProvider::tracks_rotation
    /// [`SecretSnapshot::tracks_rotation`]: SecretSnapshot::tracks_rotation
    #[must_use]
    pub fn tracks_rotation(&self) -> bool {
        self.read_state().tracks_rotation
    }

    /// How many times the value or its rotation guarantee has changed since startup.
    ///
    /// For reporting the generation on its own. A consumer rebuilding on
    /// rotation needs the value that belongs to it, which is
    /// [`Self::snapshot`].
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.read_state().generation
    }

    /// Whether this binding's failed generation needs reporting.
    pub(crate) fn record_key_capture_failure(&self, generation: u64) -> bool {
        let mut last = self
            .cell
            .key_capture_warned_generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_some_and(|last| generation <= last) {
            return false;
        }
        *last = Some(generation);
        true
    }

    fn read_state(&self) -> arc_swap::Guard<Arc<CellState>> {
        self.cell.read_state(self.pending.as_deref())
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretRef")
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

/// One declared value: where it came from and where it lives now.
struct Binding {
    provider_name: String,
    provider: Arc<dyn SecretProvider>,
    reference: String,
    cell: Arc<SecretCell>,
    pending: std::sync::OnceLock<Arc<PendingView>>,
}

impl Binding {
    fn value(&self) -> Zeroizing<String> {
        self.cell
            .read_state(self.pending.get().map(Arc::as_ref))
            .value
            .clone()
    }

    fn staged_view(&self, update: &StagedUpdate) -> &Arc<PendingView> {
        self.pending.get_or_init(|| {
            Arc::new(PendingView::new(
                &self.cell,
                update.value.clone(),
                update.tracks_rotation,
            ))
        })
    }

    fn secret(&self) -> SecretRef {
        SecretRef {
            cell: Arc::clone(&self.cell),
            pending: self.pending.get().cloned(),
        }
    }
}

/// One failed refresh of a provider.
///
/// ```
/// use praxis_policy_core::secrets::ProviderFailure;
///
/// let failure = ProviderFailure {
///     at: chrono::Utc::now(),
///     reason: "provider unavailable".to_owned(),
/// };
/// assert_eq!(failure.reason, "provider unavailable");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderFailure {
    /// When it happened.
    pub at: DateTime<Utc>,
    /// What the provider reported. Carries neither the value nor the
    /// credentials the provider used to read it, per [`SecretProvider`].
    pub reason: String,
}

/// How one provider's refreshes have been going.
///
/// A host alarms on the age of `last_success`, which is the gap between "the
/// credentials in memory were confirmed against the backend" and now. That
/// timestamp survives a failure: a provider that has been failing for an hour
/// reports the success from before it started failing, which is what makes the
/// gap computable. `failing` is the separate question of whether the most
/// recent attempt worked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderHealth {
    /// A conservative confirmation time for every currently served binding.
    ///
    /// A successful refresh uses the oldest confirmation that supplied its
    /// current values. A failure preserves the prior successful confirmation.
    /// `None` before the binding set has been confirmed, which
    /// [`SecretStore::resolve`] rules out for a store it builds.
    ///
    /// [`SecretStore::resolve`]: SecretStore::resolve
    pub last_success: Option<DateTime<Utc>>,

    /// The most recently observed read failure, kept after recovery so a host
    /// can see that a provider has been flapping.
    pub last_failure: Option<ProviderFailure>,

    /// Whether the most recent refresh failed.
    pub failing: bool,
}

/// What a host can learn about a provider it names.
///
/// Three variants, carrying four conditions between them: [`ProviderHealth`]'s
/// `failing` flag separates a provider whose last refresh failed from one that
/// is healthy. A single `Option` conflates all four, leaving a host unable to
/// tell a failing provider from one nothing declares, or either from a store
/// that was never built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretsHealth {
    /// No store has been resolved. The engine has not initialized, or the
    /// document it loaded declares no secrets. Nothing is being refreshed, and
    /// no credential is in memory to go stale.
    Uninitialized,

    /// A store exists and declares no provider by that name. An alarm that
    /// lands here is watching a name the document no longer has, not a healthy
    /// provider.
    Undeclared,

    /// The provider is declared, and this is how its refreshes have gone.
    Resolved(ProviderHealth),
}

/// What one refresh did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RefreshReport {
    /// Values whose bytes changed, by name.
    pub updated: Vec<String>,
    /// How many values were read successfully and were unchanged.
    pub unchanged: usize,
    /// Values that could not be re-read. Each keeps its last-good value.
    pub failed: Vec<SecretResolveError>,
}

impl RefreshReport {
    /// Whether this report contains an outcome for every expected binding.
    ///
    /// Pass the number of values declared by the configuration of the store
    /// refreshed. Engine hosts should use [refresh with status]
    /// to receive the selected store's count with its report. A retired or
    /// superseded pass can omit outcomes; an empty
    /// report is complete only for an empty store.
    ///
    /// A complete report may contain failures. Combine with [`Self::is_ok`]
    /// to require that every expected binding was read successfully.
    ///
    /// ```
    /// use praxis_policy_core::secrets::RefreshReport;
    ///
    /// let skipped = RefreshReport::default();
    /// assert!(skipped.is_ok());
    /// assert!(!skipped.is_complete(2));
    ///
    /// let confirmed = RefreshReport {
    ///     unchanged: 2,
    ///     ..Default::default()
    /// };
    /// assert!(confirmed.is_complete(2) && confirmed.is_ok());
    /// ```
    ///
    /// [`Self::is_ok`]: Self::is_ok
    /// [refresh with status]: crate::engine::PolicyEngine::refresh_secrets_with_status
    #[must_use]
    pub fn is_complete(&self, expected_bindings: usize) -> bool {
        self.updated
            .len()
            .checked_add(self.unchanged)
            .and_then(|observed| observed.checked_add(self.failed.len()))
            == Some(expected_bindings)
    }

    /// Whether this report contains no failed reads.
    ///
    /// This does not imply that every binding was read. Check
    /// [`Self::is_complete`] as well when every expected outcome is required.
    ///
    /// [`Self::is_complete`]: Self::is_complete
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.failed.is_empty()
    }
}

/// A refresh report with the binding count of the store selected for that pass.
///
/// Hosts use this to check completeness without racing a configuration reload.
/// A default outcome represents a pass with no resolved store selected.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RefreshOutcome {
    expected_bindings: Option<usize>,
    report: RefreshReport,
}

impl RefreshOutcome {
    /// The number of bindings in the store selected for this refresh.
    ///
    /// `None` when the engine has no resolved store to refresh.
    #[must_use]
    pub fn expected_bindings(&self) -> Option<usize> {
        self.expected_bindings
    }

    /// Take the report without its completeness context.
    #[must_use]
    pub fn into_report(self) -> RefreshReport {
        self.report
    }

    /// Whether every binding of the selected store has a reported outcome.
    ///
    /// False when no resolved store was selected. A complete pass can contain
    /// failures; combine with [`Self::is_ok`] to require successful reads.
    ///
    /// [`Self::is_ok`]: Self::is_ok
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.expected_bindings
            .is_some_and(|expected| self.report.is_complete(expected))
    }

    /// Whether this pass reports no failed reads.
    ///
    /// This does not imply completeness; check [`Self::is_complete`] as well.
    ///
    /// [`Self::is_complete`]: Self::is_complete
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.report.is_ok()
    }

    /// The updates, unchanged reads, and failures committed by this pass.
    #[must_use]
    pub fn report(&self) -> &RefreshReport {
        &self.report
    }
}

/// A replacement store whose staged values remain private until publication.
pub(crate) struct ReloadedSecrets {
    reused_health: Vec<ReusedHealth>,
    store: SecretStore,
    /// Pending values with their declared names and retained cells.
    updates: Vec<StagedUpdate>,
    /// Number of bindings retained from the previous store.
    carried: usize,
}

impl fmt::Debug for ReloadedSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReloadedSecrets")
            .field("values", &self.store.names())
            .field("carried", &self.carried)
            .field("reread", &self.updates.len())
            .finish_non_exhaustive()
    }
}

impl ReloadedSecrets {
    /// How many values kept the cell they had before this reload.
    #[must_use]
    pub(crate) fn carried(&self) -> usize {
        self.carried
    }

    /// How many values the new block declares.
    #[must_use]
    pub(crate) fn value_count(&self) -> usize {
        self.store.names().len()
    }

    /// Number of retained bindings re-read after rebuilding their provider.
    #[must_use]
    pub(crate) fn reread(&self) -> usize {
        self.updates.len()
    }

    /// The length `name` will have once this reload is published.
    ///
    /// Returns `None` for an undeclared name. Validation must use this length
    /// even while the previous value is still serving.
    #[must_use]
    pub(crate) fn len_after_publish(&self, name: &str) -> Option<usize> {
        if let Some(update) = self.updates.iter().find(|update| update.name == name) {
            return Some(update.value.len());
        }
        self.store
            .values
            .get(name)
            .map(|binding| binding.cell.state.load().value.len())
    }

    /// A handle that reads validated staged bytes when the cell still holds
    /// the pre-publication generation.
    pub(crate) fn secret_with_staged(&self, name: &str) -> Option<SecretRef> {
        let binding = self.store.values.get(name)?;
        if let Some(update) = self.updates.iter().find(|update| update.name == name) {
            return Some(SecretRef {
                cell: Arc::clone(&binding.cell),
                pending: Some(Arc::clone(binding.staged_view(update))),
            });
        }
        Some(binding.secret())
    }

    /// Merge health and return the replacement without writing shared cells.
    ///
    /// Call only after accepting the reload. Hold `previous`'s refresh lock
    /// until the replacement is installed. Apply staged cell writes with
    /// [`SharedPublication::apply_staged_cells`] only after the replacement
    /// runtime is published, so an old snapshot cannot capture staged
    /// provenance bytes before the swap.
    pub(crate) fn publish(self, previous: Option<&SecretStore>) -> PublishedSecrets {
        let ReloadedSecrets {
            reused_health,
            store,
            updates,
            ..
        } = self;
        for update in &updates {
            if let Some(binding) = store.values.get(&update.name) {
                binding.staged_view(update);
            }
        }
        if let Some(previous) = previous {
            for reused in &reused_health {
                if let Some(source) = previous.health.get(&reused.name)
                    && let Some(target) = store.health.get(&reused.name)
                {
                    let current = source.load_full();
                    let serves = store
                        .values
                        .values()
                        .any(|binding| binding.provider_name == reused.name);
                    let mut merged = (*current).clone();
                    if !serves {
                        merged.health.failing = false;
                    } else if let (Some(confirmed_at), Some(confirmed_observed)) =
                        (reused.confirmed_at, reused.confirmed_observed)
                    {
                        // An old reference's refresh cannot confirm replacement
                        // bindings. Event order preserves later outages even if
                        // wall-clock timestamps tie or move backwards.
                        let later_failure = merged.failure_observed > confirmed_observed;
                        if reused.fully_read {
                            merged.health.last_success = Some(confirmed_at);
                            merged.health.failing = later_failure;
                        } else {
                            // Old-store reads cannot confirm newly added bindings.
                            merged.health.last_success =
                                merged.health.last_success.map(|at| at.min(confirmed_at));
                            merged.health.failing |= later_failure;
                        }
                    }
                    target.store(Arc::new(merged));
                }
            }
        }
        PublishedSecrets { store, updates }
    }
}

/// A replacement store whose shared-cell writes are still pending.
pub(crate) struct PublishedSecrets {
    store: SecretStore,
    updates: Vec<StagedUpdate>,
}

impl PublishedSecrets {
    /// Wrap the replacement for installation. Carried cells still expose
    /// previous bytes until [`SharedPublication::apply_staged_cells`].
    #[must_use]
    pub(crate) fn share(self) -> SharedPublication {
        let store = Arc::new(self.store);
        SharedPublication {
            store,
            updates: self.updates,
        }
    }

    /// Apply any staged writes and take the owned store.
    ///
    /// Used by the first resolve, which never shares the store before
    /// publication completes.
    #[must_use]
    pub(crate) fn finish(self) -> SecretStore {
        let panics = self.store.apply_staged_cells(self.updates).finish();
        for name in panics {
            report_observer_panic(&name);
        }
        self.store
    }
}

/// An installed replacement whose staged cell writes are still pending.
pub(crate) struct SharedPublication {
    store: Arc<SecretStore>,
    updates: Vec<StagedUpdate>,
}

impl SharedPublication {
    /// The replacement store already published to readers.
    #[must_use]
    pub(crate) fn store(&self) -> Arc<SecretStore> {
        Arc::clone(&self.store)
    }

    /// Write staged values into the shared cells they were retained against.
    ///
    /// Visible through every `Arc` of this store and through any
    /// [`SecretRef`] that already pointed at those cells.
    ///
    /// Complete the returned notifications only after releasing the refresh
    /// publication gate, then report any observer failures.
    pub(crate) fn apply_staged_cells(self) -> PublishedNotifications {
        self.store.apply_staged_cells(self.updates)
    }
}

#[derive(Default)]
#[must_use]
struct CellUpdate {
    changed: bool,
    observers: Vec<Arc<dyn SecretRotationObserver>>,
    panics: Vec<Box<dyn std::any::Any + Send>>,
}

impl CellUpdate {
    fn complete_notifications(self) -> bool {
        let mut panicked = !self.panics.is_empty();
        for payload in self.panics {
            dispose_observer_panic(payload);
        }
        for observer in self.observers {
            if let Err(payload) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(observer)))
            {
                panicked = true;
                dispose_observer_panic(payload);
            }
        }
        panicked
    }
}

/// Notification owners retained until publication locks are released.
#[must_use]
pub(crate) struct PublishedNotifications {
    updates: Vec<(String, CellUpdate)>,
}

impl PublishedNotifications {
    /// Release observers and panic payloads after publication locks are dropped.
    /// Returns bindings whose notification or disposal panicked.
    pub(crate) fn finish(self) -> Vec<String> {
        self.updates
            .into_iter()
            .filter_map(|(name, update)| update.complete_notifications().then_some(name))
            .collect()
    }
}

#[derive(Clone)]
struct ObservedFailure {
    failure: ProviderFailure,
    observed: u64,
}

impl ObservedFailure {
    fn new(reason: String, gate: &RefreshGate) -> Self {
        Self {
            failure: ProviderFailure {
                at: Utc::now(),
                reason,
            },
            observed: gate.observe(),
        }
    }
}

struct PendingFailure<'a> {
    cell: &'a SecretCell,
    error: SecretResolveError,
    failure: ObservedFailure,
}

struct StagedUpdate {
    name: String,
    cell: Arc<SecretCell>,
    confirmed_at: DateTime<Utc>,
    tracks_rotation: bool,
    value: Zeroizing<String>,
}

// Observation order stays private so hosts can construct ProviderFailure.
#[derive(Clone)]
struct ProviderState {
    failure_observed: u64,
    health: ProviderHealth,
}

impl From<ProviderHealth> for ProviderState {
    fn from(health: ProviderHealth) -> Self {
        Self {
            failure_observed: 0,
            health,
        }
    }
}

struct ReusedHealth {
    name: String,
    confirmed_at: Option<DateTime<Utc>>,
    /// Start of the provider's full replacement confirmation window.
    confirmed_observed: Option<u64>,
    fully_read: bool,
}

/// Serializes refresh publication.
///
/// Shared by stores that share cells. The mutex is not held across a provider
/// read. Health outcome ordering is per-provider on the store.
/// `observations` orders health merges across wall-clock ties.
struct RefreshGate {
    lock: Mutex<()>,
    next: AtomicU64,
    observations: AtomicU64,
}

impl RefreshGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            lock: Mutex::new(()),
            next: AtomicU64::new(0),
            observations: AtomicU64::new(0),
        })
    }

    fn observe(&self) -> u64 {
        self.observations.fetch_add(1, AtomicOrdering::AcqRel) + 1
    }
}

/// Every declared value, resolved.
pub struct SecretStore {
    /// The block these bindings were resolved from.
    ///
    /// Held here rather than beside the store so the two cannot drift: a
    /// reload compares against the declaration that produced the values in
    /// memory, not against whatever config was installed last.
    declared: SecretsConfig,
    values: HashMap<String, Binding>,
    /// How each declared provider's refreshes have been going. Keyed by every
    /// provider the document declared, including one no value is bound to, so
    /// a host alarming on a name can tell "declared and idle" from "not
    /// declared".
    health: HashMap<String, ArcSwap<ProviderState>>,
    /// Newest refresh ticket that recorded a health outcome for each provider.
    /// Per-provider so a success for `aa` cannot block recovery recording for
    /// `zz`.
    provider_applied: HashMap<String, AtomicU64>,
    /// Serializes refreshes so two callers cannot interleave publication, and
    /// so a slow refresh does not overwrite a newer one. Stores that share
    /// cells after a reload share one gate. The lock is not held across a
    /// provider read.
    gate: Arc<RefreshGate>,
    /// Set when a reload replaces this store. A refresh that starts afterward
    /// returns an empty report; one already in flight skips writing cells.
    retired: Arc<AtomicBool>,
}

impl SecretStore {
    /// Build every provider and read every declared value.
    ///
    /// Fail-fast: the first value that cannot be read stops the whole thing.
    /// A value that has never resolved once has no last-good to fall back to,
    /// so there is no degraded state to start in, only a missing credential a
    /// consumer would discover on a request.
    ///
    /// Values resolve in name order, so a document with two broken secrets
    /// reports the same one on every run.
    ///
    /// # Errors
    ///
    /// Returns [`SecretResolveError`] naming the value and provider that
    /// failed. A malformed `secrets:` block surfaces here too, as a
    /// [`SecretError::Config`] against the value that exposed it.
    pub async fn resolve(
        config: &SecretsConfig,
        registry: &SecretProviderRegistry,
    ) -> Result<Self, SecretResolveError> {
        Ok(Self::resolve_replacing(config, registry, None)
            .await?
            .publish(None)
            .finish())
    }

    /// Resolve `config`, retaining bindings whose provider and reference are
    /// unchanged from `previous`.
    ///
    /// Existing [`SecretRef`] handles remain valid for retained bindings.
    /// Provider settings changes require new reads; their values take effect
    /// only after [`ReloadedSecrets::publish`]. Failure leaves `previous`
    /// unchanged.
    ///
    /// Unchanged provider declarations retain their sessions.
    ///
    /// # Errors
    ///
    /// Returns [`SecretResolveError`] naming the value and provider that
    /// failed, as [`Self::resolve`] does. Nothing on `previous` is modified.
    pub(crate) async fn resolve_replacing(
        config: &SecretsConfig,
        registry: &SecretProviderRegistry,
        previous: Option<&Self>,
    ) -> Result<ReloadedSecrets, SecretResolveError> {
        config.validate().map_err(|source| SecretResolveError {
            secret: String::new(),
            provider: String::new(),
            source,
        })?;

        let mut providers: HashMap<String, Arc<dyn SecretProvider>> = HashMap::new();
        let mut reused_provider: HashMap<String, bool> = HashMap::new();
        let mut declared_providers: Vec<_> = config.providers.iter().collect();
        declared_providers.sort_by(|a, b| a.0.cmp(b.0));
        for (name, declared) in declared_providers {
            let reused = previous.and_then(|previous| {
                if previous.declared.providers.get(name) != Some(declared) {
                    return None;
                }
                // The provider lives on the bindings that use it. One with no
                // values was never built into something that can be reused.
                previous
                    .values
                    .values()
                    .find(|binding| binding.provider_name == *name)
                    .map(|binding| Arc::clone(&binding.provider))
            });
            let was_reused = reused.is_some();
            let provider = match reused {
                Some(provider) => provider,
                None => registry
                    .build(name, declared)
                    .map_err(|source| SecretResolveError {
                        secret: String::new(),
                        provider: name.clone(),
                        source,
                    })?,
            };
            reused_provider.insert(name.clone(), was_reused);
            providers.insert(name.clone(), provider);
        }

        let mut values = HashMap::new();
        let mut updates = Vec::new();
        let mut carried = 0;
        let mut confirmed_at: HashMap<&str, (DateTime<Utc>, u64)> = HashMap::new();
        let mut unread_providers = HashSet::new();
        let gate = previous.map_or_else(RefreshGate::new, |previous| Arc::clone(&previous.gate));
        let mut declared_values: Vec<_> = config.values.iter().collect();
        declared_values.sort_by(|a, b| a.0.cmp(b.0));
        for (name, declared) in declared_values {
            // `validate` already rejected this, so reaching it means the two
            // checks disagree. Erroring rather than asserting keeps a future
            // edit to either one from turning a config fault into a panic.
            let Some(provider) = providers.get(&declared.provider) else {
                return Err(SecretResolveError {
                    secret: name.clone(),
                    provider: declared.provider.clone(),
                    source: SecretError::config(format!(
                        "secret `{name}` names provider `{}`, which is not declared under \
                         `secrets.providers`",
                        declared.provider
                    )),
                });
            };
            let carried_cell = previous.and_then(|previous| {
                let binding = previous.values.get(name)?;
                (binding.provider_name == declared.provider
                    && binding.reference == declared.reference)
                    .then(|| Arc::clone(&binding.cell))
            });
            let cell = if let Some(cell) = carried_cell {
                carried += 1;
                // A failed reload must leave every retained binding unchanged,
                // including values read successfully from a rebuilt provider.
                if reused_provider
                    .get(&declared.provider)
                    .copied()
                    .unwrap_or(false)
                {
                    unread_providers.insert(declared.provider.as_str());
                } else {
                    let confirmation_started = gate.observe();
                    let value =
                        provider
                            .get_secret(&declared.reference)
                            .await
                            .map_err(|source| SecretResolveError {
                                secret: name.clone(),
                                provider: declared.provider.clone(),
                                source,
                            })?;
                    let at = Utc::now();
                    confirmed_at
                        .entry(declared.provider.as_str())
                        .and_modify(|(confirmed, _)| *confirmed = (*confirmed).min(at))
                        .or_insert((at, confirmation_started));
                    updates.push(StagedUpdate {
                        name: name.clone(),
                        cell: Arc::clone(&cell),
                        confirmed_at: at,
                        tracks_rotation: provider.tracks_rotation(),
                        value,
                    });
                }
                cell
            } else {
                let confirmation_started = gate.observe();
                let value = provider
                    .get_secret(&declared.reference)
                    .await
                    .map_err(|source| SecretResolveError {
                        secret: name.clone(),
                        provider: declared.provider.clone(),
                        source,
                    })?;
                let at = Utc::now();
                confirmed_at
                    .entry(declared.provider.as_str())
                    .and_modify(|(confirmed, _)| *confirmed = (*confirmed).min(at))
                    .or_insert((at, confirmation_started));
                Arc::new(SecretCell::new(value, provider.tracks_rotation(), Some(at)))
            };
            values.insert(
                name.clone(),
                Binding {
                    pending: std::sync::OnceLock::new(),
                    provider_name: declared.provider.clone(),
                    provider: Arc::clone(provider),
                    reference: declared.reference.clone(),
                    cell,
                },
            );
        }

        // Reused health is copied at publication: a refresh can complete while
        // providers are resolving. Separate slots keep retired stores
        // from observing the replacement's later refreshes.
        let resolved_at = Utc::now();
        let mut health = HashMap::new();
        let mut provider_applied = HashMap::new();
        for name in providers.keys() {
            health.insert(
                name.clone(),
                ArcSwap::from_pointee(ProviderState::from(ProviderHealth {
                    last_success: Some(
                        confirmed_at
                            .get(name.as_str())
                            .map_or(resolved_at, |(at, _)| *at),
                    ),
                    last_failure: None,
                    failing: false,
                })),
            );
            provider_applied.insert(name.clone(), AtomicU64::new(0));
        }

        Ok(ReloadedSecrets {
            reused_health: reused_provider
                .into_iter()
                .filter_map(|(name, reused)| {
                    reused.then(|| {
                        let fully_read = !unread_providers.contains(name.as_str());
                        let (confirmed_at, confirmed_observed) = confirmed_at
                            .get(name.as_str())
                            .copied()
                            .map_or((None, None), |(at, observed)| (Some(at), Some(observed)));
                        ReusedHealth {
                            name,
                            confirmed_at,
                            confirmed_observed,
                            fully_read,
                        }
                    })
                })
                .collect(),
            store: Self {
                declared: config.clone(),
                values,
                health,
                provider_applied,
                gate,
                retired: Arc::new(AtomicBool::new(false)),
            },
            updates,
            carried,
        })
    }

    /// An empty store, for a deployment declaring no secrets.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            declared: SecretsConfig::default(),
            values: HashMap::new(),
            health: HashMap::new(),
            provider_applied: HashMap::new(),
            gate: RefreshGate::new(),
            retired: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The store is being replaced. Refreshes against it must not write cells
    /// it may share with the replacement.
    pub(crate) fn retire(&self) {
        self.retired.store(true, AtomicOrdering::Release);
    }

    /// Hold the refresh lock until publication or a refresh finishes.
    pub(crate) async fn lock_refresh(&self) -> futures::lock::MutexGuard<'_, ()> {
        self.gate.lock.lock().await
    }

    /// The `secrets:` block these values were resolved from.
    #[must_use]
    pub fn declared(&self) -> &SecretsConfig {
        &self.declared
    }

    /// A handle to one declared value, or `None` when nothing declares it.
    #[must_use]
    pub fn secret(&self, name: &str) -> Option<SecretRef> {
        self.values.get(name).map(Binding::secret)
    }

    /// The current value of one declared secret.
    ///
    /// For a caller that reads at the point of use and keeps nothing, which is
    /// what the header-rendering path does.
    #[must_use]
    pub fn value(&self, name: &str) -> Option<Zeroizing<String>> {
        self.values.get(name).map(Binding::value)
    }

    /// Whether a name is declared. Config validation asks this without
    /// touching the value.
    #[must_use]
    pub fn declares(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }

    /// Every declared name, sorted.
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.values.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }

    /// Whether anything is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// When this provider last re-read all of its values without a failure.
    ///
    /// Kept across a failure, so the gap between this and now is how long the
    /// credentials in memory have gone unconfirmed against the backend. That
    /// gap is what a host alarms on, and it is the exposure this design accepts
    /// in exchange for serving through a backend outage.
    ///
    /// `None` only for a provider nothing declares. Whether the most recent
    /// refresh failed is [`Self::provider_health`].
    #[must_use]
    pub fn provider_last_success(&self, provider: &str) -> Option<DateTime<Utc>> {
        self.health
            .get(provider)
            .and_then(|state| state.load().health.last_success)
    }

    /// How this provider's refreshes have been going, or `None` when nothing
    /// declares it.
    #[must_use]
    pub fn provider_health(&self, provider: &str) -> Option<ProviderHealth> {
        self.health
            .get(provider)
            .map(|state| state.load().health.clone())
    }

    /// Re-read every declared value.
    ///
    /// Driven by the host rather than by a task this module spawns, because a
    /// spawned ticker binds to whichever runtime started it and a host that
    /// initializes on a short-lived runtime loses it silently. A host that
    /// never calls this keeps its startup values, which is a documented
    /// behaviour rather than a refresh that stopped without saying so.
    ///
    /// A value that fails keeps its last-good bytes: a stale credential still
    /// serves traffic and a missing one does not. The report names what failed
    /// so the host can log, meter, and alarm on it.
    ///
    /// A superseded refresh reports only results that already committed.
    /// Pending failures superseded by newer outcomes for the same binding
    /// are omitted.
    ///
    /// Values are re-read a provider at a time, so one backend's reads stay
    /// together and a host can reason about the load it puts on each.
    pub async fn refresh(&self) -> RefreshReport {
        self.refresh_with_status().await.into_report()
    }

    /// Re-read declared values and retain this store's expected binding count.
    ///
    /// Reported outcomes have the same contract as [`Self::refresh`]. The
    /// expected count belongs to this store, including when it is retired or
    /// a newer refresh supersedes part of the pass.
    ///
    /// [`Self::refresh`]: Self::refresh
    pub async fn refresh_with_status(&self) -> RefreshOutcome {
        let report = self.refresh_inner().await;
        RefreshOutcome {
            expected_bindings: Some(self.values.len()),
            report,
        }
    }

    async fn refresh_inner(&self) -> RefreshReport {
        let ticket = {
            let _guard = self.gate.lock.lock().await;
            if self.retired.load(AtomicOrdering::Acquire) {
                return RefreshReport::default();
            }
            self.gate.next.fetch_add(1, AtomicOrdering::AcqRel) + 1
        };

        let mut by_provider: BTreeMap<&str, Vec<(&str, &Binding)>> = BTreeMap::new();
        for (name, binding) in &self.values {
            by_provider
                .entry(binding.provider_name.as_str())
                .or_default()
                .push((name.as_str(), binding));
        }

        let mut report = RefreshReport::default();
        for (provider_name, mut bound) in by_provider {
            bound.sort_unstable_by_key(|(name, _)| *name);
            let mut pending_failures = Vec::new();
            for &(name, binding) in &bound {
                match binding.provider.get_secret(&binding.reference).await {
                    Ok(value) => {
                        let at = Utc::now();
                        let outcome = {
                            let _guard = self.gate.lock.lock().await;
                            if self.retired.load(AtomicOrdering::Acquire) {
                                return report;
                            }
                            // A newer write to another binding cannot supersede this one.
                            binding.cell.commit_if_current(ticket, value, at)
                        };
                        if let Some(outcome) = outcome {
                            if outcome.changed {
                                report.updated.push(name.to_owned());
                            } else {
                                report.unchanged += 1;
                            }
                            // No later await can cancel or transfer this committed diagnostic.
                            if outcome.complete_notifications() {
                                report_observer_panic(name);
                            }
                        }
                    },
                    Err(source) => {
                        let failure = ObservedFailure::new(source.to_string(), &self.gate);
                        pending_failures.push(PendingFailure {
                            cell: &binding.cell,
                            error: SecretResolveError {
                                secret: name.to_owned(),
                                provider: provider_name.to_owned(),
                                source,
                            },
                            failure,
                        });
                    },
                }
            }
            let _guard = self.gate.lock.lock().await;
            if self.retired.load(AtomicOrdering::Acquire) {
                return report;
            }
            // Per-provider ordering: a newer outcome for `aa` must not block
            // recording recovery for `zz`, but still blocks an older pass for
            // the same provider from clearing a newer failure.
            let provider_applied = self
                .provider_applied
                .get(provider_name)
                .map(|slot| slot.load(AtomicOrdering::Acquire))
                .unwrap_or(0);
            if ticket < provider_applied {
                continue;
            }
            pending_failures.retain(|pending| pending.cell.observe_if_current(ticket));
            let failure = pending_failures
                .iter()
                .max_by_key(|pending| pending.failure.observed)
                .map(|pending| pending.failure.clone());
            if let Some(slot) = self.provider_applied.get(provider_name) {
                slot.store(ticket, AtomicOrdering::Release);
            }
            self.record_refresh(provider_name, failure, oldest_confirmation(&bound));
            report
                .failed
                .extend(pending_failures.into_iter().map(|pending| pending.error));
        }
        report
    }

    fn apply_staged_cells(&self, updates: Vec<StagedUpdate>) -> PublishedNotifications {
        let mut notifications = Vec::new();
        for update in updates {
            let outcome = update
                .cell
                .replace_if_changed(update.value, update.tracks_rotation);
            update
                .cell
                .confirmed_at
                .store(Some(Arc::new(update.confirmed_at)));
            if let Some(pending) = self
                .values
                .get(&update.name)
                .and_then(|binding| binding.pending.get())
            {
                pending.state.store(None);
            }
            notifications.push((update.name, outcome));
        }
        PublishedNotifications {
            updates: notifications,
        }
    }

    /// Fold one provider's result into its health, keeping what the other
    /// outcome established.
    ///
    /// A success keeps the last failure, so a flapping provider stays visible
    /// as one. A failure keeps the last success, which is the timestamp a
    /// staleness alarm subtracts from now; clearing it would leave the host
    /// unable to tell a provider that failed a moment ago from one that has
    /// been failing since startup.
    fn record_refresh(
        &self,
        provider: &str,
        failure: Option<ObservedFailure>,
        confirmed_at: Option<DateTime<Utc>>,
    ) {
        let Some(slot) = self.health.get(provider) else {
            return;
        };
        let mut updated = (**slot.load()).clone();
        match failure {
            None => {
                if let Some(at) = confirmed_at {
                    updated.health.last_success = Some(at);
                }
                updated.health.failing = false;
            },
            Some(failure) => {
                if failure.observed >= updated.failure_observed {
                    updated.failure_observed = failure.observed;
                    updated.health.last_failure = Some(failure.failure);
                }
                updated.health.failing = true;
            },
        }
        slot.store(Arc::new(updated));
    }
}

impl fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretStore")
            .field("values", &self.names())
            .finish_non_exhaustive()
    }
}

/// Report a committed observer failure after releasing publication locks.
pub(crate) fn report_observer_panic(name: &str) {
    tracing::error!(secret = %name, "secret rotation observer panicked");
}

fn dispose_observer_panic(payload: Box<dyn std::any::Any + Send>) {
    if let Err(secondary) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(payload)))
    {
        // Another destructor-panicking payload could repeat indefinitely.
        let _retained = std::mem::ManuallyDrop::new(secondary);
    }
}

fn oldest_confirmation(bindings: &[(&str, &Binding)]) -> Option<DateTime<Utc>> {
    let mut oldest: Option<DateTime<Utc>> = None;
    for (_, binding) in bindings {
        let at = *binding.cell.confirmed_at.load_full()?;
        oldest = Some(oldest.map_or(at, |prior| prior.min(at)));
    }
    oldest
}

/// A store holding one value under one name, for tests elsewhere in the crate
/// that need something to read a `secret.<name>` source against.
///
/// Assembled directly rather than through [`SecretStore::resolve`], so a caller
/// needs no backend, no temp file, and no runtime. The provider it carries
/// answers with the same bytes forever, which makes [`SecretStore::refresh`] a
/// no-op here; rotation is exercised against a real backend in the engine's own
/// tests, where it is the file being rewritten that makes the test mean
/// something.
#[cfg(test)]
pub(crate) fn fixed(name: &str, value: &str) -> SecretStore {
    struct Fixed(String);

    #[async_trait::async_trait]
    impl SecretProvider for Fixed {
        async fn get_secret(&self, _reference: &str) -> Result<Zeroizing<String>, SecretError> {
            Ok(Zeroizing::new(self.0.clone()))
        }
    }

    let mut values = HashMap::new();
    values.insert(
        name.to_owned(),
        Binding {
            pending: std::sync::OnceLock::new(),
            provider_name: "fixed".to_owned(),
            provider: Arc::new(Fixed(value.to_owned())),
            reference: name.to_owned(),
            cell: Arc::new(SecretCell::tracked(Zeroizing::new(value.to_owned()))),
        },
    );
    let mut provider_applied = HashMap::new();
    provider_applied.insert("fixed".to_owned(), AtomicU64::new(0));
    SecretStore {
        declared: SecretsConfig::default(),
        values,
        health: HashMap::new(),
        provider_applied,
        gate: RefreshGate::new(),
        retired: Arc::new(AtomicBool::new(false)),
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use std::sync::atomic::Ordering;

    use async_trait::async_trait;

    use super::super::config::SecretProviderConfig;
    use super::super::provider::SecretProviderFactory;
    use super::*;

    /// A provider whose answers the test controls.
    struct Scripted {
        value: std::sync::Mutex<Result<String, SecretError>>,
        reads: AtomicU64,
    }

    impl Scripted {
        fn new(value: &str) -> Arc<Self> {
            Arc::new(Self {
                value: std::sync::Mutex::new(Ok(value.to_owned())),
                reads: AtomicU64::new(0),
            })
        }

        fn set(&self, value: &str) {
            *self.value.lock().expect("not poisoned") = Ok(value.to_owned());
        }

        fn fail(&self) {
            *self.value.lock().expect("not poisoned") =
                Err(SecretError::backend("the backend is unreachable"));
        }

        fn reads(&self) -> u64 {
            self.reads.load(Ordering::Relaxed)
        }
    }

    #[async_trait]
    impl SecretProvider for Scripted {
        async fn get_secret(&self, _reference: &str) -> Result<Zeroizing<String>, SecretError> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.value
                .lock()
                .expect("not poisoned")
                .clone()
                .map(Zeroizing::new)
        }
    }

    /// A store over one scripted provider, built without going through config.
    fn store_over(provider: Arc<Scripted>) -> SecretStore {
        store_over_value(provider, "first")
    }

    /// The same, for a test that needs the cell to start at a known value.
    fn store_over_value(provider: Arc<Scripted>, initial: &str) -> SecretStore {
        let provider: Arc<dyn SecretProvider> = provider;
        let mut values = HashMap::new();
        values.insert(
            "api_key".to_owned(),
            Binding {
                pending: std::sync::OnceLock::new(),
                provider_name: "scripted".to_owned(),
                provider,
                reference: "ignored".to_owned(),
                cell: Arc::new(SecretCell::tracked(Zeroizing::new(initial.to_owned()))),
            },
        );
        // Never refreshed, so no success and no failure yet. `resolve` seeds a
        // success instead, which is why these tests assert on movement rather
        // than on an absolute stamp.
        let mut health = HashMap::new();
        health.insert(
            "scripted".to_owned(),
            ArcSwap::from_pointee(ProviderState::from(ProviderHealth {
                last_success: None,
                last_failure: None,
                failing: false,
            })),
        );
        let mut provider_applied = HashMap::new();
        provider_applied.insert("scripted".to_owned(), AtomicU64::new(0));
        SecretStore {
            declared: SecretsConfig::default(),
            values,
            health,
            provider_applied,
            gate: RefreshGate::new(),
            retired: Arc::new(AtomicBool::new(false)),
        }
    }

    fn scripted_config(values: &str) -> SecretsConfig {
        scripted_config_with_tag("initial", values)
    }

    fn scripted_config_with_tag(tag: &str, values: &str) -> SecretsConfig {
        serde_yaml::from_str(&format!(
            "
providers:
  scripted: {{ kind: scripted, tag: {tag} }}
values:
{values}
"
        ))
        .expect("valid yaml")
    }

    #[tokio::test]
    async fn a_retired_stores_refresh_does_not_overwrite_a_shared_cell() {
        let provider = Scripted::new("before-reload");
        let registry = scripted_registry(Arc::clone(&provider));
        let first = SecretStore::resolve(
            &scripted_config("  api_key: { provider: scripted, ref: first }\n"),
            &registry,
        )
        .await
        .expect("resolves");
        let handle = first.secret("api_key").expect("declared");

        provider.set("after-reload");
        let reloaded = SecretStore::resolve_replacing(
            &scripted_config_with_tag("rebuilt", "  api_key: { provider: scripted, ref: first }\n"),
            &registry,
            Some(&first),
        )
        .await
        .expect("the provider is rebuilt")
        .publish(Some(&first))
        .finish();

        first.retire();
        provider.set("stale-from-old-refresh");
        let report = first.refresh().await;
        assert!(report.is_ok(), "{report:?}");
        assert!(
            report.updated.is_empty() && report.unchanged == 0 && report.failed.is_empty(),
            "a retired store reports nothing: {report:?}"
        );
        assert_eq!(handle.get().as_str(), "after-reload");
        assert_eq!(
            reloaded.value("api_key").expect("declared").as_str(),
            "after-reload"
        );
    }

    #[tokio::test]
    async fn a_held_ref_sees_a_refreshed_value() {
        let provider = Scripted::new("second");
        let store = store_over(Arc::clone(&provider));
        let handle = store.secret("api_key").expect("declared");

        assert_eq!(handle.get().as_str(), "first");
        assert_eq!(handle.generation(), 0);

        let report = store.refresh().await;
        assert!(report.is_ok(), "{report:?}");
        assert_eq!(report.updated, vec!["api_key".to_owned()]);

        // The same handle, not a new one: this is what a plugin holds.
        assert_eq!(handle.get().as_str(), "second");
        assert_eq!(handle.generation(), 1);
    }

    /// Records what a reader could see while it is told about a rotation.
    struct Watcher {
        handle: SecretRef,
        saw: std::sync::Mutex<Vec<(u64, u64, String)>>,
    }

    impl SecretRotationObserver for Watcher {
        fn rotating(&self, next: u64) {
            let snapshot = self.handle.snapshot();
            self.saw.lock().expect("not poisoned").push((
                next,
                snapshot.generation(),
                snapshot.value().to_owned(),
            ));
        }
    }

    fn watch(handle: &SecretRef) -> Arc<Watcher> {
        let watcher = Arc::new(Watcher {
            handle: handle.clone(),
            saw: std::sync::Mutex::default(),
        });
        let observer: Arc<dyn SecretRotationObserver> = watcher.clone();
        handle.observe_rotation(Arc::downgrade(&observer));
        watcher
    }

    #[tokio::test]
    async fn an_observer_hears_of_a_rotation_before_it_is_readable() {
        let provider = Scripted::new("second");
        let store = store_over(Arc::clone(&provider));
        let watcher = watch(&store.secret("api_key").expect("declared"));

        store.refresh().await;
        store.refresh().await;
        provider.fail();
        store.refresh().await;
        provider.set("third");
        store.refresh().await;

        assert_eq!(
            *watcher.saw.lock().expect("not poisoned"),
            [(1, 0, "first".to_owned()), (2, 1, "second".to_owned()),],
            "only a change is announced, and the old value is still the readable one"
        );
    }

    #[tokio::test]
    async fn a_dropped_observer_is_forgotten() {
        let provider = Scripted::new("second");
        let store = store_over(Arc::clone(&provider));
        let handle = store.secret("api_key").expect("declared");
        drop(watch(&handle));
        let kept = watch(&handle);

        store.refresh().await;
        assert_eq!(kept.saw.lock().expect("not poisoned").len(), 1);
        assert_eq!(
            handle.cell.observers.lock().expect("not poisoned").len(),
            1,
            "only the live observer is retained"
        );
    }

    #[tokio::test]
    async fn concurrent_readers_never_pair_a_generation_with_another_value() {
        let provider = Scripted::new("0");
        let store = Arc::new(store_over_value(Arc::clone(&provider), "0"));
        let handle = store.secret("api_key").expect("declared");
        let readers: Vec<_> = std::iter::repeat_with(|| {
            let handle = handle.clone();
            tokio::task::spawn_blocking(move || {
                for _ in 0..2_000 {
                    let snapshot = handle.snapshot();
                    assert_eq!(snapshot.value(), snapshot.generation().to_string());
                }
            })
        })
        .take(4)
        .collect();
        for generation in 1..=200_u64 {
            provider.set(&generation.to_string());
            store.refresh().await;
        }
        for reader in readers {
            reader.await.expect("reader");
        }
    }

    #[tokio::test]
    async fn a_provider_says_whether_its_values_track_rotation() {
        struct Aliased;

        #[async_trait]
        impl SecretProvider for Aliased {
            async fn get_secret(&self, _: &str) -> Result<Zeroizing<String>, SecretError> {
                Ok(Zeroizing::new("alias/current".to_owned()))
            }

            fn tracks_rotation(&self) -> bool {
                false
            }
        }

        struct Factory;

        impl super::super::provider::SecretProviderFactory for Factory {
            fn kind(&self) -> &str {
                "aliased"
            }

            fn build(
                &self,
                _: &super::super::config::SecretProviderConfig,
            ) -> Result<Arc<dyn SecretProvider>, SecretError> {
                Ok(Arc::new(Aliased))
            }
        }

        let mut registry = SecretProviderRegistry::new();
        registry.register(Box::new(Factory));
        let config: SecretsConfig = serde_yaml::from_str(
            "providers:\n  p: { kind: aliased }\nvalues:\n  v: { provider: p, ref: r }\n",
        )
        .expect("config");
        let store = SecretStore::resolve(&config, &registry)
            .await
            .expect("resolves");

        assert!(!store.secret("v").expect("declared").tracks_rotation());
        assert!(
            SecretRef::fixed("x").tracks_rotation(),
            "the store's own change detection is the default"
        );
    }

    #[tokio::test]
    async fn an_unchanged_value_does_not_move_the_generation() {
        let provider = Scripted::new("first");
        let store = store_over(Arc::clone(&provider));
        let handle = store.secret("api_key").expect("declared");

        let report = store.refresh().await;
        assert!(report.updated.is_empty(), "{report:?}");
        assert_eq!(report.unchanged, 1);
        assert_eq!(
            handle.generation(),
            0,
            "a consumer reconnecting on a generation change must not reconnect on every tick"
        );
    }

    #[tokio::test]
    async fn a_failed_refresh_keeps_the_last_good_value() {
        let provider = Scripted::new("second");
        let store = store_over(Arc::clone(&provider));
        let handle = store.secret("api_key").expect("declared");

        store.refresh().await;
        assert_eq!(handle.get().as_str(), "second");

        provider.fail();
        let report = store.refresh().await;
        assert!(!report.is_ok(), "the backend failed");
        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.failed[0].secret, "api_key");

        assert_eq!(
            handle.get().as_str(),
            "second",
            "a stale credential serves traffic; a cleared one does not"
        );
        assert_eq!(handle.generation(), 1, "a failure is not a change");

        provider.set("third");
        let report = store.refresh().await;
        assert!(report.is_ok());
        assert_eq!(handle.get().as_str(), "third");
    }

    /// A staleness alarm subtracts the last success from now, so the failure
    /// that makes the credential stale must not be what erases the timestamp.
    #[tokio::test]
    async fn a_failure_keeps_the_last_success_and_reports_itself() {
        let provider = Scripted::new("second");
        let store = store_over(Arc::clone(&provider));

        store.refresh().await;
        let confirmed = store
            .provider_last_success("scripted")
            .expect("a successful refresh records when it happened");

        provider.fail();
        store.refresh().await;

        let health = store.provider_health("scripted").expect("declared");
        assert_eq!(
            health.last_success,
            Some(confirmed),
            "the age of the last success is what a staleness alarm reads"
        );
        assert!(health.failing, "the most recent refresh failed");
        let failure = health.last_failure.expect("the failure is reported");
        assert!(failure.reason.contains("unreachable"), "{}", failure.reason);
        assert!(failure.at >= confirmed);

        provider.set("third");
        store.refresh().await;
        let health = store.provider_health("scripted").expect("declared");
        assert!(!health.failing, "a success clears the current failure");
        assert!(
            health.last_success > Some(confirmed),
            "a success advances the timestamp"
        );
        assert!(
            health.last_failure.is_some(),
            "the earlier failure stays visible, so flapping is not invisible"
        );
    }

    #[tokio::test]
    async fn an_undeclared_provider_has_no_health() {
        let store = store_over(Scripted::new("first"));
        assert!(store.provider_health("scripted").is_some());
        assert!(
            store.provider_health("no-such-provider").is_none(),
            "a name nothing declares is not a healthy provider"
        );
    }

    #[tokio::test]
    async fn refreshes_do_not_overlap() {
        let provider = Scripted::new("first");
        let store = Arc::new(store_over(Arc::clone(&provider)));

        let (a, b) = tokio::join!(store.refresh(), store.refresh());
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(provider.reads(), 2, "each refresh reads once, in turn");
    }

    #[tokio::test]
    async fn an_older_refresh_does_not_overwrite_a_newer_one() {
        struct Suspending {
            answer: std::sync::Mutex<String>,
            reads: AtomicU64,
            entered: tokio::sync::Notify,
            release: tokio::sync::Notify,
        }

        #[async_trait]
        impl SecretProvider for Suspending {
            async fn get_secret(&self, _reference: &str) -> Result<Zeroizing<String>, SecretError> {
                let read = self.reads.fetch_add(1, Ordering::Relaxed) + 1;
                let value = self.answer.lock().expect("not poisoned").clone();
                if read == 1 {
                    self.entered.notify_one();
                    self.release.notified().await;
                }
                Ok(Zeroizing::new(value))
            }
        }

        let provider = Arc::new(Suspending {
            answer: std::sync::Mutex::new("older".to_owned()),
            reads: AtomicU64::new(0),
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let provider_dyn: Arc<dyn SecretProvider> = provider.clone();
        let mut values = HashMap::new();
        values.insert(
            "api_key".to_owned(),
            Binding {
                pending: std::sync::OnceLock::new(),
                provider_name: "scripted".to_owned(),
                provider: provider_dyn,
                reference: "ignored".to_owned(),
                cell: Arc::new(SecretCell::tracked(Zeroizing::new("base".to_owned()))),
            },
        );
        let mut health = HashMap::new();
        health.insert(
            "scripted".to_owned(),
            ArcSwap::from_pointee(ProviderState::from(ProviderHealth {
                last_success: None,
                last_failure: None,
                failing: false,
            })),
        );
        let mut provider_applied = HashMap::new();
        provider_applied.insert("scripted".to_owned(), AtomicU64::new(0));
        let store = Arc::new(SecretStore {
            declared: SecretsConfig::default(),
            values,
            health,
            provider_applied,
            gate: RefreshGate::new(),
            retired: Arc::new(AtomicBool::new(false)),
        });
        let handle = store.secret("api_key").expect("declared");

        let mut older = {
            let store = Arc::clone(&store);
            tokio::spawn(async move { store.refresh().await })
        };
        wait_for_secret_read(&provider.entered, &mut older).await;

        *provider.answer.lock().expect("not poisoned") = "newer".to_owned();
        let newer = store.refresh().await;
        assert!(newer.is_ok(), "{newer:?}");
        assert_eq!(handle.get().as_str(), "newer");

        provider.release.notify_one();
        let older = older.await.expect("the older refresh does not panic");
        assert!(older.is_ok(), "{older:?}");
        assert_eq!(
            handle.get().as_str(),
            "newer",
            "the refresh that started first must not replace the newer credential"
        );
    }

    #[tokio::test]
    async fn an_older_success_cannot_clear_a_newer_refresh_failure() {
        let provider = Arc::new(PausingAnswer {
            answer: std::sync::Mutex::new(Ok("older".to_owned())),
            entered: tokio::sync::Notify::new(),
            reads: AtomicU64::new(0),
            release: tokio::sync::Notify::new(),
        });
        let mut store = store_over_value(Scripted::new("base"), "base");
        store.values.get_mut("api_key").expect("declared").provider = provider.clone();
        let store = Arc::new(store);
        let handle = store.secret("api_key").expect("declared");
        let mut older = {
            let store = Arc::clone(&store);
            tokio::spawn(async move { store.refresh().await })
        };
        wait_for_secret_read(&provider.entered, &mut older).await;

        *provider.answer.lock().expect("not poisoned") =
            Err(SecretError::backend("backend outage"));
        let newer = store.refresh().await;
        assert_eq!(newer.failed.len(), 1, "{newer:?}");
        let failure = store.provider_health("scripted").expect("declared");
        assert!(failure.failing, "the newer refresh records the outage");

        provider.release.notify_one();
        let older = older.await.expect("older refresh completes");
        assert!(older.updated.is_empty(), "superseded refresh: {older:?}");
        let health = store.provider_health("scripted").expect("declared");
        assert!(health.failing, "an older read cannot confirm recovery");
        assert_eq!(health.last_success, failure.last_success);
        assert_eq!(health.last_failure, failure.last_failure);
        assert_eq!(handle.get().as_str(), "base");
        assert_eq!(handle.generation(), 0);
    }

    /// A newer refresh that commits `aa` and is then cancelled must not stop
    /// an older pass from publishing `zz`, which the newer pass never wrote.
    #[tokio::test]
    async fn a_cancelled_newer_refresh_does_not_leave_another_binding_stale() {
        struct PauseEachRead {
            answer: std::sync::Mutex<String>,
            first_entered: tokio::sync::Notify,
            first_release: tokio::sync::Notify,
            second_entered: tokio::sync::Notify,
            reads: AtomicU64,
        }

        #[async_trait]
        impl SecretProvider for PauseEachRead {
            async fn get_secret(&self, _reference: &str) -> Result<Zeroizing<String>, SecretError> {
                let read = self.reads.fetch_add(1, Ordering::Relaxed) + 1;
                let value = self.answer.lock().expect("not poisoned").clone();
                if read == 1 {
                    self.first_entered.notify_one();
                    self.first_release.notified().await;
                } else if read == 2 {
                    self.second_entered.notify_one();
                    // Cancelled while waiting — never released.
                    std::future::pending::<()>().await;
                }
                Ok(Zeroizing::new(value))
            }
        }

        let aa = Scripted::new("fresh-a");
        let zz = Arc::new(PauseEachRead {
            answer: std::sync::Mutex::new("fresh-z".to_owned()),
            first_entered: tokio::sync::Notify::new(),
            first_release: tokio::sync::Notify::new(),
            second_entered: tokio::sync::Notify::new(),
            reads: AtomicU64::new(0),
        });
        let mut store = store_over_value(Arc::clone(&aa), "stale-a");
        store
            .values
            .get_mut("api_key")
            .expect("first binding")
            .provider_name = "aa".to_owned();
        let aa_health = store.health.remove("scripted").expect("first health");
        store.health.insert("aa".to_owned(), aa_health);
        let aa_applied = store
            .provider_applied
            .remove("scripted")
            .expect("first applied");
        store.provider_applied.insert("aa".to_owned(), aa_applied);
        store
            .provider_applied
            .insert("zz".to_owned(), AtomicU64::new(0));
        store.health.insert(
            "zz".to_owned(),
            ArcSwap::from_pointee(ProviderState::from(ProviderHealth {
                failing: false,
                last_failure: None,
                last_success: None,
            })),
        );
        store.values.insert(
            "second_key".to_owned(),
            Binding {
                pending: std::sync::OnceLock::new(),
                provider: zz.clone(),
                provider_name: "zz".to_owned(),
                reference: "ignored".to_owned(),
                cell: Arc::new(SecretCell::tracked(Zeroizing::new("stale-z".to_owned()))),
            },
        );
        let store = Arc::new(store);
        let older = {
            let store = Arc::clone(&store);
            tokio::spawn(async move { store.refresh().await })
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            zz.first_entered.notified(),
        )
        .await
        .expect("older refresh pauses on zz after committing aa");
        assert_eq!(
            store.value("api_key").expect("binding exists").as_str(),
            "fresh-a"
        );

        aa.set("newer-a");
        let newer = {
            let store = Arc::clone(&store);
            tokio::spawn(async move { store.refresh().await })
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            zz.second_entered.notified(),
        )
        .await
        .expect("newer refresh reaches zz after committing aa");
        assert_eq!(
            store.value("api_key").expect("binding exists").as_str(),
            "newer-a",
            "newer advanced store-wide applied via aa"
        );
        assert_eq!(
            store.value("second_key").expect("binding exists").as_str(),
            "stale-z",
            "newer has not committed zz yet"
        );
        newer.abort();
        assert!(newer.await.unwrap_err().is_cancelled());

        zz.first_release.notify_one();
        let older = tokio::time::timeout(std::time::Duration::from_secs(5), older)
            .await
            .expect("older refresh finishes")
            .expect("older task succeeds");
        assert!(
            older.updated.contains(&"second_key".to_owned()),
            "older must still publish zz when no newer read of zz committed: {older:?}"
        );
        assert_eq!(
            store.value("second_key").expect("binding exists").as_str(),
            "fresh-z",
            "a cancelled newer refresh must not leave zz stale"
        );
    }

    /// Refresh while a consumer reads. Every value the scripted provider
    /// returns names the generation it produces, so a snapshot pairing bytes
    /// with a generation from either side of a refresh fails the invariant.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_snapshot_pairs_a_value_with_its_own_generation() {
        const ROTATIONS: u64 = 200;

        let provider = Scripted::new("v0");
        let store = Arc::new(store_over_value(Arc::clone(&provider), "v0"));
        let handle = store.secret("api_key").expect("declared");

        let rotating = {
            let store = Arc::clone(&store);
            let provider = Arc::clone(&provider);
            tokio::spawn(async move {
                for n in 1..=ROTATIONS {
                    provider.set(&format!("v{n}"));
                    store.refresh().await;
                }
            })
        };

        while !rotating.is_finished() {
            let snapshot = handle.snapshot();
            assert_eq!(
                snapshot.value(),
                format!("v{}", snapshot.generation()),
                "the value and the generation came from different refreshes"
            );
            tokio::task::yield_now().await;
        }
        rotating.await.expect("the rotating task does not panic");

        let snapshot = handle.snapshot();
        assert_eq!(
            snapshot.generation(),
            ROTATIONS,
            "every rotation changed the bytes, so every one moved the generation"
        );
        assert_eq!(snapshot.value(), format!("v{ROTATIONS}"));
    }

    #[test]
    fn a_snapshot_does_not_print_its_value() {
        let handle = SecretRef::fixed("hunter2");
        let printed = format!("{:?}", handle.snapshot());
        assert!(!printed.contains("hunter2"), "{printed}");
    }

    #[test]
    fn a_ref_does_not_print_its_value() {
        let cell = Arc::new(SecretCell::tracked(Zeroizing::new("hunter2".to_owned())));
        let handle = SecretRef {
            cell,
            pending: None,
        };
        let printed = format!("{handle:?}");
        assert!(!printed.contains("hunter2"), "{printed}");
    }

    #[tokio::test]
    async fn resolve_reports_which_value_failed() {
        let config: SecretsConfig = serde_yaml::from_str(
            "
providers:
  shell: { kind: env }
values:
  absent_key: { provider: shell, ref: PPE_TEST_STORE_ABSENT }
",
        )
        .expect("valid yaml");
        let registry = SecretProviderRegistry::with_builtin_backends();
        let err = SecretStore::resolve(&config, &registry)
            .await
            .expect_err("the variable is not set");
        assert_eq!(err.secret, "absent_key");
        assert_eq!(err.provider, "shell");
        assert!(format!("{err}").contains("absent_key"), "{err}");
    }

    /// Hands back one scripted provider, ignoring the declared settings.
    struct ScriptedFactory {
        provider: Arc<Scripted>,
    }

    impl SecretProviderFactory for ScriptedFactory {
        fn kind(&self) -> &str {
            "scripted"
        }

        fn build(
            &self,
            _config: &SecretProviderConfig,
        ) -> Result<Arc<dyn SecretProvider>, SecretError> {
            let provider = Arc::clone(&self.provider);
            Ok(provider)
        }
    }

    fn scripted_registry(provider: Arc<Scripted>) -> SecretProviderRegistry {
        let mut registry = SecretProviderRegistry::new();
        registry.register(Box::new(ScriptedFactory { provider }));
        registry
    }

    #[tokio::test]
    async fn an_unchanged_value_keeps_its_cell_when_another_is_added() {
        let provider = Scripted::new("hunter2");
        let registry = scripted_registry(Arc::clone(&provider));
        let first = SecretStore::resolve(
            &scripted_config("  api_key: { provider: scripted, ref: first }\n"),
            &registry,
        )
        .await
        .expect("resolves");
        let handle = first.secret("api_key").expect("declared");

        let replaced = SecretStore::resolve_replacing(
            &scripted_config(
                "  api_key: { provider: scripted, ref: first }\n  \
                 second_key: { provider: scripted, ref: second }\n",
            ),
            &registry,
            Some(&first),
        )
        .await
        .expect("the added value resolves")
        .publish(Some(&first))
        .finish();

        provider.set("rotated");
        let report = replaced.refresh().await;
        assert!(report.is_ok(), "{report:?}");
        assert_eq!(
            handle.get().as_str(),
            "rotated",
            "the handle from before the reload reads the cell the new store refreshes"
        );
    }

    #[tokio::test]
    async fn a_changed_reference_gets_a_new_cell() {
        let provider = Scripted::new("hunter2");
        let registry = scripted_registry(Arc::clone(&provider));
        let first = SecretStore::resolve(
            &scripted_config("  api_key: { provider: scripted, ref: first }\n"),
            &registry,
        )
        .await
        .expect("resolves");
        let handle = first.secret("api_key").expect("declared");

        provider.set("other");
        let replaced = SecretStore::resolve_replacing(
            &scripted_config("  api_key: { provider: scripted, ref: second }\n"),
            &registry,
            Some(&first),
        )
        .await
        .expect("the new reference resolves")
        .publish(Some(&first))
        .finish();

        assert_eq!(
            handle.get().as_str(),
            "hunter2",
            "a changed reference does not write the cell the old handle holds"
        );
        assert_eq!(
            replaced.value("api_key").expect("declared").as_str(),
            "other"
        );

        provider.set("third");
        replaced.refresh().await;
        assert_eq!(handle.get().as_str(), "hunter2");
        assert_eq!(
            replaced.value("api_key").expect("declared").as_str(),
            "third"
        );
    }

    #[tokio::test]
    async fn a_failed_replacement_does_not_touch_the_previous_cell() {
        let provider = Scripted::new("hunter2");
        let registry = scripted_registry(Arc::clone(&provider));
        let first = SecretStore::resolve(
            &scripted_config("  api_key: { provider: scripted, ref: first }\n"),
            &registry,
        )
        .await
        .expect("resolves");
        let handle = first.secret("api_key").expect("declared");

        provider.fail();
        let err = SecretStore::resolve_replacing(
            &scripted_config(
                "  api_key: { provider: scripted, ref: first }\n  \
                 second_key: { provider: scripted, ref: missing }\n",
            ),
            &registry,
            Some(&first),
        )
        .await
        .expect_err("the added value cannot be read");
        assert_eq!(err.secret, "second_key");
        assert_eq!(handle.get().as_str(), "hunter2");
    }

    #[tokio::test]
    async fn superseded_refresh_reports_committed_updates() {
        let report = suspended_refresh_report(false).await;
        assert_eq!(
            report.updated,
            vec!["api_key"],
            "the first provider update already committed"
        );
        assert!(
            !report.is_complete(2),
            "the superseded pass omits the second provider's outcome"
        );
    }

    #[tokio::test]
    async fn superseded_refresh_reports_committed_outages() {
        let report = suspended_refresh_report(true).await;
        assert_eq!(
            report.failed.len(),
            1,
            "the first provider outage already committed"
        );
        assert_eq!(report.failed[0].secret, "api_key");
        assert!(
            !report.is_complete(2),
            "committed failures do not make a partial pass complete"
        );
    }

    #[tokio::test]
    async fn superseded_refresh_discards_uncommitted_failure() {
        let provider = Arc::new(FailureThenPause {
            entered: tokio::sync::Notify::new(),
            reads: AtomicU64::new(0),
            release: tokio::sync::Notify::new(),
        });
        let mut store = store_over_value(Scripted::new("unused"), "initial");
        store.values.get_mut("api_key").expect("declared").provider = provider.clone();
        store.values.insert(
            "second_key".to_owned(),
            Binding {
                pending: std::sync::OnceLock::new(),
                provider: provider.clone(),
                provider_name: "scripted".to_owned(),
                reference: "ignored".to_owned(),
                cell: Arc::new(SecretCell::tracked(Zeroizing::new("initial".to_owned()))),
            },
        );
        let store = Arc::new(store);
        let old = Arc::clone(&store);
        let refresh = tokio::spawn(async move { old.refresh().await });
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            provider.entered.notified(),
        )
        .await
        .expect("second read starts");
        assert!(
            !store.provider_health("scripted").expect("declared").failing,
            "the first failed read has not committed its provider health"
        );
        let newer = store.refresh().await;
        assert_eq!(newer.updated.len(), 2, "{newer:?}");
        provider.release.notify_one();
        let report = tokio::time::timeout(std::time::Duration::from_secs(5), refresh)
            .await
            .expect("refresh completes")
            .expect("refresh task succeeds");
        assert!(
            report.updated.is_empty() && report.failed.is_empty() && report.unchanged == 0,
            "nothing in the old refresh committed: {report:?}"
        );
        assert!(!store.provider_health("scripted").expect("declared").failing);
    }

    #[tokio::test]
    async fn fully_read_replacement_confirms_reused_provider_recovery() {
        let provider = Scripted::new("last-good");
        let registry = scripted_registry(Arc::clone(&provider));
        let first = SecretStore::resolve(
            &scripted_config("  api_key: { provider: scripted, ref: first }\n"),
            &registry,
        )
        .await
        .expect("initial binding resolves");
        provider.fail();
        let failed = first.refresh().await;
        assert_eq!(failed.failed.len(), 1);
        let failure = first.provider_health("scripted").expect("provider exists");
        assert!(failure.failing);
        provider.set("replacement-good");
        let staged = SecretStore::resolve_replacing(
            &scripted_config("  api_key: { provider: scripted, ref: second }\n"),
            &registry,
            Some(&first),
        )
        .await
        .expect("every active replacement binding is read successfully");
        let guard = first.lock_refresh().await;
        let next = staged.publish(Some(&first)).finish();
        drop(guard);
        let health = next.provider_health("scripted").expect("provider exists");
        assert_eq!(
            next.value("api_key").expect("replacement exists").as_str(),
            "replacement-good"
        );
        assert!(
            !health.failing,
            "all active bindings were successfully confirmed: {health:?}"
        );
        assert_eq!(
            health.last_failure, failure.last_failure,
            "outage history must survive recovery"
        );
    }

    #[tokio::test]
    async fn partially_carried_provider_does_not_infer_recovery() {
        let provider = Scripted::new("last-good");
        let registry = scripted_registry(Arc::clone(&provider));
        let first = SecretStore::resolve(
            &scripted_config("  api_key: { provider: scripted, ref: first }\n"),
            &registry,
        )
        .await
        .expect("initial binding resolves");
        provider.fail();
        first.refresh().await;
        let failure = first.provider_health("scripted").expect("provider exists");
        provider.set("new-binding-good");
        let staged = SecretStore::resolve_replacing(
            &scripted_config("  api_key: { provider: scripted, ref: first }\n  second_key: { provider: scripted, ref: second }\n"),
            &registry, Some(&first),
        ).await.expect("added binding resolves");
        let guard = first.lock_refresh().await;
        let next = staged.publish(Some(&first)).finish();
        drop(guard);
        assert_eq!(
            next.provider_health("scripted"),
            Some(failure),
            "unread active bindings cannot confirm recovery"
        );
    }

    #[tokio::test]
    async fn old_reference_recovery_does_not_confirm_a_replacement_after_an_outage() {
        let provider = Scripted::new("original");
        let registry = scripted_registry(Arc::clone(&provider));
        let original = SecretStore::resolve(
            &scripted_config("  api_key: { provider: scripted, ref: first }\n"),
            &registry,
        )
        .await
        .expect("initial binding");
        let replacement = SecretStore::resolve_replacing(
            &scripted_config("  api_key: { provider: scripted, ref: second }\n"),
            &registry,
            Some(&original),
        )
        .await
        .expect("staged replacement");
        let confirmed_at = replacement
            .reused_health
            .first()
            .expect("provider")
            .confirmed_at;
        provider.fail();
        let failure = original.refresh().await;
        assert_eq!(failure.failed.len(), 1);
        let outage = original
            .provider_health("scripted")
            .expect("health")
            .last_failure;
        provider.set("old-reference-recovered");
        let recovery = original.refresh().await;
        assert!(recovery.is_ok(), "old reference recovered: {recovery:?}");
        assert!(
            !original
                .provider_health("scripted")
                .expect("old health")
                .failing
        );
        let guard = original.lock_refresh().await;
        let current = replacement.publish(Some(&original)).finish();
        drop(guard);
        let health = current
            .provider_health("scripted")
            .expect("replacement health");
        assert!(
            health.failing,
            "recovery of the old reference cannot clear a later outage for the replacement"
        );
        assert_eq!(
            health.last_failure, outage,
            "the later failure history remains visible"
        );
        assert_eq!(
            health.last_success, confirmed_at,
            "only the staged read confirmed the replacement"
        );
        current.refresh().await;
        assert!(
            !current
                .provider_health("scripted")
                .expect("replacement recovery")
                .failing,
            "a read of the replacement can confirm recovery"
        );
    }

    #[tokio::test]
    async fn replacement_confirmation_does_not_hide_a_later_failure() {
        let provider = Scripted::new("initial");
        let registry = scripted_registry(Arc::clone(&provider));
        let first = SecretStore::resolve(
            &scripted_config("  api_key: { provider: scripted, ref: first }\n"),
            &registry,
        )
        .await
        .expect("initial binding resolves");
        provider.set("replacement");
        let staged = SecretStore::resolve_replacing(
            &scripted_config("  api_key: { provider: scripted, ref: second }\n"),
            &registry,
            Some(&first),
        )
        .await
        .expect("replacement is confirmed");
        let confirmed_at = staged
            .reused_health
            .first()
            .expect("reused provider")
            .confirmed_at
            .expect("read confirmation");
        provider.fail();
        let failed = first.refresh().await;
        assert_eq!(failed.failed.len(), 1);
        let failure = first.provider_health("scripted").expect("provider exists");
        let guard = first.lock_refresh().await;
        let next = staged.publish(Some(&first)).finish();
        drop(guard);
        let health = next.provider_health("scripted").expect("provider exists");
        assert!(
            health.failing,
            "a read cannot confirm recovery from a later outage: {health:?}"
        );
        assert_eq!(
            health.last_success,
            Some(confirmed_at),
            "success records the actual confirmation time"
        );
        assert_eq!(
            health.last_failure, failure.last_failure,
            "later failure history must survive"
        );
    }

    #[tokio::test]
    async fn staged_unread_provider_keeps_failure_recorded_before_publication() {
        let provider = Scripted::new("initial");
        let registry = scripted_registry(Arc::clone(&provider));
        let config = scripted_config("  api_key: { provider: scripted, ref: first }\n");
        let first = SecretStore::resolve(&config, &registry)
            .await
            .expect("initial binding resolves");
        let staged = SecretStore::resolve_replacing(&config, &registry, Some(&first))
            .await
            .expect("unchanged binding is carried");
        provider.fail();
        let failed = first.refresh().await;
        assert_eq!(failed.failed.len(), 1);
        let failure = first.provider_health("scripted").expect("provider exists");
        assert!(failure.failing);
        let guard = first.lock_refresh().await;
        let next = staged.publish(Some(&first)).finish();
        drop(guard);
        assert_eq!(
            next.provider_health("scripted"),
            Some(failure),
            "health must be copied under the publication gate"
        );
        assert_eq!(
            next.value("api_key").expect("binding remains").as_str(),
            "initial"
        );
    }

    #[tokio::test]
    async fn replacement_confirmation_ignores_a_refresh_of_the_old_reference() {
        let provider = Scripted::new("initial");
        let registry = scripted_registry(Arc::clone(&provider));
        let first = SecretStore::resolve(
            &scripted_config("  api_key: { provider: scripted, ref: first }\n"),
            &registry,
        )
        .await
        .expect("initial binding resolves");
        let mut staged = SecretStore::resolve_replacing(
            &scripted_config("  api_key: { provider: scripted, ref: second }\n"),
            &registry,
            Some(&first),
        )
        .await
        .expect("replacement resolves");
        first.refresh().await;
        let staged_at = DateTime::from_timestamp(1, 0).expect("staged confirmation");
        staged
            .reused_health
            .first_mut()
            .expect("reused provider")
            .confirmed_at = Some(staged_at);
        let guard = first.lock_refresh().await;
        let slot = first.health.get("scripted").expect("provider health");
        let mut current = (**slot.load()).clone();
        current.health.last_success = DateTime::from_timestamp(2, 0);
        slot.store(Arc::new(current));
        let published = staged.publish(Some(&first));
        let next = published.finish();
        drop(guard);
        assert_eq!(
            next.provider_health("scripted")
                .expect("provider exists")
                .last_success,
            Some(staged_at),
            "a refresh of the old reference must not confirm the new binding"
        );
    }

    #[tokio::test]
    async fn a_newer_cell_success_supersedes_a_pending_failure() {
        let (report, health) = pending_failure_report(false, true).await;
        assert!(report.failed.is_empty(), "superseded failure: {report:?}");
        assert!(!health.failing, "current bindings recovered: {health:?}");
        assert!(
            health.last_success.is_some(),
            "current outcomes confirm recovery"
        );
    }

    #[tokio::test]
    async fn a_current_failure_survives_another_bindings_success() {
        let (report, health) = pending_failure_report(true, true).await;
        let failed: Vec<_> = report
            .failed
            .iter()
            .map(|error| error.secret.as_str())
            .collect();
        assert_eq!(
            failed,
            vec!["second_key"],
            "only the current failure is reported"
        );
        assert!(health.failing, "a current failure must remain visible");
        assert_eq!(
            health.last_failure.expect("current outage").reason,
            "y unavailable"
        );
    }

    #[tokio::test]
    async fn a_pending_failure_without_a_newer_outcome_is_reported() {
        let (report, health) = pending_failure_report(false, false).await;
        let failed: Vec<_> = report
            .failed
            .iter()
            .map(|error| error.secret.as_str())
            .collect();
        assert_eq!(
            failed,
            vec!["api_key"],
            "an unsuperseded failure must remain visible"
        );
        assert!(health.failing, "the failed binding has not recovered");
    }

    #[tokio::test]
    async fn replacement_health_uses_event_order_when_timestamps_tie_or_reverse() {
        for failure_after_confirmation in [false, true] {
            for reverse_clock in [false, true] {
                let provider = Scripted::new("initial");
                let registry = scripted_registry(Arc::clone(&provider));
                let first = SecretStore::resolve(
                    &scripted_config("  api_key: { provider: scripted, ref: first }\n"),
                    &registry,
                )
                .await
                .expect("initial binding");
                if !failure_after_confirmation {
                    provider.fail();
                    first.refresh().await;
                    provider.set("replacement");
                }
                let mut staged = SecretStore::resolve_replacing(
                    &scripted_config("  api_key: { provider: scripted, ref: second }\n"),
                    &registry,
                    Some(&first),
                )
                .await
                .expect("replacement resolves");
                if failure_after_confirmation {
                    provider.fail();
                    first.refresh().await;
                }
                let confirmed_at = DateTime::from_timestamp(2, 0).expect("confirmation time");
                staged
                    .reused_health
                    .first_mut()
                    .expect("reused provider")
                    .confirmed_at = Some(confirmed_at);
                let guard = first.lock_refresh().await;
                let slot = first.health.get("scripted").expect("provider health");
                let mut state = (**slot.load()).clone();
                state
                    .health
                    .last_failure
                    .as_mut()
                    .expect("failure recorded")
                    .at = DateTime::from_timestamp(if reverse_clock { 1 } else { 2 }, 0)
                    .expect("failure time");
                let failure = state.health.last_failure.clone();
                slot.store(Arc::new(state));
                let next = staged.publish(Some(&first)).finish();
                drop(guard);
                let health = next
                    .provider_health("scripted")
                    .expect("replacement health");
                assert_eq!(
                    health.failing, failure_after_confirmation,
                    "event order must survive a wall-clock tie or reversal"
                );
                assert_eq!(
                    health.last_failure, failure,
                    "outage history survives recovery"
                );
                assert_eq!(
                    health.last_success,
                    Some(confirmed_at),
                    "confirmation belongs to the replacement bindings"
                );
            }
        }
    }

    #[tokio::test]
    async fn published_assertions_use_staged_values_during_partial_cell_publication() {
        let provider = Scripted::new("old-credential");
        let registry = scripted_registry(Arc::clone(&provider));
        let config = scripted_config(
            "  api_key: { provider: scripted, ref: first }\n  second_key: { provider: scripted, ref: second }\n",
        );
        let first = SecretStore::resolve(&config, &registry)
            .await
            .expect("initial store");
        let old = first.secret("api_key").expect("old binding");
        provider.set("new-credential");
        let staged = SecretStore::resolve_replacing(
            &scripted_config_with_tag("rebuilt", "  api_key: { provider: scripted, ref: first }\n  second_key: { provider: scripted, ref: second }\n"),
            &registry,
            Some(&first),
        ).await.expect("replacement");
        let key_view = staged
            .secret_with_staged("api_key")
            .expect("staged key view");
        let publication = staged.publish(Some(&first)).share();
        let new_store = publication.store();
        assert_eq!(
            old.get().as_str(),
            "old-credential",
            "staging must not alter old readers"
        );
        assert_eq!(
            key_view.snapshot().generation(),
            1,
            "staged generation matches the pending rotation"
        );
        let contract =
            secret_assertion_contract(&[("X-API-Key", "api_key"), ("X-Second-Key", "second_key")]);
        for applied in 0..=2 {
            let rendered = crate::assertions::render(
                &contract,
                &crate::extensions::Extensions::default(),
                Some(&new_store),
            )
            .expect("render");
            assert_eq!(
                rendered,
                vec![
                    ("X-API-Key".to_owned(), "new-credential".to_owned()),
                    ("X-Second-Key".to_owned(), "new-credential".to_owned())
                ],
                "new assertions must not mix old and staged values after {applied} cell writes"
            );
            if let Some(update) = publication.updates.get(applied) {
                update
                    .cell
                    .replace_if_changed(update.value.clone(), update.tracks_rotation)
                    .complete_notifications();
            }
        }
        assert!(
            publication.apply_staged_cells().finish().is_empty(),
            "no observer panicked"
        );
        assert_eq!(
            old.get().as_str(),
            "new-credential",
            "retained handles rotate after publication"
        );
        provider.set("rotated-credential");
        new_store.refresh().await;
        assert_eq!(
            key_view.get().as_str(),
            "rotated-credential",
            "the staged view must yield to later rotations"
        );
        let rendered = crate::assertions::render(
            &contract,
            &crate::extensions::Extensions::default(),
            Some(&new_store),
        )
        .expect("render after refresh");
        assert!(
            rendered
                .iter()
                .all(|(_, value)| value == "rotated-credential"),
            "assertions must also see subsequent rotations"
        );
    }

    #[tokio::test]
    async fn publication_releases_staged_bytes_after_existing_readers_finish() {
        let provider = Scripted::new("initial");
        let registry = scripted_registry(Arc::clone(&provider));
        let config = scripted_config("  api_key: { provider: scripted, ref: first }\n");
        let first = SecretStore::resolve(&config, &registry)
            .await
            .expect("initial store");
        provider.set("replacement");
        let staged = SecretStore::resolve_replacing(
            &scripted_config_with_tag("rebuilt", "  api_key: { provider: scripted, ref: first }\n"),
            &registry,
            Some(&first),
        )
        .await
        .expect("replacement");
        let view = staged.secret_with_staged("api_key").expect("staged handle");
        let held = view.read_state();
        let weak = Arc::downgrade(&held);
        let publication = staged.publish(Some(&first)).share();
        let store = publication.store();
        assert!(
            publication.apply_staged_cells().finish().is_empty(),
            "no observer panicked"
        );
        assert!(
            view.pending
                .as_ref()
                .expect("pending view")
                .state
                .load()
                .is_none(),
            "publication must release its staged state"
        );
        assert_eq!(
            held.value.as_str(),
            "replacement",
            "a reader that acquired staged state must finish safely"
        );
        drop(held);
        assert!(
            weak.upgrade().is_none(),
            "the installed handle must not retain old staged bytes"
        );
        provider.set("rotated");
        store.refresh().await;
        assert_eq!(
            view.get().as_str(),
            "rotated",
            "clearing staged state must preserve live refreshes"
        );
    }

    #[test]
    fn key_failure_reports_advance_once_per_binding() {
        let handle = SecretRef::fixed("short");
        let shared = handle.clone();
        assert!(
            handle.record_key_capture_failure(0),
            "the first failed generation must report"
        );
        assert!(
            !shared.record_key_capture_failure(0),
            "cloned handles must share the warning marker"
        );
        assert!(
            shared.record_key_capture_failure(5),
            "a newer failed generation must report"
        );
        assert!(
            !handle.record_key_capture_failure(4),
            "a late failure must not move the marker backwards"
        );
        assert!(
            !handle.record_key_capture_failure(5),
            "a late failure must not cause the current generation to report twice"
        );
        let replacement = SecretRef::fixed("other-short");
        assert!(
            replacement.record_key_capture_failure(0),
            "a new binding must have its own warning marker"
        );
        assert!(
            handle.record_key_capture_failure(u64::MAX),
            "every generation remains distinct from an unreported marker"
        );
        assert!(
            !handle.record_key_capture_failure(u64::MAX),
            "a saturated generation reports only once"
        );
    }

    #[tokio::test]
    async fn a_retired_refresh_is_ok_but_incomplete_for_its_bindings() {
        let provider = Scripted::new("initial");
        let store = store_over(Arc::clone(&provider));
        let expected = store.names().len();
        store.retire();
        let report = store.refresh().await;
        assert!(report.is_ok(), "a skipped pass reports no read failures");
        assert!(
            !report.is_complete(expected),
            "a skipped pass must not confirm all declared bindings"
        );
        assert_eq!(provider.reads(), 0, "a retired store performs no reads");
    }

    #[tokio::test]
    async fn a_complete_refresh_can_report_failed_bindings() {
        let provider = Scripted::new("initial");
        let store = store_over(Arc::clone(&provider));
        provider.fail();
        let report = store.refresh().await;
        assert!(
            report.is_complete(store.names().len()),
            "failed reads are still reported outcomes"
        );
        assert!(
            !report.is_ok(),
            "completeness must not hide reported failures"
        );
        assert_eq!(report.failed.len(), 1);
    }

    #[test]
    fn completeness_rejects_overflowing_report_counts() {
        let report = RefreshReport {
            unchanged: usize::MAX,
            updated: vec!["api_key".to_owned()],
            ..Default::default()
        };
        assert!(
            !report.is_complete(0),
            "report counts must not wrap into an empty complete pass"
        );
        assert!(
            !report.is_complete(usize::MAX),
            "an overflowing count must remain incomplete"
        );
        assert!(
            RefreshReport::default().is_complete(0),
            "an empty declaration has no outcomes to confirm"
        );
    }

    #[tokio::test]
    async fn partial_refresh_outcomes_keep_the_selected_stores_binding_count() {
        let outcome = suspended_refresh_outcome(false).await;
        assert_eq!(outcome.expected_bindings(), Some(2));
        assert_eq!(
            outcome.report().updated,
            vec!["api_key"],
            "committed outcomes remain visible"
        );
        assert!(outcome.is_ok(), "the partial pass contains no failed reads");
        assert!(
            !outcome.is_complete(),
            "one outcome cannot confirm the selected store's two bindings"
        );
        assert!(
            outcome.report().is_complete(1),
            "the regression must exercise the incorrect external-count result"
        );
    }

    #[tokio::test]
    async fn refresh_outcomes_distinguish_completeness_from_success() {
        let provider = Scripted::new("initial");
        let store = store_over(Arc::clone(&provider));
        provider.fail();
        let outcome = store.refresh_with_status().await;
        assert_eq!(outcome.expected_bindings(), Some(1));
        assert!(
            outcome.is_complete(),
            "all selected bindings have reported outcomes"
        );
        assert!(
            !outcome.is_ok(),
            "a reported failure is not a successful refresh"
        );
        assert_eq!(outcome.report().failed.len(), 1);
        assert_eq!(outcome.clone().into_report(), *outcome.report());
        store.retire();
        let skipped = store.refresh_with_status().await;
        assert_eq!(
            skipped.expected_bindings(),
            Some(1),
            "a retired store retains its declaration count"
        );
        assert!(!skipped.is_complete(), "a retired pass reports no outcomes");
        assert!(skipped.is_ok(), "a skipped pass reports no failed reads");
        let empty = SecretStore::empty().refresh_with_status().await;
        assert_eq!(empty.expected_bindings(), Some(0));
        assert!(
            empty.is_complete() && empty.is_ok(),
            "an empty resolved store is a complete empty pass"
        );
    }

    #[tokio::test]
    async fn observer_panics_do_not_skip_later_notifications_or_refresh_values() {
        let provider = Scripted::new("initial");
        let store = store_over_value(Arc::clone(&provider), "initial");
        let handle = store.secret("api_key").expect("binding");
        let panicking: Arc<dyn SecretRotationObserver> = Arc::new(PanickingRotationObserver);
        handle.observe_rotation(Arc::downgrade(&panicking));
        let watching = watch(&handle);
        provider.set("replacement");
        let (events, _capture) = crate::trace_capture::capturing();
        let outcome = store.refresh_with_status().await;
        assert!(
            outcome.is_complete() && outcome.is_ok(),
            "observer failure must not interrupt a successful read"
        );
        assert_eq!(outcome.report().updated, vec!["api_key"]);
        assert_eq!(
            handle.get().as_str(),
            "replacement",
            "the cell must publish despite the observer panic"
        );
        assert_eq!(
            *watching.saw.lock().expect("observer result"),
            vec![(1, 0, "initial".to_owned())],
            "the remaining observer must be notified before the value changes"
        );
        assert_eq!(
            events.matching("secret rotation observer panicked").len(),
            1,
            "the committed panic is reported once outside the publication gate"
        );
    }

    #[tokio::test]
    async fn retained_cells_publish_rotation_guarantees_with_their_generations() {
        let mut registry = SecretProviderRegistry::new();
        registry.register(Box::new(RotationFactory {
            kind: "tracked",
            tracks_rotation: true,
        }));
        registry.register(Box::new(RotationFactory {
            kind: "aliased",
            tracks_rotation: false,
        }));
        let mut store = SecretStore::resolve(&rotation_config("aliased", "initial"), &registry)
            .await
            .expect("initial store");
        let handle = store.secret("v").expect("retained handle");
        let watching = watch(&handle);
        let mut notifications = Vec::new();
        let mut old_guarantee = false;
        let mut old_generation = 0;
        for (index, (kind, guarantee, generation)) in [
            ("aliased", false, 0),
            ("tracked", true, 1),
            ("tracked", true, 1),
            ("aliased", false, 2),
            ("aliased", false, 2),
        ]
        .into_iter()
        .enumerate()
        {
            let captured = handle.snapshot();
            let staged = SecretStore::resolve_replacing(
                &rotation_config(kind, &index.to_string()),
                &registry,
                Some(&store),
            )
            .await
            .expect("replacement store");
            assert_eq!(
                staged.carried(),
                1,
                "a provider kind change retains the binding"
            );
            let pending = staged.secret_with_staged("v").expect("pending view");
            let snapshot = pending.snapshot();
            assert_eq!(snapshot.value(), "unchanged");
            assert_eq!(snapshot.generation(), generation);
            assert_eq!(snapshot.tracks_rotation(), guarantee);
            assert_eq!(
                pending.tracks_rotation(),
                guarantee,
                "pending handles expose the staged guarantee"
            );
            assert_eq!(
                handle.tracks_rotation(),
                old_guarantee,
                "staging leaves old handles intact"
            );
            assert_eq!(handle.generation(), old_generation);
            assert!(
                Arc::ptr_eq(&handle.cell, &pending.cell),
                "retained observers stay attached to the same cell"
            );
            store = staged.publish(Some(&store)).finish();
            assert_eq!(
                handle.tracks_rotation(),
                guarantee,
                "existing handles see the new guarantee"
            );
            assert_eq!(handle.generation(), generation);
            assert_eq!(pending.tracks_rotation(), guarantee);
            assert_eq!(pending.snapshot().generation(), generation);
            assert_eq!(
                captured.tracks_rotation(),
                old_guarantee,
                "captured guarantees do not change on reload"
            );
            if generation != old_generation {
                notifications.push((generation, old_generation, "unchanged".to_owned()));
            }
            assert_eq!(
                *watching.saw.lock().expect("notifications"),
                notifications,
                "guarantee changes invalidate derived state before publication"
            );
            let refreshed = store.refresh_with_status().await;
            assert_eq!(
                refreshed.report().unchanged,
                1,
                "unchanged refreshes keep the guarantee and generation"
            );
            assert_eq!(handle.generation(), generation);
            old_guarantee = guarantee;
            old_generation = generation;
        }
    }

    #[tokio::test]
    async fn pending_guarantees_remain_coherent_during_partial_publication() {
        let mut registry = SecretProviderRegistry::new();
        registry.register(Box::new(RotationFactory {
            kind: "tracked",
            tracks_rotation: true,
        }));
        registry.register(Box::new(RotationFactory {
            kind: "aliased",
            tracks_rotation: false,
        }));
        let mut initial = rotation_config("tracked", "initial");
        initial.values.insert(
            "w".to_owned(),
            initial.values.get("v").expect("binding").clone(),
        );
        let store = SecretStore::resolve(&initial, &registry)
            .await
            .expect("initial store");
        let old = store.secret("w").expect("last update");
        let mut replacement = rotation_config("aliased", "replacement");
        replacement.values = initial.values.clone();
        let staged = SecretStore::resolve_replacing(&replacement, &registry, Some(&store))
            .await
            .expect("replacement");
        let first = staged.secret_with_staged("v").expect("first pending");
        let last = staged.secret_with_staged("w").expect("last pending");
        let publication = staged.publish(Some(&store)).share();
        let update = publication.updates.first().expect("first update");
        update
            .cell
            .replace_if_changed(update.value.clone(), update.tracks_rotation)
            .complete_notifications();
        for handle in [&first, &last] {
            let snapshot = handle.snapshot();
            assert_eq!(
                snapshot.generation(),
                1,
                "both views expose the staged generation"
            );
            assert!(
                !snapshot.tracks_rotation(),
                "both snapshots expose the new guarantee"
            );
            assert!(
                !handle.tracks_rotation(),
                "published handles must not expose a stale guarantee"
            );
        }
        assert!(
            old.tracks_rotation(),
            "the old handle changes only when its cell publishes"
        );
        assert!(
            publication.apply_staged_cells().finish().is_empty(),
            "no observer panicked"
        );
        assert!(!old.tracks_rotation());
        assert_eq!(old.generation(), 1);
    }

    #[tokio::test]
    async fn a_later_binding_confirmation_does_not_clear_an_earlier_bindings_outage() {
        for (outage_during_confirmation, pause_reference) in
            [(false, "r2"), (true, "r1"), (true, "r2")]
        {
            let provider = Arc::new(ConfirmationWindowProvider {
                entered: tokio::sync::Notify::new(),
                pause: AtomicBool::new(false),
                pause_reference,
                release: tokio::sync::Notify::new(),
            });
            let mut registry = SecretProviderRegistry::new();
            registry.register(Box::new(ConfirmationWindowFactory(Arc::clone(&provider))));
            let original = SecretStore::resolve(&confirmation_window_config(false), &registry)
                .await
                .expect("original bindings");
            if !outage_during_confirmation {
                original.record_refresh(
                    "p",
                    Some(ObservedFailure::new(
                        "r1 unavailable".to_owned(),
                        &original.gate,
                    )),
                    None,
                );
            }
            provider.pause.store(true, AtomicOrdering::Release);
            let replacement_config = confirmation_window_config(true);
            let mut resolving = Box::pin(SecretStore::resolve_replacing(
                &replacement_config,
                &registry,
                Some(&original),
            ));
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::select! {
                    () = provider.entered.notified() => {},
                    result = &mut resolving => panic!("resolution must pause in its confirmation window: {result:?}"),
                }
            }).await.expect("confirmation read entered");
            if outage_during_confirmation {
                original.record_refresh(
                    "p",
                    Some(ObservedFailure::new(
                        "r1 unavailable".to_owned(),
                        &original.gate,
                    )),
                    None,
                );
            }
            let failure = original
                .provider_health("p")
                .expect("provider")
                .last_failure;
            provider.release.notify_one();
            let staged = resolving.await.expect("replacement resolves");
            let guard = original.lock_refresh().await;
            let replacement = staged.publish(Some(&original)).finish();
            drop(guard);
            let health = replacement
                .provider_health("p")
                .expect("replacement health");
            assert_eq!(
                health.failing, outage_during_confirmation,
                "a later r2 success cannot confirm r1 after its outage; a failure before all reads can recover"
            );
            assert_eq!(
                health.last_failure, failure,
                "failure history is preserved even after recovery"
            );
        }
    }

    #[tokio::test]
    async fn observer_diagnostics_belong_to_the_refresh_that_committed_the_write() {
        let provider = Arc::new(ConfirmationWindowProvider {
            entered: tokio::sync::Notify::new(),
            pause: AtomicBool::new(false),
            pause_reference: "r2",
            release: tokio::sync::Notify::new(),
        });
        let mut registry = SecretProviderRegistry::new();
        registry.register(Box::new(ConfirmationWindowFactory(Arc::clone(&provider))));
        let store = SecretStore::resolve(&confirmation_window_config(false), &registry)
            .await
            .expect("original bindings");
        let handle = store.secret("old_a").expect("first binding");
        handle
            .cell
            .replace_if_changed(Zeroizing::new("outdated".to_owned()), true)
            .complete_notifications();
        let observer: Arc<dyn SecretRotationObserver> = Arc::new(PanickingRotationObserver);
        handle.observe_rotation(Arc::downgrade(&observer));
        let (events, _capture) = crate::trace_capture::capturing();
        provider.pause.store(true, AtomicOrdering::Release);
        let mut refreshing = Box::pin(store.refresh_with_status());
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::select! {
                () = provider.entered.notified() => {},
                result = &mut refreshing => panic!("refresh must pause after its first committed write: {result:?}"),
            }
        }).await.expect("second read entered");
        assert_eq!(
            events.matching("secret rotation observer panicked").len(),
            1,
            "the committing refresh reports its panic before a later provider can suspend or cancel it"
        );
        provider.pause.store(false, AtomicOrdering::Release);
        let competing = store.refresh_with_status().await;
        assert!(competing.is_complete() && competing.is_ok());
        assert_eq!(
            events.matching("secret rotation observer panicked").len(),
            1,
            "another refresh cannot consume or duplicate the first refresh's diagnostic"
        );
        drop(refreshing);
        drop(handle);
        drop(store);
        let diagnostics = events.matching("secret rotation observer panicked");
        assert_eq!(
            diagnostics.len(),
            1,
            "cancellation and removing the store cannot lose an already committed diagnostic"
        );
        assert!(
            diagnostics
                .first()
                .expect("committed diagnostic")
                .contains("old_a"),
            "the diagnostic identifies its binding"
        );
    }

    #[test]
    fn observer_payload_destructor_panics_do_not_interrupt_cell_publication() {
        let handle = SecretRef::fixed("original");
        let primary_drops = Arc::new(AtomicU64::new(0));
        let secondary_drops = Arc::new(AtomicU64::new(0));
        let observer: Arc<dyn SecretRotationObserver> = Arc::new(PayloadPanickingObserver {
            primary_drops: Arc::clone(&primary_drops),
            secondary_drops: Arc::clone(&secondary_drops),
        });
        handle.observe_rotation(Arc::downgrade(&observer));
        let watching = watch(&handle);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            handle
                .cell
                .replace_if_changed(Zeroizing::new("replacement".to_owned()), true)
                .complete_notifications();
        }));
        let interrupted = match result {
            Ok(()) => false,
            Err(payload) => {
                let _retained = std::mem::ManuallyDrop::new(payload);
                true
            },
        };
        assert!(
            !interrupted,
            "disposing of either panic payload must not unwind publication"
        );
        assert_eq!(
            primary_drops.load(AtomicOrdering::Acquire),
            1,
            "the original payload is disposed behind an unwind boundary"
        );
        assert_eq!(
            secondary_drops.load(AtomicOrdering::Acquire),
            0,
            "a secondary payload with a panicking destructor must not be dropped"
        );
        assert_eq!(handle.get().as_str(), "replacement");
        assert_eq!(
            *watching.saw.lock().expect("notifications"),
            vec![(1, 0, "original".to_owned())],
            "later observers are still notified before the cell changes"
        );
    }

    #[tokio::test]
    async fn carried_bindings_cannot_advance_a_new_bindings_freshness() {
        let provider = Scripted::new("confirmed");
        let registry = scripted_registry(Arc::clone(&provider));
        let original = SecretStore::resolve(
            &scripted_config("  a: { provider: scripted, ref: r1 }\n"),
            &registry,
        )
        .await
        .expect("original store");
        let config = scripted_config(
            "  a: { provider: scripted, ref: r1 }\n  b: { provider: scripted, ref: r2 }\n  c: { provider: scripted, ref: r3 }\n",
        );
        let staged = SecretStore::resolve_replacing(&config, &registry, Some(&original))
            .await
            .expect("new bindings resolve");
        let confirmed_before = Utc::now();
        original.refresh().await;
        let old_success = original
            .provider_last_success("scripted")
            .expect("old confirmation");
        let guard = original.lock_refresh().await;
        let replacement = staged.publish(Some(&original)).finish();
        drop(guard);
        let replacement_success = replacement
            .provider_last_success("scripted")
            .expect("conservative freshness");
        assert!(
            replacement_success <= confirmed_before,
            "old reads of a cannot make b or c appear confirmed later than they were read"
        );
        assert!(
            replacement_success < old_success,
            "the regression requires the old store to have a later confirmation"
        );
        let before_refresh = Utc::now();
        let outcome = replacement.refresh_with_status().await;
        assert!(outcome.is_complete() && outcome.is_ok());
        assert!(
            replacement.provider_last_success("scripted") >= Some(before_refresh),
            "a full refresh of the replacement can advance all bindings' freshness"
        );
    }

    #[tokio::test]
    async fn failure_order_is_captured_before_a_later_read_suspends_the_refresh() {
        let provider = Arc::new(FailureObservationProvider {
            entered: tokio::sync::Notify::new(),
            next_first_fails: AtomicBool::new(false),
            next_second_fails: AtomicBool::new(false),
            pause_second: AtomicBool::new(false),
            release: tokio::sync::Notify::new(),
        });
        let mut registry = SecretProviderRegistry::new();
        registry.register(Box::new(FailureObservationFactory(Arc::clone(&provider))));
        let original_config = failure_observation_config(false);
        let original = SecretStore::resolve(&original_config, &registry)
            .await
            .expect("original bindings");
        provider
            .next_first_fails
            .store(true, AtomicOrdering::Release);
        provider.pause_second.store(true, AtomicOrdering::Release);
        let mut refreshing = Box::pin(original.refresh_with_status());
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::select! {
                () = provider.entered.notified() => {},
                result = &mut refreshing => panic!("refresh must pause after its earlier failure: {result:?}"),
            }
        }).await.expect("second read entered");
        let error_before = Utc::now();
        provider.pause_second.store(false, AtomicOrdering::Release);
        let staged = SecretStore::resolve_replacing(
            &failure_observation_config(true),
            &registry,
            Some(&original),
        )
        .await
        .expect("replacement confirms both references after the failure");
        provider.release.notify_one();
        let report = refreshing.await;
        assert_eq!(report.report().failed.len(), 1);
        let guard = original.lock_refresh().await;
        let replacement = staged.publish(Some(&original)).finish();
        drop(guard);
        let health = replacement
            .provider_health("p")
            .expect("replacement health");
        assert!(
            !health.failing,
            "reporting an earlier error after replacement reads must not reorder the outage"
        );
        assert!(
            health.last_failure.expect("failure history").at <= error_before,
            "failure history records the read failure's time"
        );
    }

    #[tokio::test]
    async fn a_failure_during_replacement_reads_remains_visible() {
        let provider = Arc::new(FailureObservationProvider {
            entered: tokio::sync::Notify::new(),
            next_first_fails: AtomicBool::new(false),
            next_second_fails: AtomicBool::new(false),
            pause_second: AtomicBool::new(false),
            release: tokio::sync::Notify::new(),
        });
        let mut registry = SecretProviderRegistry::new();
        registry.register(Box::new(FailureObservationFactory(Arc::clone(&provider))));
        let original = SecretStore::resolve(&failure_observation_config(false), &registry)
            .await
            .expect("original store");
        provider.pause_second.store(true, AtomicOrdering::Release);
        let config = failure_observation_config(true);
        let mut resolving = Box::pin(SecretStore::resolve_replacing(
            &config,
            &registry,
            Some(&original),
        ));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::select! {
                () = provider.entered.notified() => {},
                result = &mut resolving => panic!("replacement must pause after confirming the first binding: {result:?}"),
            }
        }).await.expect("replacement's second read entered");
        provider.pause_second.store(false, AtomicOrdering::Release);
        provider
            .next_first_fails
            .store(true, AtomicOrdering::Release);
        let outage = original.refresh_with_status().await;
        assert_eq!(outage.report().failed.len(), 1);
        provider.release.notify_one();
        let staged = resolving.await.expect("second replacement read completes");
        let guard = original.lock_refresh().await;
        let replacement = staged.publish(Some(&original)).finish();
        drop(guard);
        assert!(
            replacement
                .provider_health("p")
                .expect("replacement health")
                .failing,
            "a later successful second read cannot clear a failure after the first replacement read"
        );
    }

    #[tokio::test]
    async fn a_complete_refresh_uses_the_oldest_committed_confirmation() {
        let provider = Arc::new(FailureObservationProvider {
            entered: tokio::sync::Notify::new(),
            next_first_fails: AtomicBool::new(false),
            next_second_fails: AtomicBool::new(false),
            pause_second: AtomicBool::new(false),
            release: tokio::sync::Notify::new(),
        });
        let mut registry = SecretProviderRegistry::new();
        registry.register(Box::new(FailureObservationFactory(Arc::clone(&provider))));
        let store = SecretStore::resolve(&failure_observation_config(false), &registry)
            .await
            .expect("bindings");
        provider.pause_second.store(true, AtomicOrdering::Release);
        let started_at = Utc::now();
        let mut refreshing = Box::pin(store.refresh_with_status());
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::select! {
                () = provider.entered.notified() => {},
                result = &mut refreshing => panic!("refresh must pause after its first confirmation: {result:?}"),
            }
        }).await.expect("second refresh read entered");
        let first_confirmed_before = Utc::now();
        provider.release.notify_one();
        let outcome = refreshing.await;
        assert!(outcome.is_complete() && outcome.is_ok());
        let confirmed_at = store.provider_last_success("p").expect("freshness");
        assert!(
            confirmed_at >= started_at,
            "the completed pass advances freshness"
        );
        assert!(
            confirmed_at <= first_confirmed_before,
            "finishing the second read cannot make the first binding appear fresher"
        );
    }

    #[tokio::test]
    async fn multiple_failed_reads_keep_the_latest_observed_failure() {
        let provider = Arc::new(FailureObservationProvider {
            entered: tokio::sync::Notify::new(),
            next_first_fails: AtomicBool::new(false),
            next_second_fails: AtomicBool::new(false),
            pause_second: AtomicBool::new(false),
            release: tokio::sync::Notify::new(),
        });
        let mut registry = SecretProviderRegistry::new();
        registry.register(Box::new(FailureObservationFactory(Arc::clone(&provider))));
        let store = SecretStore::resolve(&failure_observation_config(false), &registry)
            .await
            .expect("bindings");
        provider
            .next_first_fails
            .store(true, AtomicOrdering::Release);
        provider
            .next_second_fails
            .store(true, AtomicOrdering::Release);
        let outcome = store.refresh_with_status().await;
        assert_eq!(outcome.report().failed.len(), 2);
        assert!(
            store
                .provider_health("p")
                .expect("health")
                .last_failure
                .expect("failure")
                .reason
                .contains("r2 unavailable"),
            "provider history records the later failed read while the report preserves both failures"
        );
    }

    #[tokio::test]
    async fn callback_and_last_observer_drop_panics_do_not_abort_publication() {
        if std::env::var_os("PR291_OBSERVER_DROP_CHILD").is_none() {
            for case in [
                "refresh:panic",
                "refresh:return",
                "reload:panic",
                "reload:return",
            ] {
                let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args(["--exact", "secrets::store::tests::callback_and_last_observer_drop_panics_do_not_abort_publication", "--nocapture"])
                .env("PR291_OBSERVER_DROP_CHILD", case)
                .output().expect("run isolated observer regression");
                assert!(
                    output.status.success(),
                    "callback and destructor panics must be contained without aborting: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            return;
        }
        let case = std::env::var("PR291_OBSERVER_DROP_CHILD").expect("child case");
        let provider = Scripted::new("original");
        let registry = scripted_registry(Arc::clone(&provider));
        let config = scripted_config("  api_key: { provider: scripted, ref: ignored }\n");
        let store = Arc::new(
            SecretStore::resolve(&config, &registry)
                .await
                .expect("original store"),
        );
        let handle = store.secret("api_key").expect("binding");
        let holder = Arc::new(std::sync::Mutex::new(None));
        let drops = Arc::new(AtomicU64::new(0));
        let locks_held = Arc::new(AtomicBool::new(false));
        let observer: Arc<dyn SecretRotationObserver> = Arc::new(LastOwnerPanickingObserver {
            callback_panics: case.ends_with(":panic"),
            drops: Arc::clone(&drops),
            handle: handle.clone(),
            holder: Arc::downgrade(&holder),
            locks_held: Arc::clone(&locks_held),
            store: Arc::clone(&store),
        });
        *holder.lock().expect("host owner") = Some(Arc::clone(&observer));
        handle.observe_rotation(Arc::downgrade(&observer));
        drop(observer);
        let watching = watch(&handle);
        provider.set("replacement");
        let (events, _capture) = crate::trace_capture::capturing();
        if case.starts_with("reload:") {
            let config = scripted_config_with_tag(
                "rebuilt",
                "  api_key: { provider: scripted, ref: ignored }\n",
            );
            let staged = SecretStore::resolve_replacing(&config, &registry, Some(&store))
                .await
                .expect("replacement");
            let guard = store.lock_refresh().await;
            let notifications = staged.publish(Some(&store)).share().apply_staged_cells();
            drop(guard);
            for name in notifications.finish() {
                report_observer_panic(&name);
            }
        } else {
            let outcome = store.refresh_with_status().await;
            assert!(outcome.is_complete() && outcome.is_ok());
        }
        assert_eq!(handle.get().as_str(), "replacement");
        assert_eq!(
            *watching.saw.lock().expect("notifications"),
            vec![(1, 0, "original".to_owned())],
            "later observers still run before the value changes"
        );
        assert_eq!(
            drops.load(AtomicOrdering::Acquire),
            1,
            "the store releases its observer owner after publication"
        );
        assert!(
            !locks_held.load(AtomicOrdering::Acquire),
            "host destructors run outside observer and publication locks"
        );
        assert_eq!(
            events.matching("secret rotation observer panicked").len(),
            1,
            "callback and disposal failures produce one committed binding diagnostic"
        );
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    struct FailureObservationFactory(Arc<FailureObservationProvider>);

    impl SecretProviderFactory for FailureObservationFactory {
        fn build(&self, _: &SecretProviderConfig) -> Result<Arc<dyn SecretProvider>, SecretError> {
            Ok(self.0.clone())
        }

        fn kind(&self) -> &str {
            "failure-observation"
        }
    }

    struct FailureObservationProvider {
        entered: tokio::sync::Notify,
        next_first_fails: AtomicBool,
        next_second_fails: AtomicBool,
        pause_second: AtomicBool,
        release: tokio::sync::Notify,
    }

    #[async_trait]
    impl SecretProvider for FailureObservationProvider {
        async fn get_secret(&self, reference: &str) -> Result<Zeroizing<String>, SecretError> {
            if reference == "r1" && self.next_first_fails.swap(false, AtomicOrdering::AcqRel) {
                return Err(SecretError::backend("r1 unavailable"));
            }
            if reference == "r2" && self.pause_second.load(AtomicOrdering::Acquire) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            if reference == "r2" && self.next_second_fails.swap(false, AtomicOrdering::AcqRel) {
                return Err(SecretError::backend("r2 unavailable"));
            }
            Ok(Zeroizing::new(reference.to_owned()))
        }
    }

    fn failure_observation_config(renamed: bool) -> SecretsConfig {
        let (first, second) = if renamed {
            ("new_a", "new_b")
        } else {
            ("old_a", "old_b")
        };
        serde_yaml::from_str(&format!(
            "
providers:
  p: {{ kind: failure-observation }}
values:
  {first}: {{ provider: p, ref: r1 }}
  {second}: {{ provider: p, ref: r2 }}
"
        ))
        .expect("failure observation config")
    }

    struct LastOwnerPanickingObserver {
        callback_panics: bool,
        drops: Arc<AtomicU64>,
        handle: SecretRef,
        holder: Weak<std::sync::Mutex<Option<Arc<dyn SecretRotationObserver>>>>,
        locks_held: Arc<AtomicBool>,
        store: Arc<SecretStore>,
    }

    impl SecretRotationObserver for LastOwnerPanickingObserver {
        fn rotating(&self, _: u64) {
            self.holder
                .upgrade()
                .expect("host holder")
                .lock()
                .expect("host owner")
                .take();
            assert!(!self.callback_panics, "observer callback failure fixture");
        }
    }

    impl Drop for LastOwnerPanickingObserver {
        fn drop(&mut self) {
            if self.handle.cell.observers.try_lock().is_err()
                || self.store.gate.lock.try_lock().is_none()
            {
                self.locks_held.store(true, AtomicOrdering::Release);
            } else {
                self.handle.observe_rotation(Weak::<Self>::new());
            }
            self.drops.fetch_add(1, AtomicOrdering::Release);
            panic!("observer destructor failure fixture");
        }
    }

    struct ConfirmationWindowFactory(Arc<ConfirmationWindowProvider>);

    impl SecretProviderFactory for ConfirmationWindowFactory {
        fn build(&self, _: &SecretProviderConfig) -> Result<Arc<dyn SecretProvider>, SecretError> {
            Ok(self.0.clone())
        }

        fn kind(&self) -> &str {
            "confirmation-window"
        }
    }

    struct ConfirmationWindowProvider {
        entered: tokio::sync::Notify,
        pause: AtomicBool,
        pause_reference: &'static str,
        release: tokio::sync::Notify,
    }

    #[async_trait]
    impl SecretProvider for ConfirmationWindowProvider {
        async fn get_secret(&self, reference: &str) -> Result<Zeroizing<String>, SecretError> {
            if reference == self.pause_reference && self.pause.load(AtomicOrdering::Acquire) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            Ok(Zeroizing::new(reference.to_owned()))
        }
    }

    fn confirmation_window_config(renamed: bool) -> SecretsConfig {
        let (first, second) = if renamed {
            ("new_a", "new_b")
        } else {
            ("old_a", "old_b")
        };
        serde_yaml::from_str(&format!(
            "
providers:
  p: {{ kind: confirmation-window }}
values:
  {first}: {{ provider: p, ref: r1 }}
  {second}: {{ provider: p, ref: r2 }}
"
        ))
        .expect("confirmation configuration")
    }

    struct PayloadPanickingObserver {
        primary_drops: Arc<AtomicU64>,
        secondary_drops: Arc<AtomicU64>,
    }

    impl SecretRotationObserver for PayloadPanickingObserver {
        fn rotating(&self, _: u64) {
            std::panic::panic_any(PrimaryPanicPayload {
                drops: Arc::clone(&self.primary_drops),
                secondary_drops: Arc::clone(&self.secondary_drops),
            });
        }
    }

    struct PrimaryPanicPayload {
        drops: Arc<AtomicU64>,
        secondary_drops: Arc<AtomicU64>,
    }

    impl Drop for PrimaryPanicPayload {
        fn drop(&mut self) {
            self.drops.fetch_add(1, AtomicOrdering::Release);
            std::panic::panic_any(SecondaryPanicPayload(Arc::clone(&self.secondary_drops)));
        }
    }

    struct SecondaryPanicPayload(Arc<AtomicU64>);

    impl Drop for SecondaryPanicPayload {
        fn drop(&mut self) {
            self.0.fetch_add(1, AtomicOrdering::Release);
            panic!("secondary payload disposal fixture");
        }
    }

    struct RotationFactory {
        kind: &'static str,
        tracks_rotation: bool,
    }

    impl SecretProviderFactory for RotationFactory {
        fn kind(&self) -> &str {
            self.kind
        }

        fn build(&self, _: &SecretProviderConfig) -> Result<Arc<dyn SecretProvider>, SecretError> {
            Ok(Arc::new(RotationProvider {
                tracks_rotation: self.tracks_rotation,
            }))
        }
    }

    struct RotationProvider {
        tracks_rotation: bool,
    }

    #[async_trait]
    impl SecretProvider for RotationProvider {
        async fn get_secret(&self, _: &str) -> Result<Zeroizing<String>, SecretError> {
            Ok(Zeroizing::new("unchanged".to_owned()))
        }

        fn tracks_rotation(&self) -> bool {
            self.tracks_rotation
        }
    }

    fn rotation_config(kind: &str, tag: &str) -> SecretsConfig {
        serde_yaml::from_str(&format!("providers:\n  p: {{ kind: {kind}, tag: {tag} }}\nvalues:\n  v: {{ provider: p, ref: r }}\n"))
            .expect("rotation configuration")
    }

    struct PanickingRotationObserver;

    impl SecretRotationObserver for PanickingRotationObserver {
        fn rotating(&self, _next: u64) {
            panic!("observer failure fixture");
        }
    }

    async fn suspended_refresh_report(fails: bool) -> RefreshReport {
        suspended_refresh_outcome(fails).await.into_report()
    }

    async fn suspended_refresh_outcome(fails: bool) -> RefreshOutcome {
        let a = Scripted::new("committed-a");
        if fails {
            a.fail();
        }
        let b = Arc::new(PausingAnswer {
            answer: std::sync::Mutex::new(Ok("committed-b".to_owned())),
            entered: tokio::sync::Notify::new(),
            reads: AtomicU64::new(0),
            release: tokio::sync::Notify::new(),
        });
        let mut store = store_over_value(a, "initial-a");
        store
            .values
            .get_mut("api_key")
            .expect("first binding")
            .provider_name = "aa".to_owned();
        let a_health = store.health.remove("scripted").expect("first health");
        store.health.insert("aa".to_owned(), a_health);
        let a_applied = store
            .provider_applied
            .remove("scripted")
            .expect("first applied");
        store.provider_applied.insert("aa".to_owned(), a_applied);
        store
            .provider_applied
            .insert("zz".to_owned(), AtomicU64::new(0));
        store.health.insert(
            "zz".to_owned(),
            ArcSwap::from_pointee(ProviderState::from(ProviderHealth {
                failing: false,
                last_failure: None,
                last_success: None,
            })),
        );
        store.values.insert(
            "second_key".to_owned(),
            Binding {
                pending: std::sync::OnceLock::new(),
                provider: b.clone(),
                provider_name: "zz".to_owned(),
                reference: "ignored".to_owned(),
                cell: Arc::new(SecretCell::tracked(Zeroizing::new("initial-b".to_owned()))),
            },
        );
        let store = Arc::new(store);
        let old_store = Arc::clone(&store);
        let older = tokio::spawn(async move { old_store.refresh_with_status().await });
        tokio::time::timeout(std::time::Duration::from_secs(5), b.entered.notified())
            .await
            .expect("second provider pauses after first committed");
        if fails {
            assert!(
                store
                    .provider_health("aa")
                    .expect("provider exists")
                    .failing,
                "outage committed before supersession"
            );
        } else {
            assert_eq!(
                store.value("api_key").expect("binding exists").as_str(),
                "committed-a",
                "update committed before supersession"
            );
        }
        store.refresh().await;
        b.release.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), older)
            .await
            .expect("old refresh completes")
            .expect("old task succeeds")
    }

    // -----------------------------------------------------------------------------

    struct FailureThenPause {
        entered: tokio::sync::Notify,
        reads: AtomicU64,
        release: tokio::sync::Notify,
    }

    #[async_trait]
    impl SecretProvider for FailureThenPause {
        async fn get_secret(&self, _reference: &str) -> Result<Zeroizing<String>, SecretError> {
            match self.reads.fetch_add(1, Ordering::Relaxed) {
                0 => Err(SecretError::backend("uncommitted failure")),
                1 => {
                    self.entered.notify_one();
                    self.release.notified().await;
                    Ok(Zeroizing::new("superseded".to_owned()))
                },
                _ => Ok(Zeroizing::new("fresh".to_owned())),
            }
        }
    }

    struct PausingAnswer {
        answer: std::sync::Mutex<Result<String, SecretError>>,
        entered: tokio::sync::Notify,
        reads: AtomicU64,
        release: tokio::sync::Notify,
    }

    #[async_trait]
    impl SecretProvider for PausingAnswer {
        async fn get_secret(&self, _reference: &str) -> Result<Zeroizing<String>, SecretError> {
            let read = self.reads.fetch_add(1, Ordering::Relaxed);
            let answer = self.answer.lock().expect("not poisoned").clone();
            if read == 0 {
                self.entered.notify_one();
                self.release.notified().await;
            }
            answer.map(Zeroizing::new)
        }
    }
    async fn pending_failure_report(
        fail_second: bool,
        newer_commit: bool,
    ) -> (RefreshReport, ProviderHealth) {
        let provider = Arc::new(PendingFailureProvider {
            fail_second,
            first_entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            second_entered: tokio::sync::Notify::new(),
            x_reads: AtomicU64::new(0),
            y_reads: AtomicU64::new(0),
        });
        let mut store = store_over_value(Scripted::new("initial"), "initial");
        let binding = store.values.get_mut("api_key").expect("binding");
        binding.provider = provider.clone();
        binding.reference = "x".to_owned();
        store.values.insert(
            "second_key".to_owned(),
            Binding {
                pending: std::sync::OnceLock::new(),
                provider: provider.clone(),
                provider_name: "scripted".to_owned(),
                reference: "y".to_owned(),
                cell: Arc::new(SecretCell::tracked(Zeroizing::new("initial-y".to_owned()))),
            },
        );
        let store = Arc::new(store);
        let old_store = Arc::clone(&store);
        let mut older = tokio::spawn(async move { old_store.refresh().await });
        wait_for_secret_read(&provider.first_entered, &mut older).await;
        if newer_commit {
            let new_store = Arc::clone(&store);
            let mut newer = tokio::spawn(async move { new_store.refresh().await });
            wait_for_secret_read(&provider.second_entered, &mut newer).await;
            newer.abort();
            assert!(newer.await.expect_err("cancelled").is_cancelled());
            assert_eq!(
                store.value("api_key").expect("x").as_str(),
                "new-x",
                "the newer value committed before cancellation"
            );
        }
        provider.release.notify_one();
        let report = tokio::time::timeout(std::time::Duration::from_secs(5), older)
            .await
            .expect("older completes")
            .expect("worker");
        let health = store.provider_health("scripted").expect("provider health");
        (report, health)
    }

    struct PendingFailureProvider {
        fail_second: bool,
        first_entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
        second_entered: tokio::sync::Notify,
        x_reads: AtomicU64,
        y_reads: AtomicU64,
    }

    #[async_trait]
    impl SecretProvider for PendingFailureProvider {
        async fn get_secret(&self, reference: &str) -> Result<Zeroizing<String>, SecretError> {
            if reference == "x" {
                if self.x_reads.fetch_add(1, Ordering::AcqRel) == 0 {
                    return Err(SecretError::backend("x unavailable"));
                }
                return Ok(Zeroizing::new("new-x".to_owned()));
            }
            if self.y_reads.fetch_add(1, Ordering::AcqRel) != 0 {
                self.second_entered.notify_one();
                return std::future::pending().await;
            }
            self.first_entered.notify_one();
            self.release.notified().await;
            if self.fail_second {
                Err(SecretError::backend("y unavailable"))
            } else {
                Ok(Zeroizing::new("new-y".to_owned()))
            }
        }
    }

    async fn wait_for_secret_read<T: fmt::Debug>(
        entered: &tokio::sync::Notify,
        worker: &mut tokio::task::JoinHandle<T>,
    ) {
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::select! {
                biased;
                () = entered.notified() => None,
                result = &mut *worker => Some(result),
            }
        })
        .await;
        match result {
            Ok(None) => {},
            Ok(Some(result)) => panic!("worker exited before the provider read: {result:?}"),
            Err(error) => {
                worker.abort();
                let cleanup =
                    tokio::time::timeout(std::time::Duration::from_secs(5), &mut *worker).await;
                panic!("provider read did not start: {error}; worker cleanup: {cleanup:?}");
            },
        }
    }
    fn secret_assertion_contract(headers: &[(&str, &str)]) -> crate::assertions::ResolvedContract {
        crate::assertions::ResolvedContract {
            credential: None,
            headers: headers
                .iter()
                .map(|(name, secret)| crate::assertions::ResolvedHeader {
                    name: (*name).to_owned(),
                    allow_credential_target: false,
                    declared_in: "global".to_owned(),
                    encode: None,
                    level: crate::assertions::AssertionLevel::Global,
                    lowercase: name.to_lowercase(),
                    on_missing: crate::assertions::OnMissing::Deny,
                    overrode: None,
                    present: None,
                    source: crate::assertions::ResolvedSource::From(
                        crate::assertions::source::SourcePath::parse(&format!("secret.{secret}"))
                            .expect("secret source"),
                    ),
                })
                .collect(),
            strip: Vec::new(),
        }
    }
}
