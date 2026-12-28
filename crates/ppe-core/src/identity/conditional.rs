// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Conditional `authentication:` entries at request time.
//
// A route whose entries are all plain resolvers keeps the flat list the route
// cache has always held. A route with a `when:`/`do:` step or a
// `first_applicable:` group caches an `AuthenticationPlan` instead: its
// entries in order, each holding the handlers it runs. Per request the engine
// evaluates the conditions, APL's with its strict evaluator and a decision
// point's through the loaded config's router, and runs the resolvers they
// choose as one pipeline, so payload threading, declines and the decision log
// work as they do for a plain list.
//
// A `when:` step's or a branch's `config:` override is built the first time a
// request chooses it, under the engine's deadline, so an unused branch never
// stalls a request. A built instance is kept; a failed build denies the
// request and is retried after a backoff.
//
// A resolver in a group branch runs behind `FinalDecline`: once a branch is
// chosen, its resolver's prefix decline ends the request rather than passing
// the credential on, because the policy already decided which resolver the
// credential belongs to.
//
// A list containing a group also runs each resolver behind `SlotGuard`, which
// checks what the resolver did to the payload rather than what its config
// says it will do: no resolver may replace a slot an earlier one filled, and a
// chosen branch must fill its group's `fills:` slot. The engine reads no
// plugin's config to enforce either.

mod choice;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use praxis_policy_apl_core::authentication::{AuthenticationCondition, IdentitySlot};
use praxis_policy_apl_core::route::StructuredInput;
use praxis_policy_apl_core::step::PdpResolver;
use praxis_policy_apl_core::{
    AttributeBag, ConditionError, evaluate_condition, evaluate_condition_contained,
};

use self::choice::{Answer, Choice, Fault, Progress};
use crate::context::PluginContext;
use crate::decision::DecisionNote;
use crate::error::{PluginError, PluginViolation};
use crate::executor::{ErasedResultFields, PipelineResult};
use crate::extensions::HttpExtension;
use crate::hooks::payload::{Extensions, PluginPayload};
use crate::identity::IdentityPayload;
use crate::identity::credential::{
    ExtractionError, single_header_ci, split_auth_scheme, unverified_jwt_issuer,
};
use crate::plugin::PluginMode;
use crate::registry::{AnyHookHandler, HookEntry};

/// The denial when no resolver recognized the credential, or when no entry
/// of a list made only of conditional entries applies.
pub const VIOLATION_UNRECOGNIZED_CREDENTIAL: &str = "auth.unrecognized_credential";

/// The denial when more than one branch of an `exclusive: true` group holds:
/// the request carries more than one credential for the group's slot. Resolvers
/// use the same code for one credential sent twice.
pub const VIOLATION_AMBIGUOUS_CREDENTIAL: &str = "auth.ambiguous_credential";

/// The denial when an `authentication:` condition cannot be evaluated.
pub const VIOLATION_CONDITION_ERROR: &str = "auth.condition_error";

/// The denial, in a list containing a `first_applicable:` group, when a
/// resolver replaces a slot an earlier resolver filled, or a group runs while
/// the slot its `fills:` names is already filled. Two resolvers wrote one
/// slot, which is a configuration fault rather than a bad credential.
pub const VIOLATION_SLOT_COLLISION: &str = "auth.slot_collision";

/// The denial when a chosen `first_applicable:` branch finishes without
/// filling the slot its group's `fills:` names. The branch's resolvers write
/// other slots, which is a configuration fault rather than a bad credential.
pub const VIOLATION_SLOT_UNFILLED: &str = "auth.slot_unfilled";

/// The denial when a resolver that a request must run cannot run as configured:
/// it has no `identity.resolve` handler, it is disabled, or its `config:`
/// override could not be built. That goes for a plain step, a matching `when:`
/// step and a chosen `first_applicable:` branch. A chosen branch is also denied
/// when one of its resolvers failed or was skipped, and so is every request on a
/// list with a group when one of its resolvers is registered in mode
/// `transform`.
pub const VIOLATION_RESOLVER_UNAVAILABLE: &str = "auth.resolver_unavailable";

/// Write the request attributes an `authentication:` condition may read: the
/// request line's method, path and host, every request header under
/// `http.request_headers.<lowercased name>`, and the `Authorization` header
/// split into `http.authorization.scheme` (lowercased) and
/// `http.authorization.credentials`. A value with no space, such as a bare API
/// key, is all credentials and writes no scheme: as a scheme it would be a
/// credential under a key the credential gates do not cover.
///
/// praxis-policy-apl-cmf writes these keys for `authorization:` by calling
/// this, so a condition choosing a resolver and a rule reading the same key
/// see the same value. The `Authorization` split is the one a resolver's
/// prefix gate makes.
///
/// A header the request carries under two spellings is noted as ambiguous, and
/// so are the keys split from it: the resolver would refuse it, and the bag
/// could only hold whichever value it wrote last.
pub fn extract_request_attributes(http: &HttpExtension, bag: &mut AttributeBag) {
    if let Some(method) = &http.method {
        bag.set("http.method", method.clone());
    }
    if let Some(path) = &http.path {
        bag.set("http.path", path.clone());
    }
    if let Some(host) = &http.host {
        bag.set("http.host", host.clone());
    }
    extract_header_attributes(&http.request_headers, "http.request_headers.", bag);
    let value = match single_header_ci(&http.request_headers, "authorization") {
        Ok(value) => value,
        Err(ExtractionError::Ambiguous) => {
            bag.set_ambiguous("http.authorization.scheme");
            bag.set_ambiguous("http.authorization.credentials");
            return;
        },
        Err(_) => return,
    };
    match split_auth_scheme(value) {
        (scheme, Some(credentials)) if !scheme.is_empty() => {
            bag.set("http.authorization.scheme", scheme.to_ascii_lowercase());
            if !credentials.is_empty() {
                bag.set("http.authorization.credentials", credentials);
            }
        },
        (bare, None) if !bare.is_empty() => {
            bag.set("http.authorization.credentials", bare);
        },
        _ => {},
    }
}

/// Write each header under `prefix` and its lowercased name. One that `headers`
/// holds under two spellings is noted as ambiguous.
pub fn extract_header_attributes(
    headers: &HashMap<String, String>,
    prefix: &str,
    bag: &mut AttributeBag,
) {
    let mut written = HashSet::with_capacity(headers.len());
    for (name, value) in headers {
        let key = format!("{prefix}{}", name.to_ascii_lowercase());
        if written.insert(key.clone()) {
            bag.set(key, value.clone());
        } else {
            bag.set_ambiguous(key);
        }
    }
}

/// What a request's conditions are evaluated against.
struct ConditionInput<'a> {
    http: Option<&'a HttpExtension>,
    /// Request attributes, including the claimed issuer of a `Bearer` or
    /// `DPoP` JWT. Built before identity resolves and shared by every
    /// condition the request reaches, decision point tasks included.
    bag: Arc<AttributeBag>,
    /// Evaluates decision point conditions.
    pdps: &'a Arc<dyn PdpResolver>,
}

impl<'a> ConditionInput<'a> {
    fn new(extensions: &'a Extensions, pdps: &'a Arc<dyn PdpResolver>) -> Self {
        let http = extensions.http.as_deref();
        let mut bag = AttributeBag::new();
        if let Some(http) = http {
            extract_request_attributes(http, &mut bag);
            // The shared extractor keeps this claim out of the authorization
            // bag; add it here, where only conditions see it.
            if matches!(
                bag.get_string("http.authorization.scheme"),
                Some("bearer" | "dpop")
            ) && let Some(issuer) = bag
                .get_string("http.authorization.credentials")
                .and_then(unverified_jwt_issuer)
                && !issuer.is_empty()
            {
                bag.set("http.authorization.unverified_jwt_issuer", issuer);
            }
        }
        Self {
            http,
            bag: Arc::new(bag),
            pdps,
        }
    }

    /// Whether `condition` holds for the request.
    ///
    /// An APL condition is evaluated in strict mode: an operand that cannot be
    /// evaluated is an error whatever the other operands say. A decision point
    /// keeps its own language's rules, and an error it returns is an error here.
    /// It runs the way authorization runs one, on its own task under a budget,
    /// so a decision point that hangs or panics is an error too.
    ///
    /// A header the request carries under two spellings is an error to read: a
    /// condition must not choose a resolver from a value no resolver reads. It is
    /// looked for here so that the reason names the header.
    /// What headers a decision point's condition reads is not known, so any such
    /// header is an error for one.
    async fn holds(&self, condition: &AuthenticationCondition) -> Result<bool, ConditionError> {
        match condition {
            AuthenticationCondition::Apl { expression, .. } => {
                if let Some(http) = self.http {
                    for header in condition.request_headers_read().unwrap_or_default() {
                        if let Err(ExtractionError::Ambiguous) =
                            single_header_ci(&http.request_headers, header)
                        {
                            return Err(ConditionError::new(format!(
                                "the request carries the `{header}` header under more than one \
                                 spelling"
                            )));
                        }
                    }
                }
                evaluate_condition(expression, &self.bag)
            },
            AuthenticationCondition::Pdp(call) => {
                // The client chose the name, so the reason does not repeat it.
                if self.has_ambiguous_header() {
                    return Err(ConditionError::new(
                        "the request carries a header under more than one spelling",
                    ));
                }
                evaluate_condition_contained(
                    self.pdps,
                    call,
                    &self.bag,
                    &StructuredInput::default(),
                )
                .await
                .map_err(|_may_quote_credentials| {
                    // A decision point's error can quote the request,
                    // credentials included: CEL prints an operator's operands.
                    // It is dropped, not logged, and the note and the warning
                    // name only the decision point.
                    ConditionError::new(format!(
                        "the `{}` decision point could not evaluate the condition",
                        call.dialect.key()
                    ))
                })
            },
        }
    }

    /// Whether two of the request's headers differ only in spelling, so the bag
    /// holds fewer headers than the request does.
    fn has_ambiguous_header(&self) -> bool {
        self.http.is_some_and(|http| {
            let in_bag = self
                .bag
                .iter()
                .filter(|(key, _)| key.starts_with("http.request_headers."))
                .count();
            in_bag != http.request_headers.len()
        })
    }
}

/// A route's `authentication:` entries with the handlers each runs, in the
/// order they were inherited.
#[derive(Default)]
pub(crate) struct AuthenticationPlan {
    units: Vec<Unit>,
    /// Whether every resolver runs behind a [`SlotGuard`]: set for a list
    /// containing a group, so a plain list keeps its behaviour.
    guards_slots: bool,
    /// Why no request may run the list, set by [`Self::refuse`].
    refused: Option<String>,
}

enum Unit {
    Always(Vec<Step>),
    When {
        id: Option<String>,
        condition: AuthenticationCondition,
        /// The step's resolvers, or why one of them cannot run. Matching it
        /// then denies, as choosing an unavailable branch does.
        entries: Result<Vec<Step>, String>,
    },
    Group {
        fills: Option<IdentitySlot>,
        exclusive: bool,
        branches: Vec<GroupBranch>,
    },
}

/// A branch as the plan holds it, its resolvers wrapped for the group.
struct GroupBranch {
    id: Option<String>,
    condition: Option<AuthenticationCondition>,
    steps: Vec<Step>,
    unavailable: Option<String>,
    /// The branch, as a denial names it.
    label: String,
}

/// A resolver an `authentication:` entry runs, as the engine resolves it.
pub(crate) enum PlanStep {
    /// The resolver's registered handler.
    Ready(HookEntry),
    /// A `config:` override of `base`, built when a request first runs it.
    Override {
        base: HookEntry,
        overrides: serde_json::Value,
    },
}

/// Builds `config:` override instances for a plan. The engine supplies it, so
/// that the plan builds only what a request chooses.
#[async_trait::async_trait]
pub(crate) trait BuildOverride: Send + Sync {
    /// The override of `base` that `overrides` describes, or `None` when it
    /// cannot be built in time.
    async fn build(&self, base: &HookEntry, overrides: &serde_json::Value) -> Option<HookEntry>;
}

/// The first retry after a failed build, doubling up to [`MAX_RETRY`].
const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(30);

/// How the plan wraps a resolver's handler, applied once it is built.
type Wrap = Box<dyn Fn(HookEntry) -> HookEntry + Send + Sync>;

/// A resolver as the plan runs it.
enum Step {
    Ready(HookEntry),
    Lazy(Arc<LazyOverride>),
}

/// A `config:` override built the first time a request needs it.
struct LazyOverride {
    base: HookEntry,
    overrides: serde_json::Value,
    wrap: Wrap,
    built: OnceLock<HookEntry>,
    /// When the last failed build may be retried, and the backoff it set.
    /// Held across a build, so concurrent requests wait for one attempt.
    failed: tokio::sync::Mutex<Option<(tokio::time::Instant, Duration)>>,
}

impl LazyOverride {
    /// The built, wrapped override, building it when no build has succeeded
    /// and no earlier failure is still backing off.
    async fn entry(&self, builder: &dyn BuildOverride) -> Option<HookEntry> {
        if let Some(entry) = self.built.get() {
            return Some(entry.clone());
        }
        let mut failed = self.failed.lock().await;
        if let Some(entry) = self.built.get() {
            return Some(entry.clone());
        }
        if failed.is_some_and(|(retry_at, _)| tokio::time::Instant::now() < retry_at) {
            return None;
        }
        if let Some(instance) = builder.build(&self.base, &self.overrides).await {
            let entry = self.built.get_or_init(|| (self.wrap)(instance)).clone();
            *failed = None;
            return Some(entry);
        }
        let backoff = failed.map_or(FIRST_RETRY, |(_, last)| {
            last.saturating_mul(2).min(MAX_RETRY)
        });
        tracing::warn!(
            resolver = self.base.plugin_ref.name(),
            retry_after_seconds = backoff.as_secs(),
            "an authentication override could not be built; requests choosing it are denied \
             until a retry succeeds",
        );
        *failed = Some((tokio::time::Instant::now() + backoff, backoff));
        None
    }
}

/// `steps` as the plan holds them, each handler wrapped by `wrap` for its
/// position: now when it is ready, once built when it is an override.
fn prepare(steps: Vec<PlanStep>, wrap: impl Fn(usize) -> Wrap) -> Vec<Step> {
    steps
        .into_iter()
        .enumerate()
        .map(|(i, step)| match step {
            PlanStep::Ready(entry) => Step::Ready(wrap(i)(entry)),
            PlanStep::Override { base, overrides } => Step::Lazy(Arc::new(LazyOverride {
                base,
                overrides,
                wrap: wrap(i),
                built: OnceLock::new(),
                failed: tokio::sync::Mutex::new(None),
            })),
        })
        .collect()
}

/// The handlers `steps` run, or why one of them cannot. The executor skips a
/// disabled resolver, so running the others would let the request on without it.
async fn resolve_steps(
    steps: &[Step],
    builder: &dyn BuildOverride,
) -> Result<Vec<HookEntry>, String> {
    let mut run = Vec::with_capacity(steps.len());
    for step in steps {
        let entry = match step {
            Step::Ready(entry) => entry.clone(),
            Step::Lazy(lazy) => lazy.entry(builder).await.ok_or_else(|| {
                format!(
                    "the `config:` override of resolver `{}` could not be built",
                    lazy.base.plugin_ref.name()
                )
            })?,
        };
        if entry.plugin_ref.mode() == PluginMode::Disabled {
            return Err(format!(
                "resolver `{}` is disabled",
                entry.plugin_ref.name()
            ));
        }
        run.push(entry);
    }
    Ok(run)
}

/// One branch of a group, with its resolvers' handlers.
pub(crate) struct PlanBranch {
    id: Option<String>,
    condition: Option<AuthenticationCondition>,
    entries: Vec<PlanStep>,
    /// Why the branch cannot run, when one of its resolvers has no handler.
    /// Choosing it denies; the other branches still run.
    unavailable: Option<String>,
}

impl PlanBranch {
    /// A branch running `run`, or one that cannot run for the reason `run`
    /// gives. [`AuthenticationPlan::push_group`] makes the resolvers' declines
    /// final and guards their slots.
    pub(crate) fn new(
        id: Option<String>,
        condition: Option<AuthenticationCondition>,
        run: Result<Vec<PlanStep>, String>,
    ) -> Self {
        let (entries, unavailable) = match run {
            Ok(entries) => (entries, None),
            Err(reason) => (Vec::new(), Some(reason)),
        };
        Self {
            id,
            condition,
            entries,
            unavailable,
        }
    }
}

/// What a chosen branch must have done once the pipeline has run: every
/// resolver ran and succeeded, and the group's `fills:` slot is filled.
///
/// The resolvers' own wrappers check the same while they run, but the
/// executor can skip a resolver or carry on past one, so the engine checks
/// again on the result.
pub(crate) struct BranchCheck {
    /// The branch, as a denial names it.
    branch: String,
    fills: Option<IdentitySlot>,
    /// Each resolver, with how far its run on this request got. Read from the
    /// branch's own handlers rather than the decision log, which names steps
    /// only by plugin: a `config:` override keeps its base's name, so another
    /// entry's step could stand in for this one.
    resolvers: Vec<(String, Arc<AtomicU8>)>,
}

/// How far a chosen branch's resolver got on a request.
const NOT_RUN: u8 = 0;
const STARTED: u8 = 1;
const COMPLETED: u8 = 2;

impl BranchCheck {
    /// Append `entries` to `run`, each behind a fresh [`Tracked`], and return
    /// the check reading their progress.
    fn track(
        branch: String,
        fills: Option<IdentitySlot>,
        entries: &[HookEntry],
        run: &mut Vec<HookEntry>,
    ) -> Self {
        let mut resolvers = Vec::with_capacity(entries.len());
        for entry in entries {
            let progress = Arc::new(AtomicU8::new(NOT_RUN));
            resolvers.push((entry.plugin_ref.name().to_owned(), Arc::clone(&progress)));
            run.push(HookEntry {
                plugin_ref: Arc::clone(&entry.plugin_ref),
                handler: Arc::new(Tracked {
                    inner: Arc::clone(&entry.handler),
                    progress,
                }),
            });
        }
        Self {
            branch,
            fills,
            resolvers,
        }
    }
}

/// The resolvers a request runs, the notes on how they were chosen, and what
/// the chosen branches must have done.
#[derive(Default)]
pub(crate) struct Selection {
    pub(crate) entries: Vec<HookEntry>,
    pub(crate) notes: Vec<DecisionNote>,
    pub(crate) branches: Vec<BranchCheck>,
}

/// A request denied before any resolver ran.
pub(crate) struct Refusal {
    pub(crate) violation: Box<PluginViolation>,
    pub(crate) notes: Vec<DecisionNote>,
}

impl AuthenticationPlan {
    /// An empty plan for a list containing a `first_applicable:` group, whose
    /// resolvers all run behind a [`SlotGuard`].
    pub(crate) fn guarding_slots() -> Self {
        Self {
            guards_slots: true,
            ..Self::default()
        }
    }

    /// Whether every resolver runs behind a [`SlotGuard`].
    pub(crate) fn guards_slots(&self) -> bool {
        self.guards_slots
    }

    /// Deny every request with `auth.resolver_unavailable` for `reason`.
    pub(crate) fn refuse(&mut self, reason: String) {
        self.refused = Some(reason);
    }

    /// Append resolvers that run on every request. A request is denied with
    /// `auth.resolver_unavailable` while one of them is disabled, and while one
    /// of their overrides cannot be built, rather than running the plugin with
    /// its base config.
    pub(crate) fn push_always(&mut self, run: Vec<PlanStep>) {
        let steps = prepare(run, self.plain_wrap());
        self.units.push(Unit::Always(steps));
    }

    /// Append a `when:`/`do:` step running `run`, or one that cannot run for
    /// the reason `run` gives.
    pub(crate) fn push_when(
        &mut self,
        id: Option<String>,
        condition: AuthenticationCondition,
        run: Result<Vec<PlanStep>, String>,
    ) {
        let entries = run.map(|steps| prepare(steps, self.plain_wrap()));
        self.units.push(Unit::When {
            id,
            condition,
            entries,
        });
    }

    /// Append a `first_applicable:` group. Its resolvers' declines are final,
    /// and with `fills:` the first resolver of each branch checks the slot is
    /// still empty and the last checks the branch filled it. An `exclusive`
    /// group evaluates every condition, refusing a request on which two hold.
    pub(crate) fn push_group(
        &mut self,
        fills: Option<IdentitySlot>,
        exclusive: bool,
        branches: Vec<PlanBranch>,
    ) {
        let index = self.units.len();
        let branches = branches
            .into_iter()
            .enumerate()
            .map(|(position, branch)| {
                let label = format!(
                    "branch `{}` of the `first_applicable:` group at entry {index}",
                    branch_label(branch.id.as_deref(), position)
                );
                let last = branch.entries.len().saturating_sub(1);
                let steps = prepare(branch.entries, |i| {
                    let fills = fills.map(|slot| BranchFills {
                        slot,
                        branch: label.clone(),
                        opens: i == 0,
                        closes: i == last,
                    });
                    Box::new(move |entry| slot_guard(final_decline(entry), fills.clone()))
                });
                GroupBranch {
                    id: branch.id,
                    condition: branch.condition,
                    steps,
                    unavailable: branch.unavailable,
                    label,
                }
            })
            .collect();
        self.units.push(Unit::Group {
            fills,
            exclusive,
            branches,
        });
    }

    /// The wrap for a resolver outside a group: behind a [`SlotGuard`] when
    /// the plan guards slots.
    fn plain_wrap(&self) -> impl Fn(usize) -> Wrap + use<> {
        let guards = self.guards_slots;
        move |_| {
            if guards {
                Box::new(|entry| slot_guard(entry, None))
            } else {
                Box::new(|entry| entry)
            }
        }
    }

    /// The resolvers this request runs, in order.
    ///
    /// A plain entry always runs. A `when:`/`do:` step runs when its condition
    /// holds, and is skipped otherwise. A group runs the first branch whose
    /// condition holds; when none holds, the request is denied with
    /// `auth.unrecognized_credential`, whatever else the list runs, because a
    /// group promises that one of its branches handles the request. A list
    /// whose `when:`/`do:` steps all fail and that has no other entry is denied
    /// the same way, rather than running no resolver at all.
    ///
    /// `pdps` evaluates the decision point conditions, such as `cel:`.
    ///
    /// # Errors
    ///
    /// Returns a [`Refusal`] when a condition cannot be evaluated, when a group
    /// has no branch that holds, when no entry applies, or when an entry that
    /// runs has a resolver that is disabled or a `config:` override that cannot
    /// be built.
    pub(crate) async fn select(
        &self,
        extensions: &Extensions,
        pdps: &Arc<dyn PdpResolver>,
        builder: &dyn BuildOverride,
    ) -> Result<Selection, Refusal> {
        if let Some(reason) = &self.refused {
            return Err(unavailable(reason.clone(), Vec::new()));
        }
        // A list without conditions needs none.
        let conditions = OnceLock::new();
        let input = || conditions.get_or_init(|| ConditionInput::new(extensions, pdps));
        let mut selection = Selection::default();
        let mut applied = false;
        for (index, unit) in self.units.iter().enumerate() {
            match unit {
                Unit::Always(steps) => {
                    let entries = resolve_steps(steps, builder).await.map_err(|reason| {
                        unavailable(
                            format!("authentication entry {index} cannot run: {reason}"),
                            std::mem::take(&mut selection.notes),
                        )
                    })?;
                    applied = true;
                    selection.entries.extend(entries);
                },
                Unit::When {
                    id,
                    condition,
                    entries,
                } => {
                    let holds = input().holds(condition).await.map_err(|error| {
                        condition_refusal(&mut selection.notes, index, id.as_deref(), &error)
                    })?;
                    if holds {
                        let resolved = match entries {
                            Ok(steps) => resolve_steps(steps, builder).await,
                            Err(reason) => Err(reason.clone()),
                        };
                        let entries = resolved.map_err(|reason| {
                            let step = match id {
                                Some(id) => format!("`when:` step `{id}`"),
                                None => "the `when:` step".to_owned(),
                            };
                            unavailable(
                                format!(
                                    "{step} at authentication entry {index} cannot run: {reason}"
                                ),
                                std::mem::take(&mut selection.notes),
                            )
                        })?;
                        applied = true;
                        selection.entries.extend(entries);
                    }
                },
                Unit::Group {
                    fills,
                    exclusive,
                    branches,
                } => {
                    let mut fields = vec![("entry".to_owned(), index.to_string())];
                    if let Some(slot) = fills {
                        fields.push(("fills".to_owned(), slot.as_str().to_owned()));
                    }
                    let mut answers = Vec::with_capacity(branches.len());
                    for (position, branch) in branches.iter().enumerate() {
                        if choice::settled(*exclusive, &answers) {
                            break;
                        }
                        let answer = match &branch.condition {
                            None => Answer::Unconditional,
                            Some(condition) => {
                                let holds = input().holds(condition).await.map_err(|error| {
                                    let label = branch_label(branch.id.as_deref(), position);
                                    condition_refusal(
                                        &mut selection.notes,
                                        index,
                                        Some(&label),
                                        &error,
                                    )
                                })?;
                                if holds { Answer::Holds } else { Answer::Fails }
                            },
                        };
                        answers.push(answer);
                    }
                    let chosen = match choice::choose(*exclusive, &answers) {
                        Choice::Run(position) => {
                            branches.get(position).map(|branch| (position, branch))
                        },
                        Choice::NoBranch => None,
                        Choice::Ambiguous(held) => {
                            let held: Vec<(usize, &GroupBranch)> = held
                                .into_iter()
                                .filter_map(|at| branches.get(at).map(|branch| (at, branch)))
                                .collect();
                            return Err(ambiguous(index, *fills, &held, fields, selection.notes));
                        },
                    };
                    let Some((position, branch)) = chosen else {
                        selection.notes.push(DecisionNote::new(
                            "authentication.no_branch_matched",
                            fields,
                        ));
                        let mut reason =
                            format!("no branch of authentication entry {index} applies");
                        if let Some(slot) = fills {
                            reason.push_str(&format!(", so nothing fills `{}`", slot.as_str()));
                        }
                        return Err(unrecognized(reason, selection.notes));
                    };
                    applied = true;
                    fields.push((
                        "branch".to_owned(),
                        branch_label(branch.id.as_deref(), position),
                    ));
                    selection
                        .notes
                        .push(DecisionNote::new("authentication.branch_selected", fields));
                    let resolved = match &branch.unavailable {
                        Some(reason) => Err(reason.clone()),
                        None => resolve_steps(&branch.steps, builder).await,
                    };
                    let entries = match resolved {
                        Ok(entries) => entries,
                        Err(reason) => {
                            return Err(unavailable(
                                format!("{} cannot run: {reason}", branch.label),
                                selection.notes,
                            ));
                        },
                    };
                    let check = BranchCheck::track(
                        branch.label.clone(),
                        *fills,
                        &entries,
                        &mut selection.entries,
                    );
                    selection.branches.push(check);
                },
            }
        }
        if !applied && !self.units.is_empty() {
            return Err(unrecognized(
                "no authentication entry applies to the request".to_owned(),
                selection.notes,
            ));
        }
        Ok(selection)
    }
}

/// The refusal when no resolver was chosen for the credential.
fn unrecognized(reason: String, notes: Vec<DecisionNote>) -> Refusal {
    Refusal {
        violation: Box::new(PluginViolation::new(
            VIOLATION_UNRECOGNIZED_CREDENTIAL,
            reason,
        )),
        notes,
    }
}

/// The refusal when the chosen branch or matching `when:` step cannot run as
/// configured.
fn unavailable(reason: String, notes: Vec<DecisionNote>) -> Refusal {
    Refusal {
        violation: Box::new(PluginViolation::new(VIOLATION_RESOLVER_UNAVAILABLE, reason)),
        notes,
    }
}

/// The violation when a resolver was turned off after it had been chosen, so that
/// the executor left it out.
pub(crate) fn turned_off(resolver: Option<&str>) -> PluginViolation {
    let resolver = resolver.map_or_else(
        || "a resolver".to_owned(),
        |name| format!("resolver '{name}'"),
    );
    PluginViolation::new(
        VIOLATION_RESOLVER_UNAVAILABLE,
        format!("{resolver} was turned off before it could run"),
    )
}

/// The violation when a branch the request chose did not do what it must,
/// read from its own resolvers and the pipeline's result: a resolver of the
/// branch did not run, or ran without succeeding (an error the executor
/// carried on past, or a block it ignored), or the branch left its group's
/// `fills:` slot empty. `None` when every chosen branch kept to that, or the
/// pipeline already denied.
pub(crate) fn unkept_branch(
    checks: &[BranchCheck],
    result: &PipelineResult,
) -> Option<PluginViolation> {
    if checks.is_empty() || result.is_denied() {
        return None;
    }
    let identity = result
        .modified_payload
        .as_ref()
        .and_then(|payload| payload.as_any().downcast_ref::<IdentityPayload>());
    checks.iter().find_map(|check| {
        let progress: Vec<Progress> = check
            .resolvers
            .iter()
            .map(|(_, progress)| match progress.load(Ordering::Acquire) {
                COMPLETED => Progress::Completed,
                STARTED => Progress::Started,
                _ => Progress::NotRun,
            })
            .collect();
        let slot_filled = check
            .fills
            .map(|slot| identity.is_some_and(|identity| identity.fills(slot)));
        Some(match choice::fault(&progress, slot_filled)? {
            Fault::Resolver(at) => {
                let resolver = check
                    .resolvers
                    .get(at)
                    .map_or("", |(name, _)| name.as_str());
                let reason = match progress.get(at) {
                    Some(Progress::Started) => "did not complete",
                    _ => "did not run",
                };
                unkept(
                    VIOLATION_RESOLVER_UNAVAILABLE,
                    format!("resolver `{resolver}` of {} {reason}", check.branch),
                )
            },
            Fault::Slot => unkept(
                VIOLATION_SLOT_UNFILLED,
                format!(
                    "{} finished without filling `{}`, which its group declares",
                    check.branch,
                    check.fills.map_or("", IdentitySlot::as_str)
                ),
            ),
        })
    })
}

fn unkept(code: &'static str, reason: String) -> PluginViolation {
    tracing::warn!(
        code,
        reason = %reason,
        "a chosen first_applicable branch did not run as configured, so the request is denied",
    );
    PluginViolation::new(code, reason)
}

/// The refusal when more than one branch of an exclusive group holds. The
/// reason and note name the branches, which come from config, never a value
/// from the request.
fn ambiguous(
    index: usize,
    fills: Option<IdentitySlot>,
    held: &[(usize, &GroupBranch)],
    mut fields: Vec<(String, String)>,
    mut notes: Vec<DecisionNote>,
) -> Refusal {
    let labels: Vec<String> = held
        .iter()
        .map(|(position, branch)| format!("`{}`", branch_label(branch.id.as_deref(), *position)))
        .collect();
    let labels = labels.join(", ");
    fields.push(("branches".to_owned(), labels.clone()));
    notes.push(DecisionNote::new(
        "authentication.ambiguous_credential",
        fields,
    ));
    let target = fills.map_or_else(
        || format!("authentication entry {index}"),
        |slot| format!("`{}`", slot.as_str()),
    );
    Refusal {
        violation: Box::new(PluginViolation::new(
            VIOLATION_AMBIGUOUS_CREDENTIAL,
            format!(
                "the request carries more than one credential for {target}: branches {labels} all apply"
            ),
        )),
        notes,
    }
}

/// A branch as notes name it: its `id:`, or its position in the group.
fn branch_label(id: Option<&str>, position: usize) -> String {
    id.map_or_else(|| format!("[{position}]"), str::to_owned)
}

/// The refusal for a condition that could not be evaluated.
///
/// The reason names the key that failed and never a request value, but it
/// stays in the decision log and the engine's log rather than the violation,
/// which a host may return to the caller.
fn condition_refusal(
    notes: &mut Vec<DecisionNote>,
    index: usize,
    label: Option<&str>,
    error: &ConditionError,
) -> Refusal {
    tracing::warn!(
        entry = index,
        step = label.unwrap_or_default(),
        reason = %error,
        "an authentication condition could not be evaluated, so the request is denied with \
         auth.condition_error",
    );
    let mut fields = vec![
        ("entry".to_owned(), index.to_string()),
        ("reason".to_owned(), error.reason.clone()),
    ];
    if let Some(label) = label {
        fields.push(("step".to_owned(), label.to_owned()));
    }
    notes.push(DecisionNote::new("authentication.condition_error", fields));
    Refusal {
        violation: Box::new(PluginViolation::new(
            VIOLATION_CONDITION_ERROR,
            "an authentication condition could not be evaluated",
        )),
        notes: std::mem::take(notes),
    }
}

/// A chosen branch's resolver for one request, recording how far it got: it
/// completes when it returns a result that continues the pipeline without a
/// violation, with a payload the executor takes. One that is skipped, fails,
/// times out or returns a payload of another type does not.
struct Tracked {
    inner: Arc<dyn AnyHookHandler>,
    progress: Arc<AtomicU8>,
}

#[async_trait::async_trait]
impl AnyHookHandler for Tracked {
    async fn invoke(
        &self,
        payload: &dyn PluginPayload,
        extensions: &Extensions,
        ctx: &mut PluginContext,
    ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
        self.progress.store(STARTED, Ordering::Release);
        let result = self.inner.invoke(payload, extensions, ctx).await?;
        if result
            .downcast_ref::<ErasedResultFields>()
            .is_some_and(|fields| {
                fields.continue_processing
                    && fields.violation.is_none()
                    && crate::executor::replacement_fits(fields, payload)
            })
        {
            self.progress.store(COMPLETED, Ordering::Release);
        }
        Ok(result)
    }

    fn hook_type_name(&self) -> &'static str {
        self.inner.hook_type_name()
    }
}

/// `entry`, with its handler wrapped so its decline is final.
fn final_decline(entry: HookEntry) -> HookEntry {
    HookEntry {
        plugin_ref: entry.plugin_ref,
        handler: Arc::new(FinalDecline {
            inner: entry.handler,
        }),
    }
}

/// A group branch's resolver. A prefix decline ends the request with
/// `auth.unrecognized_credential` instead of leaving the credential for a
/// later resolver: a decline that fell through would let a resolver's prefix
/// check overrule the branch the policy chose, and could let a mistaken
/// decline downgrade a bad credential.
///
/// The executor only knows that some resolver declined, at the end of the
/// pipeline. So the resolver runs on a copy with earlier declines cleared,
/// and a decline on what it returns is its own.
struct FinalDecline {
    inner: Arc<dyn AnyHookHandler>,
}

#[async_trait::async_trait]
impl AnyHookHandler for FinalDecline {
    async fn invoke(
        &self,
        payload: &dyn PluginPayload,
        extensions: &Extensions,
        ctx: &mut PluginContext,
    ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
        let mut declined_before = Vec::new();
        let result = match payload
            .as_any()
            .downcast_ref::<IdentityPayload>()
            .filter(|identity| identity.credential_declined())
        {
            Some(identity) => {
                let mut cleared = identity.clone();
                declined_before = cleared.take_credential_declines();
                self.inner.invoke(&cleared, extensions, ctx).await?
            },
            None => self.inner.invoke(payload, extensions, ctx).await?,
        };
        let mut erased = match result.downcast::<ErasedResultFields>() {
            Ok(erased) => erased,
            // Not a result the executor reads either; it decides what to do.
            Err(other) => return Ok(other),
        };
        let returned = erased
            .modified_payload
            .as_mut()
            .and_then(|payload| payload.as_any_mut().downcast_mut::<IdentityPayload>());
        match returned {
            Some(identity) if identity.credential_declined() && erased.continue_processing => {
                erased.continue_processing = false;
                erased.modified_payload = None;
                erased.modified_extensions = None;
                erased.violation = Some(PluginViolation::new(
                    VIOLATION_UNRECOGNIZED_CREDENTIAL,
                    "the resolver the authentication policy chose did not recognize the \
                     credential",
                ));
            },
            // The earlier declines still count for the rest of the pipeline.
            Some(identity) => {
                for role in declined_before {
                    identity.mark_credential_declined(role);
                }
            },
            _ => {},
        }
        Ok(erased)
    }

    fn hook_type_name(&self) -> &'static str {
        self.inner.hook_type_name()
    }
}

/// `entry`, with its handler behind a [`SlotGuard`].
fn slot_guard(entry: HookEntry, fills: Option<BranchFills>) -> HookEntry {
    let resolver = entry.plugin_ref.name().to_owned();
    HookEntry {
        plugin_ref: entry.plugin_ref,
        handler: Arc::new(SlotGuard {
            inner: entry.handler,
            resolver,
            fills,
        }),
    }
}

/// The `fills:` check a resolver makes when it runs in a group branch.
#[derive(Clone)]
struct BranchFills {
    /// The slot the group declares.
    slot: IdentitySlot,
    /// The branch, as a denial names it.
    branch: String,
    /// The branch's first resolver checks the slot is still empty.
    opens: bool,
    /// The branch's last resolver checks the branch filled it.
    closes: bool,
}

/// A resolver in a list containing a group, checked by what it did to the
/// payload: it denies with `auth.slot_collision` when the resolver replaces a
/// slot an earlier resolver filled. In a branch of a group declaring
/// `fills:`, the branch's first resolver also denies `auth.slot_collision`
/// when the slot is already filled, since the branch could only replace it,
/// and the last denies `auth.slot_unfilled` when the branch left it empty.
struct SlotGuard {
    inner: Arc<dyn AnyHookHandler>,
    resolver: String,
    fills: Option<BranchFills>,
}

#[async_trait::async_trait]
impl AnyHookHandler for SlotGuard {
    async fn invoke(
        &self,
        payload: &dyn PluginPayload,
        extensions: &Extensions,
        ctx: &mut PluginContext,
    ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
        let Some(before) = payload.as_any().downcast_ref::<IdentityPayload>() else {
            return self.inner.invoke(payload, extensions, ctx).await;
        };
        if let Some(fills) = self.fills.as_ref().filter(|f| f.opens)
            && before.fills(fills.slot)
        {
            return Ok(slot_denial(
                VIOLATION_SLOT_COLLISION,
                format!(
                    "`{slot}` was already filled when {branch}, which declares `fills: {slot}`, \
                     ran",
                    slot = fills.slot.as_str(),
                    branch = fills.branch,
                ),
            ));
        }
        let result = self.inner.invoke(payload, extensions, ctx).await?;
        let erased = match result.downcast::<ErasedResultFields>() {
            Ok(erased) => erased,
            Err(other) => return Ok(other),
        };
        if !erased.continue_processing {
            return Ok(erased);
        }
        let fault = {
            let after = erased
                .modified_payload
                .as_ref()
                .and_then(|p| p.as_any().downcast_ref::<IdentityPayload>())
                .unwrap_or(before);
            if let Some(slot) = before.slots_replaced_by(after).first() {
                Some((
                    VIOLATION_SLOT_COLLISION,
                    format!(
                        "`{}` replaced the `{}` an earlier resolver filled",
                        self.resolver,
                        slot.as_str()
                    ),
                ))
            } else {
                self.fills
                    .as_ref()
                    .filter(|f| f.closes && !after.fills(f.slot))
                    .map(|f| {
                        (
                            VIOLATION_SLOT_UNFILLED,
                            format!(
                                "{} finished without filling `{}`, which its group declares",
                                f.branch,
                                f.slot.as_str()
                            ),
                        )
                    })
            }
        };
        match fault {
            Some((code, reason)) => Ok(slot_denial(code, reason)),
            None => Ok(erased),
        }
    }

    fn hook_type_name(&self) -> &'static str {
        self.inner.hook_type_name()
    }
}

/// A denial for a slot rule, logged since it is a configuration fault an
/// operator fixes rather than a credential a caller retries.
fn slot_denial(code: &'static str, reason: String) -> Box<dyn std::any::Any + Send + Sync> {
    tracing::warn!(
        code,
        reason = %reason,
        "an authentication list with a first_applicable group broke a slot rule, so the \
         request is denied",
    );
    Box::new(ErasedResultFields {
        continue_processing: false,
        modified_payload: None,
        modified_extensions: None,
        violation: Some(PluginViolation::new(code, reason)),
        published_session: None,
    })
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use base64::Engine as _;
    use praxis_policy_apl_core::authentication::{AuthenticationEntry, parse_authentication_entry};
    use praxis_policy_apl_core::step::{PdpCall, PdpDecision, PdpDialect, PdpError};

    use super::*;

    /// A condition that holds for [`request`].
    const HOLDS: &str = "http.method == 'GET'";
    /// A condition that does not hold for [`request`].
    const FAILS: &str = "http.method == 'POST'";
    /// A condition that cannot be evaluated: a method has no order.
    const ERRS: &str = "http.method > 1";

    fn condition(predicate: impl Into<serde_yaml::Value>) -> AuthenticationCondition {
        let yaml = serde_yaml::Value::Mapping(serde_yaml::Mapping::from_iter([
            ("when".into(), predicate.into()),
            ("do".into(), serde_yaml::Value::Sequence(vec!["a".into()])),
        ]));
        match parse_authentication_entry(&yaml, "authentication step [0]").unwrap() {
            AuthenticationEntry::When { condition, .. } => condition,
            other => panic!("not a when/do entry: {other:?}"),
        }
    }

    fn request_with(method: &str, path: &str, headers: &[(&str, &str)]) -> Extensions {
        Extensions {
            http: Some(Arc::new(HttpExtension {
                method: Some(method.to_owned()),
                path: Some(path.to_owned()),
                request_headers: headers
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect::<HashMap<_, _>>(),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    /// A GET to `/health` with no headers.
    fn request() -> Extensions {
        request_with("GET", "/health", &[])
    }

    /// A decision point whose condition is a bag key, which holds when the key
    /// is present, or `error`, `hang` or `panic`, which cannot be evaluated.
    struct FakeConditionPdp;

    #[async_trait::async_trait]
    impl PdpResolver for FakeConditionPdp {
        fn dialect(&self) -> PdpDialect {
            PdpDialect::Cel
        }

        async fn evaluate(
            &self,
            _call: &PdpCall,
            _bag: &AttributeBag,
        ) -> Result<PdpDecision, PdpError> {
            Err(PdpError::Dispatch("not a condition".to_owned()))
        }

        async fn evaluate_condition(
            &self,
            call: &PdpCall,
            bag: &AttributeBag,
            _structured: &StructuredInput,
        ) -> Result<bool, PdpError> {
            match call.args.as_str().unwrap() {
                "error" => Err(PdpError::Dispatch("no such key".to_owned())),
                "hang" => std::future::pending().await,
                "panic" => panic!("the decision point panicked"),
                key => Ok(bag.contains(key)),
            }
        }
    }

    fn cel(source: &str) -> serde_yaml::Mapping {
        serde_yaml::Mapping::from_iter([("cel".into(), source.into())])
    }

    fn select(plan: &AuthenticationPlan) -> Result<Selection, Refusal> {
        run(plan.select(&request(), &fake_pdp(), &NoOverrides))
    }

    /// The plans these tests build have no `config:` overrides.
    struct NoOverrides;

    #[async_trait::async_trait]
    impl BuildOverride for NoOverrides {
        async fn build(&self, _: &HookEntry, _: &serde_json::Value) -> Option<HookEntry> {
            None
        }
    }

    fn fake_pdp() -> Arc<dyn PdpResolver> {
        Arc::new(FakeConditionPdp)
    }

    /// Runs `future` the way a request runs, on a runtime whose clock jumps
    /// ahead whenever every task waits, so a decision point that hangs times
    /// out without the test waiting.
    fn run<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("a test runtime builds")
            .block_on(future)
    }

    /// Whether `predicate` holds for `extensions`, read the way `select` reads
    /// it.
    fn holds(
        predicate: impl Into<serde_yaml::Value>,
        extensions: &Extensions,
    ) -> Result<bool, ConditionError> {
        let pdps = fake_pdp();
        let input = ConditionInput::new(extensions, &pdps);
        run(input.holds(&condition(predicate)))
    }

    #[test]
    fn a_condition_reads_hyphenated_headers_and_the_parsed_authorization() {
        let ext = request_with(
            "POST",
            "/v1/chat",
            &[("Authorization", "Bearer   sk-oai-abc"), ("X-Api-Key", "k")],
        );
        for (predicate, expected) in [
            (
                "http.authorization.scheme == 'bearer' & http.authorization.credentials \
                 starts_with 'sk-oai-'",
                true,
            ),
            ("exists(http.request_headers['x-api-key'])", true),
            ("exists(http.request_headers['x-other'])", false),
        ] {
            assert_eq!(holds(predicate, &ext), Ok(expected), "{predicate}");
        }
    }

    #[test]
    fn the_claimed_jwt_issuer_is_shared_by_authentication_conditions() {
        let encode = |payload: &str| {
            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
            format!("header.{encoded}.signature")
        };
        let jwt = encode(r#"{"iss":"https://issuer.example"}"#);
        let empty_issuer = encode(r#"{"iss":""}"#);
        for (authorization, matches) in [
            (format!("bEaReR   {jwt}"), true),
            (format!("DPoP {jwt}"), true),
            (format!("dpop {empty_issuer}"), false),
            (format!("Basic {jwt}"), false),
            (jwt.clone(), false),
            (format!("Bearer {empty_issuer}"), false),
            ("Bearer opaque".to_owned(), false),
        ] {
            let ext = request_with("GET", "/", &[("Authorization", &authorization)]);
            assert_eq!(
                holds(
                    "http.authorization.unverified_jwt_issuer == 'https://issuer.example'",
                    &ext
                ),
                Ok(matches)
            );
            assert_eq!(
                holds(cel("http.authorization.unverified_jwt_issuer"), &ext),
                Ok(matches),
                "the decision point receives the same attribute"
            );

            let mut bag = AttributeBag::new();
            extract_request_attributes(ext.http.as_deref().unwrap(), &mut bag);
            assert!(
                !bag.contains("http.authorization.unverified_jwt_issuer"),
                "the shared HTTP extractor leaves this claim out of authorization input"
            );
        }
    }

    /// A bare key as the scheme would put a credential under a key the
    /// credential gates do not cover.
    #[test]
    fn a_bare_authorization_value_is_credentials_with_no_scheme() {
        let ext = request_with("GET", "/", &[("Authorization", "sk-oai-abc")]);
        let mut bag = AttributeBag::new();
        extract_request_attributes(ext.http.as_deref().unwrap(), &mut bag);
        assert!(
            !bag.contains("http.authorization.scheme"),
            "a value with no space writes no scheme"
        );
        assert!(
            matches!(
                bag.get("http.authorization.credentials"),
                Some(praxis_policy_apl_core::AttributeValue::String(value)) if value == "sk-oai-abc"
            ),
            "the whole value is the credentials"
        );
    }

    #[test]
    fn a_header_attribute_folds_only_ascii_case() {
        let ext = request_with("GET", "/", &[("x-api-\u{212A}ey", "look-alike")]);
        let mut bag = AttributeBag::new();
        extract_request_attributes(ext.http.as_deref().unwrap(), &mut bag);

        assert_eq!(bag.get_string("http.request_headers.x-api-key"), None);
    }

    #[test]
    fn a_header_under_two_spellings_is_an_error_only_when_read() {
        let ext = request_with(
            "GET",
            "/",
            &[("Authorization", "Bearer a"), ("authorization", "Bearer b")],
        );
        for predicate in [
            "http.authorization.scheme == 'bearer'",
            "exists(http.authorization.credentials)",
            "exists(http.authorization.unverified_jwt_issuer)",
            "exists(http.request_headers['authorization'])",
        ] {
            let err = holds(predicate, &ext).expect_err(predicate);
            assert!(err.reason.contains("`authorization`"), "{err}");
        }
        assert_eq!(
            holds(HOLDS, &ext),
            Ok(true),
            "a condition that does not read the ambiguous header still holds"
        );

        for predicate in [
            "http.request_headers['x-tenant'] == 'a'",
            "!(http.request_headers['x-tenant'] == 'a')",
            "http.method == 'GET' & !(http.request_headers['x-tenant'] == 'a')",
            "http.request_headers['x-key'] == 'k' | http.request_headers['x-tenant'] == 'a'",
            "http.request_headers['x-tenant'] == 'a' | http.request_headers['x-key'] == 'k'",
        ] {
            // A resolver refuses a header under two spellings, also when both
            // values are equal, so a condition does too.
            for second in ["a", "b"] {
                let tenants = [("X-Tenant", "a"), ("x-tenant", second)];
                let with_key = [("x-key", "k"), tenants[0], tenants[1]];
                for headers in [&tenants[..], &with_key[..]] {
                    let ext = request_with("GET", "/", headers);
                    let err = holds(predicate, &ext).expect_err(predicate);
                    assert!(err.reason.contains("`x-tenant`"), "{err}");
                }
            }
        }
    }

    #[test]
    fn an_error_operand_is_not_settled_by_a_definite_one() {
        for predicate in [
            "http.method > 1 & http.path == '/admin'",
            "http.path == '/admin' & http.method > 1",
            "http.method > 1 | http.path == '/health'",
            "http.path == '/health' | http.method > 1",
            "!(http.method > 1)",
        ] {
            assert!(holds(predicate, &request()).is_err(), "{predicate}");
        }
    }

    #[test]
    fn a_request_without_an_http_slot_reads_nothing() {
        assert_eq!(
            holds(
                "exists(http.request_headers['x-api-key'])",
                &Extensions::default()
            ),
            Ok(false),
            "a header read without an HTTP slot finds nothing"
        );
    }

    #[test]
    fn a_group_with_no_branch_that_holds_is_denied_even_beside_an_unconditional_entry() {
        let mut plan = AuthenticationPlan::default();
        plan.push_always(Vec::new());
        plan.push_group(
            Some(IdentitySlot::Subject),
            false,
            vec![PlanBranch::new(
                None,
                Some(condition(FAILS)),
                Ok(Vec::new()),
            )],
        );
        plan.push_always(Vec::new());
        let Err(refusal) = select(&plan) else {
            panic!("the group promised a branch, so the request is denied");
        };
        assert_eq!(
            refusal.violation.code, VIOLATION_UNRECOGNIZED_CREDENTIAL,
            "a group with no branch that holds is an unrecognized credential"
        );
        assert!(
            refusal.violation.reason.contains("nothing fills `subject`"),
            "{}",
            refusal.violation.reason
        );
        let note = &refusal.notes[0];
        assert_eq!(
            note.code(),
            "authentication.no_branch_matched",
            "the note says no branch matched"
        );
        assert_eq!(
            note.fields()["entry"],
            "1",
            "the note names the group's entry index"
        );
    }

    #[test]
    fn a_list_of_only_false_when_steps_is_denied() {
        let mut plan = AuthenticationPlan::default();
        plan.push_when(None, condition(FAILS), Ok(Vec::new()));
        plan.push_when(None, condition(FAILS), Ok(Vec::new()));
        let Err(refusal) = select(&plan) else {
            panic!("no entry applies, so the request is denied");
        };
        assert_eq!(
            refusal.violation.code, VIOLATION_UNRECOGNIZED_CREDENTIAL,
            "a list where no entry runs is an unrecognized credential"
        );

        plan.push_always(Vec::new());
        assert!(
            select(&plan).is_ok(),
            "a false `when:` is a skip when another entry runs"
        );
    }

    #[test]
    fn a_matching_when_step_that_cannot_run_is_denied() {
        let unbuilt = || Err("resolver `keyed` has no `identity.resolve` handler".to_owned());
        let mut plan = AuthenticationPlan::default();
        plan.push_when(Some("keyed".to_owned()), condition(HOLDS), unbuilt());
        plan.push_always(Vec::new());
        let Err(refusal) = select(&plan) else {
            panic!("the matching step cannot run, so the request is denied");
        };
        assert_eq!(
            refusal.violation.code, VIOLATION_RESOLVER_UNAVAILABLE,
            "a matching step that cannot run is a configuration fault"
        );
        assert!(
            refusal.violation.reason.contains(
                "`when:` step `keyed` at authentication entry 0 cannot run: resolver `keyed`"
            ),
            "{}",
            refusal.violation.reason
        );

        let mut plan = AuthenticationPlan::default();
        plan.push_when(Some("keyed".to_owned()), condition(FAILS), unbuilt());
        plan.push_always(Vec::new());
        assert!(
            select(&plan).is_ok(),
            "a step that does not match is skipped, whether or not it could run"
        );
    }

    #[test]
    fn the_first_branch_that_holds_is_chosen_and_later_ones_are_not_evaluated() {
        let mut plan = AuthenticationPlan::default();
        plan.push_group(
            None,
            false,
            vec![
                PlanBranch::new(
                    Some("first".to_owned()),
                    Some(condition(FAILS)),
                    Ok(Vec::new()),
                ),
                PlanBranch::new(
                    Some("second".to_owned()),
                    Some(condition(HOLDS)),
                    Ok(Vec::new()),
                ),
                // Would be an error if it were evaluated.
                PlanBranch::new(None, Some(condition(ERRS)), Ok(Vec::new())),
            ],
        );
        let Ok(selection) = select(&plan) else {
            panic!("the second branch holds");
        };
        let note = &selection.notes[0];
        assert_eq!(
            note.code(),
            "authentication.branch_selected",
            "the note records the chosen branch"
        );
        assert_eq!(
            note.fields()["branch"],
            "second",
            "the first holding branch is chosen, not the first branch"
        );
    }

    /// An exclusive `fills: subject` group whose branches have `conditions`,
    /// with an unconditional `fallback` branch last when asked for.
    fn exclusive(conditions: &[(&str, &str)], fallback: bool) -> AuthenticationPlan {
        let mut branches: Vec<PlanBranch> = conditions
            .iter()
            .map(|(id, predicate)| {
                PlanBranch::new(
                    Some((*id).to_owned()),
                    Some(condition(*predicate)),
                    Ok(Vec::new()),
                )
            })
            .collect();
        if fallback {
            branches.push(PlanBranch::new(
                Some("fallback".to_owned()),
                None,
                Ok(Vec::new()),
            ));
        }
        let mut plan = AuthenticationPlan::guarding_slots();
        plan.push_group(Some(IdentitySlot::Subject), true, branches);
        plan
    }

    fn chosen(plan: &AuthenticationPlan) -> String {
        let Ok(selection) = select(plan) else {
            panic!("a branch is chosen");
        };
        let note = &selection.notes[0];
        assert_eq!(
            note.code(),
            "authentication.branch_selected",
            "the first note records the chosen branch"
        );
        note.fields()["branch"].clone()
    }

    #[test]
    fn an_exclusive_group_refuses_a_request_on_which_two_branches_hold() {
        let plan = exclusive(&[("key", HOLDS), ("other", FAILS), ("jwt", HOLDS)], true);
        let Err(refusal) = select(&plan) else {
            panic!("two credentials for one slot");
        };
        assert_eq!(
            refusal.violation.code, VIOLATION_AMBIGUOUS_CREDENTIAL,
            "two holding branches are an ambiguous credential"
        );
        assert_eq!(
            refusal.violation.reason,
            "the request carries more than one credential for `subject`: branches `key`, `jwt` \
             all apply",
            "the reason names the slot and every holding branch"
        );
        let note = &refusal.notes[0];
        assert_eq!(
            note.code(),
            "authentication.ambiguous_credential",
            "the note records the ambiguity"
        );
        assert_eq!(
            note.fields()["fills"],
            "subject",
            "the note names the contested slot"
        );
        assert_eq!(
            note.fields()["branches"],
            "`key`, `jwt`",
            "the note lists only the holding branches, in order"
        );
    }

    #[test]
    fn an_exclusive_group_runs_its_one_holding_branch_or_its_fallback() {
        assert_eq!(
            chosen(&exclusive(&[("key", FAILS), ("jwt", HOLDS)], true)),
            "jwt",
            "the one holding branch runs ahead of the fallback"
        );
        assert_eq!(
            chosen(&exclusive(&[("key", FAILS), ("jwt", FAILS)], true)),
            "fallback",
            "the fallback runs when no conditional branch holds"
        );

        let Err(refusal) = select(&exclusive(&[("key", FAILS), ("jwt", FAILS)], false)) else {
            panic!("no branch holds and there is no fallback");
        };
        assert_eq!(
            refusal.violation.code, VIOLATION_UNRECOGNIZED_CREDENTIAL,
            "no holding branch and no fallback is a refusal"
        );
    }

    #[test]
    fn an_exclusive_group_evaluates_every_condition() {
        let Err(refusal) = select(&exclusive(&[("key", HOLDS), ("jwt", ERRS)], true)) else {
            panic!("every condition is evaluated");
        };
        assert_eq!(
            refusal.violation.code, VIOLATION_CONDITION_ERROR,
            "the condition after the holding branch is still evaluated, and it errs: \
             without `exclusive` the group would choose `key` and never reach it"
        );
    }

    #[test]
    fn a_condition_error_denies_even_when_an_unconditional_entry_follows() {
        for plan in [
            {
                let mut plan = AuthenticationPlan::default();
                plan.push_when(Some("probe".to_owned()), condition(ERRS), Ok(Vec::new()));
                plan.push_always(Vec::new());
                plan
            },
            {
                let mut plan = AuthenticationPlan::default();
                plan.push_group(
                    None,
                    false,
                    vec![
                        PlanBranch::new(None, Some(condition(ERRS)), Ok(Vec::new())),
                        PlanBranch::new(None, None, Ok(Vec::new())),
                    ],
                );
                plan
            },
        ] {
            let Err(refusal) = select(&plan) else {
                panic!("an error denies rather than moving on");
            };
            assert_eq!(
                refusal.violation.code, VIOLATION_CONDITION_ERROR,
                "a condition that errs denies with a condition error"
            );
            assert!(
                !refusal.violation.reason.contains("http.method"),
                "the reason stays out of the violation"
            );
            let note = refusal.notes.last().unwrap();
            assert_eq!(
                note.code(),
                "authentication.condition_error",
                "the last note records the condition error"
            );
            assert!(
                note.fields()["reason"].contains("http.method"),
                "the note carries the reason, got {:?}",
                note.fields()["reason"]
            );
        }
    }

    #[test]
    fn a_decision_point_condition_chooses_a_branch() {
        let mut plan = AuthenticationPlan::default();
        plan.push_group(
            None,
            false,
            vec![
                PlanBranch::new(None, Some(condition(cel("http.host"))), Ok(Vec::new())),
                PlanBranch::new(None, Some(condition(cel("http.method"))), Ok(Vec::new())),
            ],
        );
        let Ok(selection) = select(&plan) else {
            panic!("the second branch holds");
        };
        assert_eq!(
            selection.notes[0].fields()["branch"],
            "[1]",
            "the branch whose decision point condition holds is chosen"
        );
    }

    #[test]
    fn a_decision_point_condition_error_denies_rather_than_being_skipped() {
        let mut plan = AuthenticationPlan::default();
        plan.push_when(None, condition(cel("error")), Ok(Vec::new()));
        plan.push_always(Vec::new());

        let Err(refusal) = select(&plan) else {
            panic!("an error denies rather than moving on");
        };
        assert_eq!(
            refusal.violation.code, VIOLATION_CONDITION_ERROR,
            "a decision point error denies with a condition error"
        );
        let note = refusal.notes.last().unwrap();
        assert_eq!(
            note.fields()["reason"],
            "the `cel` decision point could not evaluate the condition",
            "the note names the decision point, not its error, which can quote the request"
        );
    }

    /// The check reads the branch's own resolver, not the decision log: a
    /// `config:` override keeps its base's name, so another entry's step could
    /// stand in for it.
    #[test]
    fn a_branch_is_kept_only_when_its_own_resolver_completed() {
        let check = |progress| BranchCheck {
            branch: "branch `keyed`".to_owned(),
            fills: None,
            resolvers: vec![("key".to_owned(), Arc::new(AtomicU8::new(progress)))],
        };
        let mut log = crate::decision::DecisionLog::new();
        log.record(
            "key",
            crate::plugin::PluginMode::Sequential,
            crate::decision::PluginAction::Allowed,
        );
        let result = PipelineResult::allowed_with(
            Box::new(IdentityPayload::new(
                "t",
                crate::identity::payload::TokenSource::default(),
            )),
            Extensions::default(),
            crate::context::PluginContextTable::default(),
        )
        .with_decision_log(log);

        for (progress, reason) in [(NOT_RUN, "did not run"), (STARTED, "did not complete")] {
            let violation = unkept_branch(&[check(progress)], &result)
                .expect("a step of the same name does not keep the branch");
            assert_eq!(
                violation.code, VIOLATION_RESOLVER_UNAVAILABLE,
                "{reason}: the branch is unavailable"
            );
            assert!(
                violation.reason.contains(reason),
                "the reason says the resolver {reason}, got {}",
                violation.reason
            );
        }
        assert!(
            unkept_branch(&[check(COMPLETED)], &result).is_none(),
            "a completed resolver keeps the branch"
        );
    }

    /// Under some modes and `on_error:` settings the executor carries on past a
    /// resolver that refused or failed.
    #[test]
    fn a_resolver_completes_only_by_accepting() {
        struct Answers(fn() -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>>);

        #[async_trait::async_trait]
        impl AnyHookHandler for Answers {
            async fn invoke(
                &self,
                _payload: &dyn PluginPayload,
                _extensions: &Extensions,
                _ctx: &mut PluginContext,
            ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
                (self.0)()
            }

            fn hook_type_name(&self) -> &'static str {
                "identity"
            }
        }

        fn fields(
            continue_processing: bool,
            refuses: bool,
        ) -> Box<dyn std::any::Any + Send + Sync> {
            Box::new(ErasedResultFields {
                continue_processing,
                modified_payload: None,
                modified_extensions: None,
                violation: refuses.then(|| PluginViolation::new("auth.key_unknown", "refused")),
                published_session: None,
            })
        }

        let answers: [(Answers, u8); 5] = [
            (Answers(|| Ok(fields(true, false))), COMPLETED),
            (Answers(|| Ok(fields(true, true))), STARTED),
            (Answers(|| Ok(fields(false, true))), STARTED),
            (Answers(|| Ok(Box::new("not a result"))), STARTED),
            (
                Answers(|| {
                    Err(Box::new(PluginError::Config {
                        message: "failed".to_owned(),
                    }))
                }),
                STARTED,
            ),
        ];
        for (at, (inner, expected)) in answers.into_iter().enumerate() {
            let progress = Arc::new(AtomicU8::new(NOT_RUN));
            let tracked = Tracked {
                inner: Arc::new(inner),
                progress: Arc::clone(&progress),
            };
            let payload =
                IdentityPayload::new("t", crate::identity::payload::TokenSource::default());
            let _answer = run(tracked.invoke(
                &payload,
                &Extensions::default(),
                &mut PluginContext::default(),
            ));
            assert_eq!(progress.load(Ordering::Acquire), expected, "answer {at}");
        }
    }

    /// No resolver runs: the condition is decided before the pipeline, so
    /// neither may stall or unwind the request.
    #[test]
    fn a_decision_point_that_hangs_or_panics_is_a_condition_error() {
        for source in ["hang", "panic"] {
            let mut plan = AuthenticationPlan::default();
            plan.push_when(None, condition(cel(source)), Ok(Vec::new()));
            plan.push_always(Vec::new());

            let Err(refusal) = select(&plan) else {
                panic!("{source}: the condition denies rather than moving on");
            };
            assert_eq!(
                refusal.violation.code, VIOLATION_CONDITION_ERROR,
                "{source}"
            );
            let note = refusal.notes.last().expect("a condition error note");
            assert_eq!(
                note.fields()["reason"],
                "the `cel` decision point could not evaluate the condition",
                "{source}: the note names the decision point"
            );
        }
    }

    /// Which headers the condition reads is not known, so it cannot be checked
    /// against the ambiguous one alone.
    #[test]
    fn any_header_under_two_spellings_is_an_error_for_a_decision_point_condition() {
        let ambiguous = request_with("GET", "/", &[("X-Tag", "a"), ("x-tag", "b"), ("x", "c")]);
        let err = holds(cel("http.method"), &ambiguous).expect_err("ambiguous header");
        assert!(err.reason.contains("more than one spelling"), "{err}");
        assert!(
            !err.reason.contains("x-tag"),
            "the client chose the name: {err}"
        );

        let distinct = request_with("GET", "/", &[("X-Tag", "a"), ("x", "c")]);
        assert_eq!(
            holds(cel("http.method"), &distinct),
            Ok(true),
            "headers with distinct names are not ambiguous"
        );
        assert_eq!(
            holds(cel("http.method"), &Extensions::default()),
            Ok(false),
            "a request without an HTTP slot is not ambiguous"
        );
    }
}
