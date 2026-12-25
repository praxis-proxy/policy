// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `OpaResolver` — the `PdpResolver` implementation over regorus.
//
// # Build once, evaluate many
//
// `from_config` prepares a base `regorus::Engine` at factory-build time: it
// parses every global Rego module and loads every `data` document a single
// time. Because regorus (with the `arc` feature) reference-counts its compiled
// policy and data behind atomic `Arc`, cloning the base engine is cheap and
// shares that compiled state. Every `evaluate` call therefore clones the base,
// sets the request `input`, and evaluates — no lock on the hot path, no
// re-parse. (All regorus `set_input`/`eval_*` methods take `&mut self`, so a
// per-request clone is what makes concurrent evaluation possible at all.)
//
// Clone-per-request is input-isolated by regorus contract, not by luck.
// `Interpreter::clone` resets the rule-value and builtin memo maps to empty, and
// `Engine::eval_rule` calls `clean_internal_evaluation_state()` before every
// evaluation, clearing those maps plus `data` and the scope stack. A regorus
// change to either would break input isolation, so `concurrent_evaluation_is_correct`
// and `sequential_reuse_does_not_leak_prior_input` pin the observable behavior.
//
// Inline `opa: { module: "..." }` steps get their own bounded cache of
// prepared engines (base + that module), so a distinct inline module is parsed
// at most once. The cache follows the workspace "cap + reject + log, never
// evict" convention.
//
// # Inline-module trust boundary
//
// A route-step inline module and the operator's global modules are both
// operator-authored config, but they can be edited by different parties (a
// central security team owns `global.pdp`; an app team may own a route). To
// keep an inline module from silently overriding operator policy, an inline
// module whose Rego package collides with a global-module package is rejected
// fail-closed (always deny) rather than merged. Inline modules may therefore
// *add* new packages but cannot redefine or extend a global package's rules.
// (Global modules still merge with each other per Rego package semantics —
// they share one trust level.)
//
// # Decision contract
//
// The configured query must resolve to a boolean, a decision object, or a
// set/array (see `crate::pdps::opa::decision`). Fail-closed by default: an evaluation
// error routes through `on_error` (default `Deny`); a Rego parse error, an
// inline/global package collision, and a cache-full rejection always deny
// regardless of `on_error` (a compile-time or resource condition must never
// fail open). So do an evaluation past its time budget
// (`pdp.evaluation_budget_exceeded`) and a step refused because every
// evaluation slot is in use (`pdp.evaluation_capacity_exceeded`).

use std::collections::{HashMap, HashSet};
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::sync::{Arc, Once, OnceLock, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use regorus::Engine;
use regorus::utils::limits::{ExecutionTimerConfig, TimeSource, set_time_source};

use praxis_policy_apl_core::attributes::AttributeBag;
use praxis_policy_apl_core::evaluator::Decision;
use praxis_policy_apl_core::route::StructuredInput;
use praxis_policy_apl_core::step::{PdpCall, PdpDecision, PdpDialect, PdpError, PdpResolver};

use crate::pdps::limits::{EvaluationSlots, read_positive, read_positive_usize};
use crate::pdps::opa::decision::{Mapped, map_query_result};
use crate::pdps::opa::error::BuildError;
use crate::pdps::opa::input::build_rego_input;
use crate::pdps::opa::metadata::MetadataDependencies;
use crate::pdps::stack;

/// What to do when a query errors at runtime or yields a value that carries no
/// decision (a non-bool/object/set result, or a missing decision field). A
/// `false`/deny result and an undefined result are NOT governed by this — they
/// are legitimate denials, always honored. Parse/compile errors, inline/global
/// package collisions, and cache-full rejections are never governed by this
/// either: they always deny (an author bug, a trust-boundary violation, or a
/// resource limit must never flip to allow). Mirrors the `cel` module's `OnError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnError {
    /// Fail-closed: a degenerate runtime outcome denies. The APL default.
    #[default]
    Deny,
    /// Fail-open: a degenerate runtime outcome allows through. For advisory
    /// checks layered behind a hard PDP; the resolver logs at `error!` on this
    /// path so it is never silent.
    Allow,
}

/// Default upper bound on the inline-module cache. Inline modules are
/// author-supplied in route YAML, so the cache fills with the policy's static
/// set of distinct inline modules. 1024 is generous for any realistic policy
/// and small enough that a templating bug trips the cap before it balloons
/// memory. Mirrors the `cel` module's cache cap.
pub const DEFAULT_MAX_CACHE_ENTRIES: usize = 1024;

/// Default wall-clock budget for one evaluation, in milliseconds. Rego that
/// joins or iterates over client-supplied arrays stops here, well inside the
/// engine's 30 second PDP timeout. An authorization decision normally takes
/// microseconds, and the budget also bounds how long one caller can hold an
/// evaluation slot every caller shares.
pub const DEFAULT_MAX_EVALUATION_MS: u64 = 250;

/// Interpreter work units between clock reads.
const CLOCK_CHECK_INTERVAL: NonZeroU32 = match NonZeroU32::new(16) {
    Some(interval) => interval,
    None => NonZeroU32::MIN,
};

/// Virtual filename regorus uses for the query's inline module. Distinct from
/// the `global-<n>.rego` names global modules load under, so an inline module
/// adds to the engine rather than replacing a global one.
pub(in crate::pdps::opa) const INLINE_MODULE_NAME: &str = "__inline__.rego";

#[derive(Debug)]
/// Evaluates Rego against the attribute bag, reusing a prepared base engine.
pub struct OpaResolver {
    dialect: PdpDialect,
    on_error: OnError,
    /// The object field (or, for a set/array result, ignored) that carries the
    /// allow/deny boolean when the query resolves to an object. Default
    /// `"allow"`.
    decision_field: String,
    /// The base engine, prepared once with all global modules + data. Cloned
    /// per request (cheap — compiled policy/data is `Arc`-shared).
    base_engine: Engine,
    /// Decoded Rego package components declared by the global modules,
    /// captured at build. Inline modules may not share their subtrees.
    global_packages: HashSet<Vec<String>>,
    /// Policy source names that may safely appear in evaluation diagnostics.
    policy_sources: Arc<HashSet<String>>,
    /// Cache of prepared engines for inline modules, keyed by module source.
    /// `RwLock` so the steady-state read path is uncontended once a route's
    /// inline module has been prepared.
    inline_cache: RwLock<HashMap<String, Engine>>,
    /// Upper bound on `inline_cache`. New entries past this are rejected (never
    /// evicted), per the workspace cache convention.
    max_cache_entries: usize,
    /// Per-rule metadata dependencies across configured global modules.
    metadata_dependencies: MetadataDependencies,
    /// Evaluations in progress, bounded so slow policy cannot fill the shared
    /// blocking pool.
    evaluation_slots: EvaluationSlots,
    /// Wall-clock budget applied to every evaluation.
    execution_timer: ExecutionTimerConfig,
}

impl OpaResolver {
    /// Build a resolver from a unified-config block. Shape:
    ///
    /// ```yaml
    /// kind: opa                 # matched by the factory, not read here
    /// on_error: deny            # optional; deny | allow, default deny
    /// decision_field: allow     # optional; object field holding the bool, default "allow"
    /// modules:                  # optional; inline Rego module texts
    ///   - |
    ///     package authz
    ///     default allow := false
    ///     allow if input.subject.id == "alice"
    /// module_files:             # optional; paths to Rego module files
    ///   - policies/authz.rego
    /// data:                     # optional; inline data merged into the `data` root
    ///   roles:
    ///     alice: [reader]
    /// data_files:               # optional; paths to JSON/YAML data files
    ///   - data/roles.json
    /// max_cache_entries: 1024   # optional; cap on distinct inline modules,
    ///                           # default 1024. 0 disables inline modules (a
    ///                           # step carrying one denies); global-module
    ///                           # steps are unaffected.
    /// max_evaluation_ms: 250    # optional; wall-clock budget per evaluation
    /// max_concurrent_evaluations: 64  # optional; evaluations in progress at once
    /// ```
    ///
    /// Global modules and data are parsed/loaded here, once. A Rego parse error
    /// or a data merge conflict surfaces as a `BuildError` at load time.
    /// # Errors
    ///
    /// Returns `BuildError` when the block is not a mapping, carries an unknown
    /// key, names a module or data file that cannot be read, holds Rego that does
    /// not parse, or supplies data that conflicts on merge. Every one of these is
    /// rejected at load time rather than at the first request, so a broken policy
    /// cannot present as a runtime deny.
    pub fn from_config(value: &serde_yaml::Value) -> Result<Self, BuildError> {
        let map = value
            .as_mapping()
            .ok_or_else(|| BuildError::ConfigShape("OPA PDP config must be a mapping".into()))?;

        // Reject unknown keys so a typo fails loud at load rather than being
        // silently dropped. `kind` is consumed by the factory but present here.
        const KNOWN_KEYS: &[&str] = &[
            "kind",
            "on_error",
            "decision_field",
            "modules",
            "module_files",
            "data",
            "data_files",
            "max_cache_entries",
            "max_evaluation_ms",
            "max_concurrent_evaluations",
        ];
        for (key, _) in map {
            let Some(name) = key.as_str() else {
                return Err(BuildError::ConfigShape(
                    "OPA PDP config keys must be strings".into(),
                ));
            };
            if !KNOWN_KEYS.contains(&name) {
                return Err(BuildError::ConfigShape(format!(
                    "unknown OPA PDP config key `{name}`; expected one of {KNOWN_KEYS:?}"
                )));
            }
        }

        let on_error = match read_string(map, "on_error")?.as_deref() {
            None | Some("deny") => OnError::Deny,
            Some("allow") => OnError::Allow,
            Some(other) => {
                return Err(BuildError::ConfigShape(format!(
                    "`on_error` must be `deny` or `allow`, got `{other}`"
                )));
            },
        };

        let decision_field = read_string(map, "decision_field")?.unwrap_or_else(|| "allow".into());

        let mut engine = Engine::new();
        register_bounded_ranges(&mut engine).map_err(|e| BuildError::ModuleParse {
            name: "numbers.range".to_owned(),
            cause: e.to_string(),
        })?;
        let mut policy_sources = HashSet::from([INLINE_MODULE_NAME.to_owned()]);

        // 1. Global modules — inline texts first, then files. Each gets a
        //    unique virtual name so same-package modules merge (Rego
        //    semantics) rather than one overwriting another by filename.
        for (module_index, text) in read_string_seq(map, "modules")?.into_iter().enumerate() {
            let name = format!("global-{module_index}.rego");
            engine
                .add_policy(name.clone(), text)
                .map_err(|e| BuildError::ModuleParse {
                    name: name.clone(),
                    cause: e.to_string(),
                })?;
            policy_sources.insert(name);
        }
        for path in read_string_seq(map, "module_files")? {
            let text = std::fs::read_to_string(&path).map_err(|source| BuildError::ModuleFile {
                path: path.clone(),
                source,
            })?;
            engine
                .add_policy(path.clone(), text)
                .map_err(|e| BuildError::ModuleParse {
                    name: path.clone(),
                    cause: e.to_string(),
                })?;
            policy_sources.insert(path);
        }
        // `add_policy` returns a lossy dot-joined string, so compare decoded
        // components when enforcing the inline/global package boundary.
        let global_packages = engine
            .get_policy_package_components()
            .map_err(|e| BuildError::ModuleParse {
                name: "global modules".to_owned(),
                cause: e.to_string(),
            })?
            .into_iter()
            .map(|package| package.components)
            .collect();

        // 2. Data documents — inline mapping first, then files. Both are
        //    normalized to JSON (serde_yaml parses JSON too, so a `.json` or
        //    `.yaml` data file both work) and merged into the `data` root.
        if let Some(data) = map.get(serde_yaml::Value::String("data".into()))
            && !data.is_null()
        {
            merge_data(&mut engine, "data", data)?;
        }
        for path in read_string_seq(map, "data_files")? {
            let text = std::fs::read_to_string(&path).map_err(|source| BuildError::DataFile {
                path: path.clone(),
                source,
            })?;
            let parsed: serde_yaml::Value =
                serde_yaml::from_str(&text).map_err(|e| BuildError::DataParse {
                    name: path.clone(),
                    cause: e.to_string(),
                })?;
            merge_data(&mut engine, &path, &parsed)?;
        }

        let metadata_dependencies = MetadataDependencies::from_engine(&mut engine);
        let max_evaluation_ms = read_positive(map, "max_evaluation_ms")
            .map_err(BuildError::ConfigShape)?
            .map_or(DEFAULT_MAX_EVALUATION_MS, NonZeroU64::get);
        let evaluation_slots = read_positive_usize(map, "max_concurrent_evaluations")
            .map_err(BuildError::ConfigShape)?
            .map_or_else(EvaluationSlots::default, EvaluationSlots::new);
        install_clock();

        Ok(Self {
            dialect: PdpDialect::Opa,
            on_error,
            decision_field,
            base_engine: engine,
            global_packages,
            policy_sources: Arc::new(policy_sources),
            inline_cache: RwLock::new(HashMap::new()),
            max_cache_entries: read_usize(map, "max_cache_entries")?
                .unwrap_or(DEFAULT_MAX_CACHE_ENTRIES),
            metadata_dependencies,
            evaluation_slots,
            execution_timer: execution_timer(max_evaluation_ms),
        })
    }

    /// Cap the evaluations in progress at once (default 64). Equivalent to the
    /// `max_concurrent_evaluations` config key. Past it, a step denies with
    /// `pdp.evaluation_capacity_exceeded`, whatever `on_error` says. An
    /// evaluation counts until it returns, even after its caller gave up.
    pub fn with_max_concurrent_evaluations(mut self, limit: NonZeroUsize) -> Self {
        self.evaluation_slots = EvaluationSlots::new(limit);
        self
    }

    /// Set the wall-clock budget of one evaluation in milliseconds (default
    /// [`DEFAULT_MAX_EVALUATION_MS`]). Equivalent to the `max_evaluation_ms`
    /// config key. Past it, a step denies with `pdp.evaluation_budget_exceeded`,
    /// whatever `on_error` says.
    pub fn with_max_evaluation_ms(mut self, limit: NonZeroU64) -> Self {
        self.execution_timer = execution_timer(limit.get());
        self
    }

    /// Override the resolver's dialect. Lets an operator register an OPA engine
    /// under a custom name so two OPA resolvers can coexist on one router.
    pub fn with_dialect(mut self, dialect: PdpDialect) -> Self {
        self.dialect = dialect;
        self
    }

    /// Override the inline-module cache cap (default
    /// [`DEFAULT_MAX_CACHE_ENTRIES`]). Equivalent to the `max_cache_entries`
    /// config key, for hosts constructing a resolver in Rust.
    pub fn with_max_cache_entries(mut self, max_cache_entries: usize) -> Self {
        self.max_cache_entries = max_cache_entries;
        self
    }

    /// Get an engine ready to evaluate this step: the base engine when the step
    /// carries no inline module, or a cached base+module engine otherwise. The
    /// returned engine is a fresh clone the caller mutates (set input, eval)
    /// without touching the shared base or cache. Cloning is cheap — regorus
    /// (`arc`) `Arc`-shares the compiled policy and data.
    fn engine_for(&self, module: Option<&str>) -> Result<Engine, EngineError> {
        let Some(src) = module else {
            return Ok(self.base_engine.clone());
        };

        // Fast path: this inline module was already prepared.
        if let Some(engine) = self
            .inline_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(src)
        {
            return Ok(engine.clone());
        }

        // Prepare base + inline module. A parse failure here is a compile error
        // (always denies), not a runtime condition.
        //
        // A cold-start race can have two threads prepare the same module at
        // once. The second insert overwrites an equivalent engine, so the only
        // cost is a duplicated compile on first hit. That is deliberate:
        // holding the write lock across `add_policy` would serialize all
        // inline-module preparation. The cap check below is race-safe because
        // the length check and the insert share one write-lock acquisition, and
        // the `contains_key` guard keeps a same-key racer from being rejected
        // once the cache is full.
        let mut engine = self.base_engine.clone();
        let package_label = engine
            .add_policy(INLINE_MODULE_NAME.to_owned(), src.to_owned())
            .map_err(|e| EngineError::Compile(e.to_string()))?;
        let package = engine
            .get_policy_package_components()
            .map_err(|e| EngineError::Compile(e.to_string()))?
            .into_iter()
            .last()
            .ok_or_else(|| EngineError::Compile("inline module package missing".to_owned()))?
            .components;

        // Inline modules may add packages but may not share a global package subtree.
        if self
            .global_packages
            .iter()
            .any(|g| packages_share_subtree(&package, g))
        {
            return Err(EngineError::PackageCollision(package_label));
        }

        // Insert under the cap — reject past it, never evict (workspace cache
        // convention).
        let mut cache = self
            .inline_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.len() >= self.max_cache_entries && !cache.contains_key(src) {
            tracing::warn!(
                cap = self.max_cache_entries,
                "OPA inline-module cache full; rejecting new module. Existing entries are not \
                 evicted. Raise `max_cache_entries` in the OPA PDP config block if the policy \
                 legitimately needs more distinct inline modules."
            );
            return Err(EngineError::CacheFull {
                cap: self.max_cache_entries,
            });
        }
        cache.insert(src.to_owned(), engine.clone());
        Ok(engine)
    }

    /// Apply `on_error` to a degenerate RUNTIME outcome (an eval error or a
    /// value carrying no decision). Allow logs at `error!` so a misused
    /// fail-open flag is never silent in production. (Compile errors, package
    /// collisions, and cache-full rejections do NOT come through here — they
    /// always deny via `compile_error_decision`.)
    ///
    /// No error decision is cacheable: a cause may be transient, so the next
    /// request evaluates again.
    fn on_error_decision(&self, cause: String) -> PdpDecision {
        match self.on_error {
            OnError::Allow => {
                tracing::error!(
                    cause = %cause,
                    "OPA runtime error; on_error=allow → allowing through. \
                     This is fail-open behavior; verify it is intentional."
                );
                PdpDecision {
                    cacheable: false,
                    decision: Decision::Allow,
                    diagnostics: vec![cause],
                }
            },
            OnError::Deny => PdpDecision {
                cacheable: false,
                decision: Decision::Deny {
                    reason: Some(cause.clone()),
                    rule_source: "opa".to_owned(),
                },
                diagnostics: vec![cause],
            },
        }
    }

    /// Always deny, regardless of `on_error`, for a non-negotiable failure: a
    /// Rego compile error (author bug), an inline/global package collision
    /// (trust-boundary violation), or a cache-full rejection (resource limit).
    /// None of these is a policy outcome that may fail open.
    fn compile_error_decision(&self, cause: String) -> PdpDecision {
        tracing::error!(
            cause = %cause,
            "OPA fail-closed condition — denying the request regardless of on_error mode."
        );
        PdpDecision {
            cacheable: false,
            decision: Decision::Deny {
                reason: Some(cause.clone()),
                rule_source: "opa".to_owned(),
            },
            diagnostics: vec![cause],
        }
    }
}

/// Whether either decoded Rego package is in the other's subtree.
fn packages_share_subtree(a: &[String], b: &[String]) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Internal — failure shapes from preparing a per-step engine. All three
/// always deny regardless of `on_error`: a compile error is an author bug, a
/// package collision is a trust-boundary violation, and a cache-full condition
/// is a resource limit — none is a legitimate policy outcome that should be
/// allowed to fail open.
enum EngineError {
    /// A Rego parse/compile error in an inline module.
    Compile(String),
    /// The inline module's package collides with a global-module package.
    PackageCollision(String),
    /// The inline-module cache hit its cap.
    CacheFull { cap: usize },
}

/// Outcome of the blocking evaluation task. Held as an owned, `Send` value so
/// it can cross the `spawn_blocking` boundary; `on_error` is applied by the
/// caller (which needs `&self` for logging).
enum EvalOutcome {
    /// A terminal decision the contract produced directly.
    Decision(PdpDecision),
    /// A degenerate runtime outcome (eval error, non-decision value) whose
    /// disposition depends on `on_error`.
    OnError(String),
    /// The policy called a function this build does not provide. Denies
    /// whatever `on_error` says, as a compile error does.
    FailClosed(String),
}

#[async_trait]
impl PdpResolver for OpaResolver {
    fn dialect(&self) -> PdpDialect {
        self.dialect.clone()
    }

    fn requires_metadata(&self, call: &PdpCall) -> bool {
        let Some(args) = call.args.as_mapping() else {
            return true;
        };
        let Some(query) = args
            .get(serde_yaml::Value::String("query".to_owned()))
            .and_then(serde_yaml::Value::as_str)
        else {
            return true;
        };
        let inline = args
            .get(serde_yaml::Value::String("module".to_owned()))
            .and_then(serde_yaml::Value::as_str);
        let Some(inline) = inline else {
            return self.metadata_dependencies.query_requires_metadata(query);
        };
        let mut engine = self.base_engine.clone();
        if engine
            .add_policy(INLINE_MODULE_NAME.to_owned(), inline.to_owned())
            .is_err()
        {
            return true;
        }
        MetadataDependencies::from_engine(&mut engine).query_requires_metadata(query)
    }

    async fn evaluate(&self, call: &PdpCall, bag: &AttributeBag) -> Result<PdpDecision, PdpError> {
        self.evaluate_structured(call, bag, &StructuredInput::default())
            .await
    }

    async fn evaluate_structured(
        &self,
        call: &PdpCall,
        bag: &AttributeBag,
        structured: &StructuredInput,
    ) -> Result<PdpDecision, PdpError> {
        // 1. Required `query` and optional inline `module` from the step args.
        //    A missing `query` is an author/config bug — hard error.
        let args = call.args.as_mapping();
        let query = args
            .and_then(|m| m.get(serde_yaml::Value::String("query".into())))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                PdpError::Dispatch("opa: step requires a string `query` argument".to_owned())
            })?;
        let module = args
            .and_then(|m| m.get(serde_yaml::Value::String("module".into())))
            .and_then(|v| v.as_str());

        // 2. Prepare the engine. A compile error, a package collision, and a
        //    cache-full rejection all always deny — none may fail open.
        let engine = match self.engine_for(module) {
            Ok(engine) => engine,
            Err(EngineError::Compile(cause)) => {
                return Ok(self.compile_error_decision(format!("OPA inline module: {cause}")));
            },
            Err(EngineError::PackageCollision(package)) => {
                return Ok(self.compile_error_decision(format!(
                    "OPA inline module package `{package}` collides with a global-module \
                     package; inline modules may not override global policy"
                )));
            },
            Err(EngineError::CacheFull { cap }) => {
                return Ok(self.compile_error_decision(format!(
                    "OPA inline-module cache full (cap={cap}); refusing a new module"
                )));
            },
        };

        // 3. Map the bag and structured input into the Rego `input` document,
        //    then set input and evaluate on a blocking thread. Rego eval is
        //    synchronous and can be CPU-heavy, and must not monopolize an
        //    async worker.
        //
        //    Error text from regorus can quote input values, so no cause below
        //    carries it: each is a fixed category, plus the policy location for
        //    an eval error.
        //
        //    Building, converting, evaluating and dropping nested client JSON
        //    recurses, so each synchronous part runs with stack headroom.
        //    A key too deep to nest denies whatever `on_error` says.
        //
        //    The evaluation runs under the time budget, and its slot moves into
        //    the closure, so one whose caller gave up keeps the slot until it
        //    stops.
        let Ok(input) = stack::guarded(|| build_rego_input(bag, structured)) else {
            return Ok(PdpDecision::input_too_deep());
        };
        let Some(slot) = self.evaluation_slots.try_acquire(self.dialect.key()) else {
            return Ok(PdpDecision::evaluation_capacity_exceeded());
        };
        let alarms = self.evaluation_slots.alarms();
        let dialect = self.dialect.clone();
        let query = query.to_owned();
        let decision_field = self.decision_field.clone();
        let policy_sources = Arc::clone(&self.policy_sources);
        let execution_timer = self.execution_timer;
        let outcome = praxis_policy_orchestration::blocking(move || {
            let _slot = slot;
            stack::guarded(move || {
                let mut engine = engine;
                if input == regorus::Value::Undefined {
                    return EvalOutcome::OnError("OPA failed to set input".to_owned());
                }
                engine.set_input(input);
                engine.set_execution_timer_config(execution_timer);
                match engine.eval_rule(query) {
                    Ok(value) => match map_query_result(&value, &decision_field) {
                        Mapped::Decision(decision) => EvalOutcome::Decision(decision),
                        Mapped::Degenerate(cause) => EvalOutcome::OnError(cause),
                    },
                    Err(e) if e.downcast_ref::<regorus::LimitError>().is_some() => {
                        alarms.budget_exceeded(dialect.key());
                        EvalOutcome::Decision(PdpDecision::evaluation_budget_exceeded())
                    },
                    Err(e) => {
                        let message = e.to_string();
                        if message.contains(UNKNOWN_FUNCTION) {
                            EvalOutcome::FailClosed(unknown_function_cause(
                                &message,
                                &policy_sources,
                            ))
                        } else {
                            EvalOutcome::OnError(eval_error_cause(&message, &policy_sources))
                        }
                    },
                }
            })
        })
        .await;

        // 4. Apply on_error to genuine degenerate outcomes (eval error,
        //    non-decision value). A task panic/abort is an abnormal
        //    termination, not a policy outcome, so it always denies regardless
        //    of on_error — the same fail-closed treatment as compile errors.
        match outcome {
            Ok(EvalOutcome::Decision(decision)) => Ok(decision),
            Ok(EvalOutcome::OnError(cause)) => Ok(self.on_error_decision(cause)),
            Ok(EvalOutcome::FailClosed(cause)) => Ok(self.compile_error_decision(cause)),
            Err(_) => Ok(self.compile_error_decision("OPA evaluation task panicked".to_owned())),
        }
    }
}

/// Monotonic clock for regorus's execution timer. regorus is built without
/// `std`, so it reads time only from a source the host installs.
struct MonotonicClock;

impl TimeSource for MonotonicClock {
    fn now(&self) -> Option<Duration> {
        static ANCHOR: OnceLock<Instant> = OnceLock::new();
        Some(ANCHOR.get_or_init(Instant::now).elapsed())
    }
}

/// Install [`MonotonicClock`] as regorus's process-wide time source, once.
/// Without a source the execution timer never fires.
fn install_clock() {
    static CLOCK: MonotonicClock = MonotonicClock;
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        if set_time_source(&CLOCK).is_err() {
            tracing::debug!("regorus already has a time source; keeping it");
        }
    });
}

/// A timer config enforcing `limit_ms` milliseconds.
fn execution_timer(limit_ms: u64) -> ExecutionTimerConfig {
    ExecutionTimerConfig {
        limit: Duration::from_millis(limit_ms),
        check_interval: CLOCK_CHECK_INTERVAL,
    }
}

/// A value-free cause for a regorus eval error: a fixed category plus the
/// policy location when the error names one. The message itself is dropped
/// because builtins quote their arguments, which can be payload values.
/// regorus's error for a call to a function that is neither a policy rule, an
/// extension nor a builtin compiled into this build.
const UNKNOWN_FUNCTION: &str = "could not find function";

/// The deny reason for a call to an unavailable function. Like
/// [`eval_error_cause`], it keeps only a fixed category and the location.
fn unknown_function_cause(message: &str, policy_sources: &HashSet<String>) -> String {
    match policy_location(message, policy_sources) {
        Some(at) => format!("OPA policy calls a function this build does not provide at {at}"),
        None => "OPA policy calls a function this build does not provide".to_owned(),
    }
}

/// The most elements `numbers.range` or `numbers.range_step` may produce.
/// regorus builds a range in a native loop that the time budget does not
/// interrupt, so a client-supplied bound could hold an evaluation slot for
/// seconds. Matches CEL's default iteration budget.
const MAX_RANGE_ELEMENTS: u64 = 100_000;

/// Replace `numbers.range` and `numbers.range_step` with versions capped at
/// [`MAX_RANGE_ELEMENTS`]. regorus looks up extensions before builtins, and
/// every inline-module engine is cloned from the base engine, so this covers
/// all of them.
fn register_bounded_ranges(engine: &mut Engine) -> anyhow::Result<()> {
    engine.add_extension(
        "numbers.range".to_owned(),
        2,
        Box::new(|args: Vec<regorus::Value>| bounded_range("numbers.range", &args, 1)),
    )?;
    engine.add_extension(
        "numbers.range_step".to_owned(),
        3,
        Box::new(|args: Vec<regorus::Value>| {
            let step = range_operand("numbers.range_step", args.get(2))?;
            if step <= 0 {
                anyhow::bail!("numbers.range_step: step must be a positive integer");
            }
            bounded_range("numbers.range_step", &args, step)
        }),
    )
}

/// The integers from the first argument to the second, inclusive, `step`
/// apart, counting down when the second is smaller. Past
/// [`MAX_RANGE_ELEMENTS`] it fails with a [`regorus::LimitError`], which the
/// resolver reports as an exceeded budget.
fn bounded_range(name: &str, args: &[regorus::Value], step: i64) -> anyhow::Result<regorus::Value> {
    let from = range_operand(name, args.first())?;
    let to = range_operand(name, args.get(1))?;
    let span = (i128::from(to) - i128::from(from)).unsigned_abs();
    let count = span / u128::from(step.unsigned_abs()) + 1;
    if count > u128::from(MAX_RANGE_ELEMENTS) {
        return Err(range_limit());
    }
    let step = if to < from { -step } else { step };
    let values = (0..count)
        .map(|i| {
            // `i < count <= MAX_RANGE_ELEMENTS` and every element lies between
            // `from` and `to`, so neither conversion can fail.
            let offset = i64::try_from(i).unwrap_or(i64::MAX);
            regorus::Value::from(from + offset * step)
        })
        .collect::<Vec<_>>();
    Ok(regorus::Value::from(values))
}

/// An integer range operand. One outside `i64` could only describe a range
/// past the cap, or one too far from zero to build, so it fails as the cap
/// does.
fn range_operand(name: &str, value: Option<&regorus::Value>) -> anyhow::Result<i64> {
    let number = value
        .ok_or_else(|| anyhow::anyhow!("{name}: missing operand"))?
        .as_number()?;
    if !number.is_integer() {
        anyhow::bail!("{name}: operand must be integer");
    }
    number.as_i64().ok_or_else(range_limit)
}

/// The error for a range past [`MAX_RANGE_ELEMENTS`].
fn range_limit() -> anyhow::Error {
    let element = std::mem::size_of::<regorus::Value>() as u64;
    anyhow::Error::new(regorus::LimitError::MemoryLimitExceeded {
        usage: MAX_RANGE_ELEMENTS.saturating_add(1).saturating_mul(element),
        limit: MAX_RANGE_ELEMENTS.saturating_mul(element),
    })
}

fn eval_error_cause(message: &str, policy_sources: &HashSet<String>) -> String {
    match policy_location(message, policy_sources) {
        Some(at) => format!("OPA eval error: policy runtime error at {at}"),
        None => "OPA eval error: policy runtime error".to_owned(),
    }
}

/// The `file:line:col` from a regorus source-span line (`--> file:line:col`).
/// Only the first line that starts with `-->` counts, and only a well-formed
/// location is returned, so no other message text can slip through.
fn policy_location<'a>(message: &'a str, policy_sources: &HashSet<String>) -> Option<&'a str> {
    const MAX_LOCATION_LEN: usize = 256;
    let at = message
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("-->"))?
        .trim();
    let mut parts = at.rsplitn(3, ':');
    let col = parts.next()?;
    let line = parts.next()?;
    let file = parts.next()?;
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let plain_file = !file.is_empty() && !file.chars().any(|c| c.is_whitespace() || c.is_control());
    (at.len() <= MAX_LOCATION_LEN
        && numeric(line)
        && numeric(col)
        && plain_file
        && policy_sources.contains(file))
    .then_some(at)
}

/// Normalize a YAML/JSON data document to JSON and merge it into the engine's
/// `data` root. `name` labels the source (`"data"` or a file path) in errors.
fn merge_data(
    engine: &mut Engine,
    name: &str,
    value: &serde_yaml::Value,
) -> Result<(), BuildError> {
    let to_err = |cause: String| BuildError::DataParse {
        name: name.to_owned(),
        cause,
    };
    let json = serde_json::to_string(value).map_err(|e| to_err(e.to_string()))?;
    engine
        .add_data_json(&json)
        .map_err(|e| to_err(e.to_string()))?;
    Ok(())
}

/// Read an optional string field from a YAML mapping. A key that is absent (or
/// explicitly null) yields `None`; a key present with a non-string value is a
/// config error rather than a silent default, matching the strictness applied
/// to unknown keys and non-sequence `modules`.
fn read_string(map: &serde_yaml::Mapping, key: &str) -> Result<Option<String>, BuildError> {
    match map.get(serde_yaml::Value::String(key.to_owned())) {
        None => Ok(None),
        Some(serde_yaml::Value::Null) => Ok(None),
        Some(value) => match value.as_str() {
            Some(s) => Ok(Some(s.to_owned())),
            None => Err(BuildError::ConfigShape(format!("`{key}` must be a string"))),
        },
    }
}

/// Read an optional non-negative integer field. A key that is absent (or
/// explicitly null) yields `None`; a present value that is not a non-negative
/// integer is a config error rather than a silent default, matching the
/// strictness applied to the string fields.
fn read_usize(map: &serde_yaml::Mapping, key: &str) -> Result<Option<usize>, BuildError> {
    match map.get(serde_yaml::Value::String(key.to_owned())) {
        None | Some(serde_yaml::Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| {
                BuildError::ConfigShape(format!("`{key}` must be a non-negative integer"))
            }),
    }
}

/// Read an optional sequence-of-strings field. A missing key yields an empty
/// vec; a present-but-non-sequence value, or a non-string element, is a config
/// error.
fn read_string_seq(map: &serde_yaml::Mapping, key: &str) -> Result<Vec<String>, BuildError> {
    let Some(value) = map.get(serde_yaml::Value::String(key.to_owned())) else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let seq = value
        .as_sequence()
        .ok_or_else(|| BuildError::ConfigShape(format!("`{key}` must be a sequence of strings")))?;
    seq.iter()
        .map(|item| {
            item.as_str()
                .map(std::borrow::ToOwned::to_owned)
                .ok_or_else(|| BuildError::ConfigShape(format!("`{key}` entries must be strings")))
        })
        .collect()
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;

    fn cfg(yaml: &str) -> Result<OpaResolver, BuildError> {
        let value: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        OpaResolver::from_config(&value)
    }

    #[test]
    fn builds_from_inline_module_and_data() {
        let r = cfg(r#"
kind: opa
on_error: deny
modules:
  - |
    package authz
    default allow := false
    allow if input.subject.id == "alice"
data:
  roles:
    alice: [reader]
"#)
        .expect("should build");
        assert_eq!(r.on_error, OnError::Deny);
        assert_eq!(r.decision_field, "allow");
    }

    #[test]
    fn on_error_allow_parses() {
        let r = cfg("kind: opa\non_error: allow\n").unwrap();
        assert_eq!(r.on_error, OnError::Allow);
    }

    #[test]
    fn on_error_bad_value_rejected() {
        let err = cfg("kind: opa\non_error: maybe\n").unwrap_err();
        assert!(matches!(err, BuildError::ConfigShape(m) if m.contains("on_error")));
    }

    #[test]
    fn decision_field_override_read() {
        let r = cfg("kind: opa\ndecision_field: permit\nmodules:\n  - \"package p\"\n").unwrap();
        assert_eq!(r.decision_field, "permit");
    }

    #[test]
    fn max_cache_entries_read_from_config() {
        let r = cfg("kind: opa\nmax_cache_entries: 7\n").unwrap();
        assert_eq!(r.max_cache_entries, 7);
    }

    #[test]
    fn max_cache_entries_defaults_when_absent() {
        let r = cfg("kind: opa\n").unwrap();
        assert_eq!(r.max_cache_entries, DEFAULT_MAX_CACHE_ENTRIES);
    }

    #[test]
    fn non_integer_max_cache_entries_is_rejected() {
        let err = cfg("kind: opa\nmax_cache_entries: many\n").unwrap_err();
        assert!(matches!(err, BuildError::ConfigShape(m) if m.contains("max_cache_entries")));
    }

    #[test]
    fn negative_max_cache_entries_is_rejected() {
        let err = cfg("kind: opa\nmax_cache_entries: -1\n").unwrap_err();
        assert!(matches!(err, BuildError::ConfigShape(m) if m.contains("max_cache_entries")));
    }

    #[test]
    fn unknown_key_rejected_naming_the_key() {
        let err = cfg("kind: opa\non_errr: allow\n").unwrap_err();
        match err {
            BuildError::ConfigShape(m) => assert!(m.contains("on_errr"), "got {m}"),
            other => panic!("expected ConfigShape, got {other:?}"),
        }
    }

    #[test]
    fn rego_parse_error_surfaces_at_build() {
        let err = cfg("kind: opa\nmodules:\n  - \"package x\\nallow if {\"\n").unwrap_err();
        assert!(matches!(err, BuildError::ModuleParse { .. }), "got {err:?}");
    }

    #[test]
    fn package_path_limit_is_enforced_at_build() {
        for depth in [32, 33] {
            let path = (0..depth)
                .map(|i| format!("p{i}"))
                .collect::<Vec<_>>()
                .join(".");
            let module = format!("package {path}\nallow := true");
            let config = serde_yaml::to_value(serde_json::json!({
                "kind": "opa",
                "modules": [module],
            }))
            .unwrap();
            let result = OpaResolver::from_config(&config);
            match (depth, result) {
                (32, Ok(_)) | (33, Err(BuildError::ModuleParse { .. })) => {},
                (_, other) => panic!("unexpected result at depth {depth}: {other:?}"),
            }
        }
    }

    #[test]
    fn missing_module_file_names_the_path() {
        let err = cfg("kind: opa\nmodule_files:\n  - /no/such/authz.rego\n").unwrap_err();
        match err {
            BuildError::ModuleFile { path, .. } => assert_eq!(path, "/no/such/authz.rego"),
            other => panic!("expected ModuleFile, got {other:?}"),
        }
    }

    #[test]
    fn config_must_be_a_mapping() {
        let value: serde_yaml::Value = serde_yaml::from_str("- just\n- a\n- list\n").unwrap();
        assert!(matches!(
            OpaResolver::from_config(&value),
            Err(BuildError::ConfigShape(_))
        ));
    }

    #[test]
    fn modules_must_be_a_sequence() {
        let err = cfg("kind: opa\nmodules: not-a-list\n").unwrap_err();
        assert!(matches!(err, BuildError::ConfigShape(m) if m.contains("modules")));
    }

    #[test]
    fn non_string_on_error_is_rejected_not_silently_defaulted() {
        // A non-string `on_error` (here a list) must fail loudly at load rather
        // than silently falling back to the deny default.
        let err = cfg("kind: opa\non_error: [deny]\n").unwrap_err();
        assert!(matches!(err, BuildError::ConfigShape(m) if m.contains("on_error")));
    }

    #[test]
    fn non_string_decision_field_is_rejected() {
        let err =
            cfg("kind: opa\ndecision_field: {a: 1}\nmodules:\n  - \"package p\"\n").unwrap_err();
        assert!(matches!(err, BuildError::ConfigShape(m) if m.contains("decision_field")));
    }

    /// A distinct temp file path per test, so parallel tests never collide.
    fn temp_path(name: &str, ext: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "praxis_policy_opa_{}_{}.{ext}",
            std::process::id(),
            name
        ))
    }

    #[test]
    fn module_files_load_and_evaluate() {
        let path = temp_path("modfile", "rego");
        std::fs::write(
            &path,
            "package authz\ndefault allow := false\nallow if input.subject.id == \"alice\"\n",
        )
        .unwrap();
        let yaml = format!("kind: opa\nmodule_files:\n  - {}\n", path.display());
        let r = cfg(&yaml).expect("module_files should load");
        // Prove the loaded rule actually evaluates.
        let mut engine = r.base_engine.clone();
        engine
            .set_input_json(r#"{"subject":{"id":"alice"}}"#)
            .unwrap();
        assert_eq!(
            engine
                .eval_rule("data.authz.allow".to_owned())
                .unwrap()
                .as_bool()
                .copied()
                .ok(),
            Some(true)
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn data_files_load_and_are_readable() {
        let path = temp_path("datafile", "json");
        std::fs::write(&path, r#"{"roles":{"alice":["reader"]}}"#).unwrap();
        let yaml = format!(
            "kind: opa\nmodules:\n  - |\n    package authz\n    default allow := false\n    allow if \"reader\" in data.roles[input.subject.id]\ndata_files:\n  - {}\n",
            path.display()
        );
        let r = cfg(&yaml).expect("data_files should load");
        let mut engine = r.base_engine.clone();
        engine
            .set_input_json(r#"{"subject":{"id":"alice"}}"#)
            .unwrap();
        assert_eq!(
            engine
                .eval_rule("data.authz.allow".to_owned())
                .unwrap()
                .as_bool()
                .copied()
                .ok(),
            Some(true)
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_data_file_names_the_path() {
        let err = cfg("kind: opa\ndata_files:\n  - /no/such/roles.json\n").unwrap_err();
        match err {
            BuildError::DataFile { path, .. } => assert_eq!(path, "/no/such/roles.json"),
            other => panic!("expected DataFile, got {other:?}"),
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod eval_tests {
    use super::*;

    #[cfg(feature = "tokio")]
    use praxis_policy_apl_core::route::EVALUATION_CAPACITY_EXCEEDED_CODE;
    use praxis_policy_apl_core::route::{
        EVALUATION_BUDGET_EXCEEDED_CODE, INPUT_TOO_DEEP_CODE, MAX_STRUCTURED_DEPTH,
    };

    /// Build a resolver from a set of inline global modules.
    fn resolver(modules: &[&str], on_error: OnError) -> OpaResolver {
        let mut map = serde_yaml::Mapping::new();
        map.insert(sv("kind"), sv("opa"));
        if on_error == OnError::Allow {
            map.insert(sv("on_error"), sv("allow"));
        }
        let mods = modules.iter().map(|m| sv(m)).collect();
        map.insert(sv("modules"), serde_yaml::Value::Sequence(mods));
        OpaResolver::from_config(&serde_yaml::Value::Mapping(map)).unwrap()
    }

    fn sv(s: &str) -> serde_yaml::Value {
        serde_yaml::Value::String(s.to_owned())
    }

    /// Build a resolver from raw config YAML, for tests exercising config keys
    /// the `resolver` helper does not set.
    fn resolver_from_yaml(yaml: &str) -> OpaResolver {
        let value: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        OpaResolver::from_config(&value).unwrap()
    }

    /// Build an `opa:` step call with a query and optional inline module.
    fn call(query: &str, module: Option<&str>) -> PdpCall {
        let mut m = serde_yaml::Mapping::new();
        m.insert(sv("query"), sv(query));
        if let Some(src) = module {
            m.insert(sv("module"), sv(src));
        }
        PdpCall {
            dialect: PdpDialect::Opa,
            args: serde_yaml::Value::Mapping(m),
        }
    }

    fn bag(subject_id: &str) -> AttributeBag {
        let mut b = AttributeBag::new();
        b.set("subject.id", subject_id);
        b
    }

    #[test]
    fn global_policy_dependencies_report_metadata_usage() {
        let dotted = resolver(
            &["package authz\ndefault allow := false\nallow if input.metadata.account.active"],
            OnError::Deny,
        );
        let bracketed = resolver(
            &["package authz\ndefault allow := false\nallow if input[\"metadata\"].account.active"],
            OnError::Deny,
        );
        let unrelated = resolver(
            &[
                "package authz\ndefault allow := false\nallow if data.metadata.enabled\nallow if input.subject.id == \"alice\"",
            ],
            OnError::Deny,
        );
        let aliased = resolver(
            &[
                "package authz\ndefault allow := false\nallow if { x := input; x.metadata.account.active }",
            ],
            OnError::Deny,
        );
        let imported = resolver(
            &[
                "package authz\nimport input.metadata as facts\ndefault allow := false\nallow if facts.account.active",
            ],
            OnError::Deny,
        );
        let head = resolver(
            &["package authz\nallow := input.metadata.account.active"],
            OnError::Deny,
        );
        let alternative = resolver(
            &[
                "package authz\nallow := false if { input.subject.id == \"blocked\" } else := input.metadata.account.active",
            ],
            OnError::Deny,
        );
        let dynamic_index = resolver(
            &[
                "package authz\ndefault allow := false\nallow if { k := \"metadata\"; input[k].account.active }",
            ],
            OnError::Deny,
        );
        let whole_input = resolver(
            &[
                "package authz\ndefault allow := false\nallow if object.get(input, [\"metadata\", \"account\", \"active\"], false)",
            ],
            OnError::Deny,
        );
        let unrelated_index = resolver(
            &["package authz\ndefault allow := false\nallow if input[\"subject\"].authenticated"],
            OnError::Deny,
        );
        let route_call = call("data.authz.allow", None);

        assert!(
            dotted.requires_metadata(&route_call),
            "dotted input.metadata access must require metadata"
        );
        assert!(
            bracketed.requires_metadata(&route_call),
            "bracketed input metadata access must require metadata"
        );
        assert!(
            aliased.requires_metadata(&route_call),
            "a local alias of input must carry its metadata dependency"
        );
        assert!(
            imported.requires_metadata(&route_call),
            "an imported input.metadata alias must require metadata"
        );
        assert!(
            head.requires_metadata(&route_call),
            "metadata in a rule head must require metadata"
        );
        assert!(
            alternative.requires_metadata(&route_call),
            "metadata in an alternative body must require metadata"
        );
        assert!(
            dynamic_index.requires_metadata(&route_call),
            "a dynamic input index must conservatively require metadata"
        );
        assert!(
            whole_input.requires_metadata(&route_call),
            "passing whole input to a builtin must conservatively require metadata"
        );
        assert!(
            !unrelated_index.requires_metadata(&route_call),
            "a known unrelated input index must not require metadata"
        );
        assert!(
            !unrelated.requires_metadata(&route_call),
            "data.metadata and input.subject are unrelated to acquired metadata"
        );
    }

    #[test]
    fn whole_input_uses_conservatively_report_metadata_usage() {
        for source in [
            r#"package authz
whole := input
deny contains "suspended" if whole.metadata.account.suspended"#,
            r#"package authz
deny contains "suspended" if { first := input; second := first; second.metadata.account.suspended }"#,
            r#"package authz
deny contains "suspended" if { some k, v in input; k == "metadata"; v.account.suspended }"#,
            r#"package authz
deny contains "suspended" if { o := {"i": input}; o.i.metadata.account.suspended }"#,
            r#"package authz
deny contains "suspended" if { values := [x | x := input]; values[0].metadata.account.suspended }"#,
        ] {
            let resolver = resolver(&[source], OnError::Deny);

            assert!(
                resolver.requires_metadata(&call("data.authz.deny", None)),
                "whole-input use must conservatively require metadata: {source}"
            );
        }
    }

    #[test]
    fn global_metadata_dependency_is_scoped_to_the_selected_rule_graph() {
        let resolver = resolver(
            &[
                "package helpers\nmetadata_gate if input.metadata.account.active",
                "package authz\nconstant := true\nallow if data.helpers.metadata_gate",
            ],
            OnError::Deny,
        );

        assert!(
            !resolver.requires_metadata(&call("data.authz.constant", None)),
            "an independent constant rule must not inherit another rule's metadata dependency"
        );
        assert!(
            resolver.requires_metadata(&call("data.authz.allow", None)),
            "the selected rule must inherit metadata use from a reachable cross-module helper"
        );
    }

    #[test]
    fn dynamic_document_reference_inherits_descendant_metadata_dependency() {
        let resolver = resolver(
            &[
                "package helpers\nsuspended if input.metadata.account.suspended",
                "package authz\nconstant := true\ndeny contains \"suspended\" if data.helpers[input.subject.id]",
            ],
            OnError::Deny,
        );

        assert!(
            !resolver.requires_metadata(&call("data.authz.constant", None)),
            "an independent rule remains metadata-free"
        );
        assert!(
            resolver.requires_metadata(&call("data.authz.deny", None)),
            "a dynamic document lookup must include declared descendant rules"
        );
    }

    #[test]
    fn child_queries_inherit_metadata_from_object_rules() {
        let resolver = resolver(
            &[
                r#"package helpers
policy := {"deny": [m | input.metadata.account.suspended; m := "suspended"]}"#,
                "package authz\ndeny := data.helpers.policy.deny",
            ],
            OnError::Deny,
        );

        for query in ["data.helpers.policy.deny", "data.authz.deny"] {
            assert!(
                resolver.requires_metadata(&call(query, None)),
                "a query or reference below an object rule must inherit its metadata: {query}"
            );
        }
    }

    #[test]
    fn local_variables_and_constant_helpers_do_not_grant_unrelated_metadata() {
        let resolver = resolver(
            &[
                "package helpers\nconstant := {\"active\": true}\nmetadata_gate if input.metadata.account.active",
                "package authz\nmetadata_gate if input.metadata.account.active\nallow if { some r in input.roles; r == \"admin\" }\nhelper_allow if data.helpers.constant.active",
            ],
            OnError::Deny,
        );

        for query in ["data.authz.allow", "data.authz.helper_allow"] {
            assert!(
                !resolver.requires_metadata(&call(query, None)),
                "unrelated package rules must not grant metadata: {query}"
            );
        }
    }

    #[test]
    fn function_argument_bindings_do_not_read_same_named_package_rules() {
        for argument in ["suspended", "[suspended]", "{\"active\": suspended}"] {
            let resolver = resolver(
                &[&format!(
                    "package authz\nsuspended if input.metadata.account.suspended\naccept({argument}) := true\nallow := accept(false)"
                )],
                OnError::Deny,
            );

            assert!(
                !resolver.requires_metadata(&call("data.authz.allow", None)),
                "function argument bindings must not inherit package-rule dependencies: {argument}"
            );
        }
    }

    #[test]
    fn function_argument_references_keep_their_metadata_dependencies() {
        let resolver = resolver(
            &[
                "package helpers\nsuspended if input.metadata.account.suspended",
                "package authz\naccept(data.helpers.suspended) := true\nallow := accept(true)",
            ],
            OnError::Deny,
        );

        assert!(
            resolver.requires_metadata(&call("data.authz.allow", None)),
            "a function argument that reads a helper must retain that helper's metadata dependency"
        );
    }

    #[test]
    fn parent_document_query_includes_indexed_metadata_rules() {
        let indexed = resolver(
            &[r#"package authz
default decision["allow"] := false
decision["allow"] := true if input.metadata.account.active"#],
            OnError::Deny,
        );
        let exact = resolver(
            &[r#"package authz
default decision := {"allow": false}
decision := {"allow": true} if input.metadata.account.active"#],
            OnError::Deny,
        );

        assert!(
            indexed.requires_metadata(&call("data.authz.decision", None)),
            "a document query must include indexed child rules"
        );
        assert!(
            exact.requires_metadata(&call("data.authz.decision", None)),
            "an exact complete-document rule remains covered"
        );
    }

    #[test]
    fn dependency_paths_preserve_literal_dot_components() {
        let resolver = resolver(
            &[
                r#"package graph["a.b"]
allow if input.metadata.account.active"#,
                "package graph.a.b\nallow := true",
            ],
            OnError::Deny,
        );

        assert!(
            !resolver.requires_metadata(&call("data.graph.a.b.allow", None)),
            "a dotted package must not alias a literal-dot package component"
        );
        assert!(
            resolver.requires_metadata(&call("data.graph[\"a.b\"].allow", None)),
            "an unsupported query spelling must retain the conservative grant"
        );
    }

    #[test]
    fn inline_policy_dependency_reports_metadata_usage() {
        let resolver = resolver(&[], OnError::Deny);
        let dotted = call(
            "data.route.allow",
            Some("package route\ndefault allow := false\nallow if input.metadata.account.active"),
        );
        let head = call(
            "data.route.allow",
            Some("package route\nallow := input.metadata.account.active"),
        );
        let whole_input = call(
            "data.route.allow",
            Some(
                "package route\ndefault allow := false\nallow if object.get(input, [\"metadata\", \"account\", \"active\"], false)",
            ),
        );

        assert!(
            resolver.requires_metadata(&dotted),
            "inline dotted input.metadata access must require metadata"
        );
        assert!(
            resolver.requires_metadata(&head),
            "inline rule-head metadata access must require metadata"
        );
        assert!(
            resolver.requires_metadata(&whole_input),
            "inline whole-input builtin use must conservatively require metadata"
        );
    }

    #[test]
    fn inline_policy_ignores_unrelated_metadata_namespace() {
        let resolver = resolver(&[], OnError::Deny);
        let route_call = call(
            "data.route.allow",
            Some("package route\ndefault allow := false\nallow if data.metadata.enabled"),
        );

        assert!(!resolver.requires_metadata(&route_call));
    }

    #[test]
    fn static_rule_path_is_not_scanned_as_an_input_expression() {
        let resolver = resolver(&["package routes.input\nmetadata := true"], OnError::Deny);
        let route_call = call("data.routes.input.metadata", None);

        assert!(
            !resolver.requires_metadata(&route_call),
            "a static data rule path named input.metadata does not read acquired metadata"
        );
    }

    const ALLOW_WITH_DEFAULT: &str = r#"package authz
default allow := false
allow if input.subject.id == "alice"
"#;

    const ALLOW_NO_DEFAULT: &str = r#"package authz
allow if input.subject.id == "alice"
"#;

    const DENY_SET: &str = r#"package authz
deny contains msg if {
    input.subject.id != "alice"
    msg := "subject not allowed"
}
"#;

    const DECISION_OBJECT: &str = r#"package authz
result := {"allow": input.subject.id == "alice"}
"#;

    const STRING_RESULT: &str = r#"package authz
msg := "not a decision"
"#;

    #[tokio::test]
    async fn allow_when_policy_grants() {
        let r = resolver(&[ALLOW_WITH_DEFAULT], OnError::Deny);
        let out = r
            .evaluate(&call("data.authz.allow", None), &bag("alice"))
            .await
            .unwrap();
        assert_eq!(out.decision, Decision::Allow);
    }

    #[tokio::test]
    async fn direct_api_preserves_bag_metadata_and_structured_input_overrides_it() {
        let r = resolver(
            &["package authz\ndefault allow := false\nallow if input.metadata.account.active"],
            OnError::Deny,
        );
        let mut input = bag("alice");
        input.set("metadata.account.active", true);

        let direct = r
            .evaluate(&call("data.authz.allow", None), &input)
            .await
            .unwrap();
        assert_eq!(direct.decision, Decision::Allow);

        let structured = StructuredInput::default().with_metadata(
            std::sync::Arc::new(serde_json::json!({"account": {"active": false}})),
            std::sync::Arc::new(serde_json::json!({})),
            std::sync::Arc::new(serde_json::json!({})),
        );
        let overridden = r
            .evaluate_structured(&call("data.authz.allow", None), &input, &structured)
            .await
            .unwrap();
        assert!(matches!(overridden.decision, Decision::Deny { .. }));
    }

    #[tokio::test]
    async fn deny_when_policy_returns_false() {
        let r = resolver(&[ALLOW_WITH_DEFAULT], OnError::Deny);
        let out = r
            .evaluate(&call("data.authz.allow", None), &bag("eve"))
            .await
            .unwrap();
        assert!(matches!(out.decision, Decision::Deny { .. }));
    }

    /// Undefined (non-match with no `default`) is a clean deny even under
    /// `on_error`: allow — it must never fail open.
    #[tokio::test]
    async fn undefined_denies_even_with_on_error_allow() {
        let r = resolver(&[ALLOW_NO_DEFAULT], OnError::Allow);
        let out = r
            .evaluate(&call("data.authz.allow", None), &bag("eve"))
            .await
            .unwrap();
        match out.decision {
            Decision::Deny { reason, .. } => {
                assert!(reason.unwrap_or_default().contains("undefined"));
            },
            other => panic!("undefined must deny, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn deny_set_empty_allows_nonempty_denies() {
        let r = resolver(&[DENY_SET], OnError::Deny);
        // Passing subject → empty deny set → allow.
        let allow = r
            .evaluate(&call("data.authz.deny", None), &bag("alice"))
            .await
            .unwrap();
        assert_eq!(allow.decision, Decision::Allow);
        // Violating subject → non-empty deny set → deny with the message.
        let deny = r
            .evaluate(&call("data.authz.deny", None), &bag("eve"))
            .await
            .unwrap();
        assert!(matches!(deny.decision, Decision::Deny { .. }));
        assert!(deny.diagnostics.iter().any(|d| d == "subject not allowed"));
    }

    #[tokio::test]
    async fn decision_object_allow_and_deny() {
        let r = resolver(&[DECISION_OBJECT], OnError::Deny);
        let allow = r
            .evaluate(&call("data.authz.result", None), &bag("alice"))
            .await
            .unwrap();
        assert_eq!(allow.decision, Decision::Allow);
        let deny = r
            .evaluate(&call("data.authz.result", None), &bag("eve"))
            .await
            .unwrap();
        assert!(matches!(deny.decision, Decision::Deny { .. }));
    }

    /// A value that carries no decision (a bare string) is degenerate → routes
    /// through `on_error`: deny by default, allow when configured.
    #[tokio::test]
    async fn non_decision_value_routes_through_on_error() {
        let deny_r = resolver(&[STRING_RESULT], OnError::Deny);
        let deny = deny_r
            .evaluate(&call("data.authz.msg", None), &bag("alice"))
            .await
            .unwrap();
        assert!(matches!(deny.decision, Decision::Deny { .. }));

        let allow_r = resolver(&[STRING_RESULT], OnError::Allow);
        let allow = allow_r
            .evaluate(&call("data.authz.msg", None), &bag("alice"))
            .await
            .unwrap();
        assert_eq!(allow.decision, Decision::Allow);
    }

    /// An error may be transient, so a decision cache must not keep serving its
    /// fallback. An evaluated result stays cacheable.
    #[tokio::test]
    async fn error_decisions_are_not_cacheable() {
        for on_error in [OnError::Allow, OnError::Deny] {
            let r =
                resolver(&[STRING_RESULT, ALLOW_WITH_DEFAULT], on_error).with_max_cache_entries(0);
            let fallback = r
                .evaluate(&call("data.authz.msg", None), &bag("alice"))
                .await
                .unwrap();
            assert!(!fallback.cacheable, "{on_error:?}: on_error fallback");
            let compile = r
                .evaluate(
                    &call("data.x.allow", Some("package x\nallow if {")),
                    &bag("alice"),
                )
                .await
                .unwrap();
            assert!(!compile.cacheable, "{on_error:?}: compile error deny");
            let full = r
                .evaluate(
                    &call("data.x.allow", Some("package x\nallow := true")),
                    &bag("alice"),
                )
                .await
                .unwrap();
            assert!(
                matches!(full.decision, Decision::Deny { .. }),
                "{on_error:?}"
            );
            assert!(!full.cacheable, "{on_error:?}: cache-full deny");
            let evaluated = r
                .evaluate(&call("data.authz.allow", None), &bag("alice"))
                .await
                .unwrap();
            assert!(evaluated.cacheable, "{on_error:?}: evaluated decision");
        }
    }

    /// An inline module with a Rego syntax error always denies, even under
    /// `on_error`: allow — malformed policy never flips to allow.
    #[tokio::test]
    async fn inline_compile_error_always_denies() {
        let r = resolver(&[], OnError::Allow);
        let out = r
            .evaluate(
                &call("data.x.allow", Some("package x\nallow if {")),
                &bag("alice"),
            )
            .await
            .unwrap();
        match out.decision {
            Decision::Deny { reason, .. } => {
                assert!(reason.unwrap_or_default().contains("inline module"));
            },
            other => panic!("compile error must deny, got {other:?}"),
        }
    }

    /// An inline module whose package collides with a global-module package is
    /// rejected fail-closed — it must not be able to merge into (and override)
    /// operator policy, even under `on_error`: allow.
    #[tokio::test]
    async fn inline_module_cannot_override_global_package() {
        let r = resolver(&[ALLOW_WITH_DEFAULT], OnError::Allow);
        // A hostile inline module tries to force allow in the operator's `authz`
        // package. It shares the package, so it is rejected → deny.
        let inline = "package authz\nallow if true\n";
        let out = r
            .evaluate(&call("data.authz.allow", Some(inline)), &bag("eve"))
            .await
            .unwrap();
        match out.decision {
            Decision::Deny { reason, .. } => {
                assert!(reason.unwrap_or_default().contains("collides"));
            },
            other => panic!("package collision must deny, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn escaped_inline_package_alias_cannot_override_global_package() {
        let global = "package authz.foo\ndefault allow := false\n";
        let inline = "package authz[\"f\\u006fo\"]\nallow := true\n";
        let r = resolver(&[global], OnError::Allow);
        let out = r
            .evaluate(&call("data.authz.foo.allow", Some(inline)), &bag("alice"))
            .await
            .unwrap();
        assert!(
            matches!(&out.decision, Decision::Deny { reason: Some(reason), .. } if reason.contains("collides")),
            "escaped alias must be rejected even with on_error=allow; got {out:?}"
        );
    }

    #[tokio::test]
    async fn literal_dot_package_does_not_collide_with_nested_package() {
        let global = "package graph[\"a.b\"]\ndefault allow := false\n";
        let inline = "package graph.a.b\nallow := true\n";
        let r = resolver(&[global], OnError::Deny);
        let out = r
            .evaluate(&call("data.graph.a.b.allow", Some(inline)), &bag("alice"))
            .await
            .unwrap();
        assert_eq!(out.decision, Decision::Allow);
    }

    #[tokio::test]
    async fn literal_dot_package_uses_bracketed_query_path() {
        let module = "package graph[\"a.b\"]\nallow := true\n";
        let r = resolver(&[module], OnError::Deny);
        let out = r
            .evaluate(&call("data.graph[\"a.b\"].allow", None), &bag("alice"))
            .await
            .unwrap();
        assert_eq!(out.decision, Decision::Allow);
    }

    #[tokio::test]
    async fn inline_module_cannot_override_global_subpackage() {
        let global = "package authz\ndefault allow := false\nallow if data.authz.exceptions[input.subject.id]\n";
        let r = resolver(&[global], OnError::Allow);
        let inline = "package authz.exceptions\nexceptions := {\"eve\": true}\n";
        let out = r
            .evaluate(&call("data.authz.allow", Some(inline)), &bag("eve"))
            .await
            .unwrap();
        match out.decision {
            Decision::Deny { reason, .. } => {
                assert!(reason.unwrap_or_default().contains("collides"));
            },
            other => panic!("sub-package collision must deny, got {other:?}"),
        }
    }

    /// An inline module in a fresh package (no global collision) is accepted and
    /// evaluates — inline modules remain a usable feature for additive policy.
    #[tokio::test]
    async fn inline_module_in_new_package_is_allowed() {
        let r = resolver(&[ALLOW_WITH_DEFAULT], OnError::Deny);
        let inline = "package extra\nallow if input.subject.id == \"alice\"\n";
        let out = r
            .evaluate(&call("data.extra.allow", Some(inline)), &bag("alice"))
            .await
            .unwrap();
        assert_eq!(out.decision, Decision::Allow);
    }

    #[tokio::test]
    async fn inline_module_in_prefix_sibling_package_is_allowed() {
        let global = "package authz\nallow if input.subject.id == \"alice\"\n";
        let r = resolver(&[global], OnError::Deny);
        let inline = "package authznext\nallow if input.subject.id == \"alice\"\n";
        let out = r
            .evaluate(&call("data.authznext.allow", Some(inline)), &bag("alice"))
            .await
            .unwrap();
        assert_eq!(
            out.decision,
            Decision::Allow,
            "a prefix-sibling package must not collide with a global package"
        );
    }

    #[tokio::test]
    async fn inline_module_that_is_parent_of_global_collides() {
        let global = "package authz.sub\nallow if input.subject.id == \"alice\"\n";
        let r = resolver(&[global], OnError::Allow);
        let inline = "package authz\nallow := true\n";
        let out = r
            .evaluate(&call("data.authz.allow", Some(inline)), &bag("alice"))
            .await
            .unwrap();
        match out.decision {
            Decision::Deny { reason, .. } => {
                assert!(reason.unwrap_or_default().contains("collides"));
            },
            other => panic!("parent-package collision must deny, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn missing_query_is_dispatch_error() {
        let r = resolver(&[ALLOW_WITH_DEFAULT], OnError::Deny);
        let call = PdpCall {
            dialect: PdpDialect::Opa,
            args: serde_yaml::Value::Null,
        };
        let err = r.evaluate(&call, &bag("alice")).await.unwrap_err();
        assert!(matches!(err, PdpError::Dispatch(_)));
    }

    /// At the inline-module cache cap, a new distinct inline module is rejected
    /// and routed through `on_error`; an already-cached module still evaluates.
    #[tokio::test]
    async fn inline_cache_cap_rejects_new_modules() {
        let r = resolver(&[], OnError::Deny).with_max_cache_entries(1);
        let m1 = "package a\nallow if input.subject.id == \"alice\"\n";
        let m2 = "package b\nallow if input.subject.id == \"alice\"\n";

        // First inline module fills the cache and evaluates.
        let first = r
            .evaluate(&call("data.a.allow", Some(m1)), &bag("alice"))
            .await
            .unwrap();
        assert_eq!(first.decision, Decision::Allow);

        // Second distinct module → cap rejection → on_error deny.
        let second = r
            .evaluate(&call("data.b.allow", Some(m2)), &bag("alice"))
            .await
            .unwrap();
        assert!(matches!(second.decision, Decision::Deny { .. }));
        assert!(second.diagnostics.iter().any(|d| d.contains("cache full")));

        // Cached module still works.
        let again = r
            .evaluate(&call("data.a.allow", Some(m1)), &bag("alice"))
            .await
            .unwrap();
        assert_eq!(again.decision, Decision::Allow);
    }

    /// The `max_cache_entries` config key must reach the resolver, not just the
    /// Rust builder: an operator hitting the cap through unified config has no
    /// other lever.
    #[tokio::test]
    async fn config_max_cache_entries_reaches_the_resolver() {
        let r = resolver_from_yaml("kind: opa\nmax_cache_entries: 1\n");
        let m1 = "package a\nallow if input.subject.id == \"alice\"\n";
        let m2 = "package b\nallow if input.subject.id == \"alice\"\n";

        let first = r
            .evaluate(&call("data.a.allow", Some(m1)), &bag("alice"))
            .await
            .unwrap();
        assert_eq!(first.decision, Decision::Allow);

        let second = r
            .evaluate(&call("data.b.allow", Some(m2)), &bag("alice"))
            .await
            .unwrap();
        assert!(matches!(second.decision, Decision::Deny { .. }));
        assert!(second.diagnostics.iter().any(|d| d.contains("cache full")));
    }

    /// A cap of 0 is a lockdown stance, not a footgun: inline modules are
    /// refused (and deny) while global-module steps keep evaluating, because a
    /// step without an inline module never touches the cache.
    #[tokio::test]
    async fn zero_max_cache_entries_disables_inline_modules_only() {
        const YAML: &str = r#"kind: opa
max_cache_entries: 0
modules:
  - |
    package authz
    default allow := false
    allow if input.subject.id == "alice"
"#;
        let r = resolver_from_yaml(YAML);

        let global = r
            .evaluate(&call("data.authz.allow", None), &bag("alice"))
            .await
            .unwrap();
        assert_eq!(global.decision, Decision::Allow);

        let inline = "package extra\nallow := true\n";
        let out = r
            .evaluate(&call("data.extra.allow", Some(inline)), &bag("alice"))
            .await
            .unwrap();
        assert!(
            matches!(out.decision, Decision::Deny { .. }),
            "an inline module must be refused at a cap of 0",
        );
    }

    /// A cache-full rejection is a resource limit, not a policy outcome, so it
    /// denies even under `on_error`: allow — it must not fail open.
    #[tokio::test]
    async fn inline_cache_cap_denies_even_under_on_error_allow() {
        let r = resolver(&[], OnError::Allow).with_max_cache_entries(1);
        let m1 = "package a\nallow if input.subject.id == \"alice\"\n";
        let m2 = "package b\nallow if input.subject.id == \"alice\"\n";
        let _ = r
            .evaluate(&call("data.a.allow", Some(m1)), &bag("alice"))
            .await
            .unwrap();
        let out = r
            .evaluate(&call("data.b.allow", Some(m2)), &bag("alice"))
            .await
            .unwrap();
        assert!(
            matches!(out.decision, Decision::Deny { .. }),
            "cache-full must deny even with on_error: allow",
        );
    }

    /// Reusing one resolver across requests must not serve a prior request's
    /// decision. Pins the regorus invariant the clone-per-request model rests
    /// on: cloning an engine and evaluating both clear the interpreter's
    /// input-derived memo state.
    #[tokio::test]
    async fn sequential_reuse_does_not_leak_prior_input() {
        let r = resolver(&[ALLOW_WITH_DEFAULT], OnError::Deny);
        for (subject, expected_allow) in [("alice", true), ("eve", false), ("alice", true)] {
            let out = r
                .evaluate(&call("data.authz.allow", None), &bag(subject))
                .await
                .unwrap();
            if expected_allow {
                assert_eq!(out.decision, Decision::Allow, "{subject} must be allowed");
            } else {
                assert!(
                    matches!(out.decision, Decision::Deny { .. }),
                    "{subject} must be denied, got {:?}",
                    out.decision,
                );
            }
        }
    }

    /// Many threads sharing one `Arc<OpaResolver>` evaluate concurrently and
    /// each gets the correct per-request decision (exercises clone-per-request
    /// under the `arc` feature). Together with
    /// `sequential_reuse_does_not_leak_prior_input`, guards against a regorus
    /// change that starts retaining input-derived state across evaluations.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_evaluation_is_correct() {
        let r = Arc::new(resolver(&[ALLOW_WITH_DEFAULT], OnError::Deny));
        let tasks: Vec<_> = (0..64)
            .map(|i| {
                let r = Arc::clone(&r);
                tokio::spawn(async move {
                    let id = if i % 2 == 0 { "alice" } else { "eve" };
                    let out = r
                        .evaluate(&call("data.authz.allow", None), &bag(id))
                        .await
                        .unwrap();
                    (id, out.decision)
                })
            })
            .collect();
        for t in tasks {
            let (id, decision) = t.await.unwrap();
            if id == "alice" {
                assert_eq!(decision, Decision::Allow);
            } else {
                assert!(matches!(decision, Decision::Deny { .. }));
            }
        }
    }

    #[test]
    fn with_dialect_override_is_observable() {
        let r = resolver(&[ALLOW_WITH_DEFAULT], OnError::Deny)
            .with_dialect(PdpDialect::Custom("opa-strict".into()));
        assert_eq!(r.dialect(), PdpDialect::Custom("opa-strict".into()));
    }

    /// Security gate: the `http.send` builtin is excluded from the pinned
    /// regorus feature set, so an inline policy attempting network egress must
    /// not succeed — it fails to compile/evaluate and denies. Guards against a
    /// regorus upgrade or feature-set change silently re-enabling egress.
    #[tokio::test]
    async fn disabled_http_builtin_cannot_allow() {
        let r = resolver(&[], OnError::Deny);
        let inline = "package net\nallow if http.send({\"method\": \"get\", \"url\": \"http://example.com\"})\n";
        let out = r
            .evaluate(&call("data.net.allow", Some(inline)), &bag("alice"))
            .await
            .unwrap();
        assert!(
            matches!(out.decision, Decision::Deny { .. }),
            "http.send must be unavailable and deny, not allow",
        );
    }

    #[tokio::test]
    async fn disabled_rand_builtin_cannot_allow() {
        let r = resolver(&[], OnError::Deny);
        let inline = "package random\nallow if rand.intn(\"seed\", 1) == 0\n";
        let out = r
            .evaluate(&call("data.random.allow", Some(inline)), &bag("alice"))
            .await
            .unwrap();
        assert!(
            matches!(out.decision, Decision::Deny { .. }),
            "rand.intn must be unavailable and deny"
        );
    }

    /// `graph.reachable_paths` runs to completion without reading the time
    /// budget, so the `graph` feature stays off.
    #[tokio::test]
    async fn disabled_graph_builtin_cannot_allow() {
        let r = resolver(&[], OnError::Deny);
        let inline =
            "package walk\nallow if count(graph.reachable_paths({\"a\": [\"b\"]}, [\"a\"])) > 0\n";
        let out = r
            .evaluate(&call("data.walk.allow", Some(inline)), &bag("alice"))
            .await
            .unwrap();
        assert!(
            matches!(out.decision, Decision::Deny { .. }),
            "graph.reachable_paths must be unavailable and deny"
        );
    }

    /// A builtin type error quotes its argument in regorus's message. The deny
    /// reason keeps only the category and the policy location.
    #[tokio::test]
    async fn eval_error_reason_omits_payload_values() {
        const MARKER: &str = "zz-marker-7f3a";
        let r = resolver(
            &["package authz\nallow if upper(input.llm.request.tools) == \"X\"\n"],
            OnError::Deny,
        );
        let structured = StructuredInput::new(
            Some(std::sync::Arc::new(serde_json::json!({
                "tools": [{"name": MARKER}],
            }))),
            None,
        );
        let out = r
            .evaluate_structured(&call("data.authz.allow", None), &bag("alice"), &structured)
            .await
            .unwrap();
        let Decision::Deny { reason, .. } = &out.decision else {
            panic!("a runtime error must deny, got {:?}", out.decision);
        };
        let reason = reason.as_deref().unwrap_or_default();
        assert_eq!(
            reason,
            "OPA eval error: policy runtime error at global-0.rego:2:33"
        );
        assert!(!format!("{out:?}").contains(MARKER), "{out:?}");
    }

    #[test]
    fn policy_location_accepts_only_a_well_formed_span() {
        let sources = HashSet::from(["global-0.rego".to_owned(), "f.rego".to_owned()]);
        let msg = "\n--> global-0.rego:3:5\n  |\n3 | upper(input.x)\n  | ^\nerror: `upper` expects string argument. Got `[1]` instead";
        assert_eq!(policy_location(msg, &sources), Some("global-0.rego:3:5"));
        assert_eq!(policy_location("no span here", &sources), None);
        assert_eq!(
            policy_location("--> file with space.rego:1:1", &sources),
            None
        );
        assert_eq!(policy_location("--> f.rego:x:1", &sources), None);
        assert_eq!(policy_location("error: x --> evil:1:1", &sources), None);
        assert_eq!(
            policy_location("error: bad\n  --> f.rego:2:3", &sources),
            Some("f.rego:2:3")
        );
        assert_eq!(
            policy_location("payload\n  --> SECRET-MARKER:1:2", &sources),
            None
        );
        assert_eq!(
            eval_error_cause("Got `secret` instead", &sources),
            "OPA eval error: policy runtime error"
        );
    }

    /// Nesting that overflows a 256 `KiB` stack without headroom, yet fits the
    /// grown segment in unoptimized builds.
    const DEEP: usize = 1_000;

    /// Evaluate `module` against `DEEP`-nested args on 256 `KiB` threads, for
    /// both the caller and the blocking pool. The document is built and
    /// dropped on a large stack, since `serde_json::Value` drop recurses too.
    fn deep_args_on_a_small_stack(module: &'static str) -> PdpDecision {
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let resolver = resolver(&[module], OnError::Deny);
                let mut doc = serde_json::json!(true);
                for _ in 0..DEEP {
                    let mut level = serde_json::Map::new();
                    level.insert("a".to_owned(), doc);
                    doc = serde_json::Value::Object(level);
                }
                let structured = StructuredInput::new(None, Some(std::sync::Arc::new(doc)));
                std::thread::scope(|scope| {
                    std::thread::Builder::new()
                        .stack_size(256 * 1024)
                        .spawn_scoped(scope, || {
                            let runtime = tokio::runtime::Builder::new_current_thread()
                                .thread_stack_size(256 * 1024)
                                .build()
                                .unwrap();
                            runtime.block_on(resolver.evaluate_structured(
                                &call("data.authz.allow", None),
                                &bag("alice"),
                                &structured,
                            ))
                        })
                        .unwrap()
                        .join()
                        .expect("evaluation must not overflow the small stack")
                        .unwrap()
                })
            })
            .unwrap()
            .join()
            .unwrap()
    }

    #[test]
    fn deeply_nested_args_evaluate_on_a_small_stack() {
        let out = deep_args_on_a_small_stack("package authz\nallow if input.args.a\n");
        assert_eq!(out.decision, Decision::Allow, "{out:?}");
    }

    /// A bag key under `prefix` that splits into `segments` dotted names.
    fn dotted_key(prefix: &str, segments: usize) -> String {
        let prefix_segments = prefix.split('.').count();
        format!("{prefix}.{}z", "a.".repeat(segments - prefix_segments - 1))
    }

    fn denied_too_deep(out: &PdpDecision) -> bool {
        matches!(
            &out.decision,
            Decision::Deny { rule_source, .. } if rule_source == INPUT_TOO_DEEP_CODE
        )
    }

    /// One shallow member name holding 100k dots passes the structured-depth
    /// check. Split into a 100k-level tree on the async worker, it overflowed
    /// the stack and aborted the process. It denies instead, even under
    /// `on_error: allow`.
    #[test]
    fn a_key_with_too_many_dotted_segments_denies_without_overflowing() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut bag = AttributeBag::new();
        bag.set(dotted_key("args", 100_000), 1_i64);
        let resolver = resolver(&["package deep\nallow := true\n"], OnError::Allow);
        let out = runtime
            .block_on(async move {
                tokio::spawn(async move {
                    resolver
                        .evaluate(&call("data.deep.allow", None), &bag)
                        .await
                })
                .await
                .expect("the evaluation task must not die")
            })
            .unwrap();
        assert!(denied_too_deep(&out), "{out:?}");
    }

    /// A header name is one name, however many dots it holds.
    #[tokio::test]
    async fn a_dotted_header_name_is_not_too_deep() {
        let r = resolver(&["package deep\nallow := true\n"], OnError::Deny);
        for headers in ["http.request_headers", "http.response_headers"] {
            let mut bag = AttributeBag::new();
            bag.set(dotted_key(headers, 100_000), "1");
            let out = r
                .evaluate(&call("data.deep.allow", None), &bag)
                .await
                .unwrap();
            assert_eq!(out.decision, Decision::Allow, "{headers}: {out:?}");
        }
    }

    #[tokio::test]
    async fn a_key_may_split_into_as_many_segments_as_structured_input_nests() {
        let r = resolver(&["package deep\nallow := true\n"], OnError::Deny);
        for (segments, too_deep) in [
            (MAX_STRUCTURED_DEPTH, false),
            (MAX_STRUCTURED_DEPTH + 1, true),
        ] {
            let mut bag = AttributeBag::new();
            bag.set(dotted_key("args", segments), 1_i64);
            let out = r
                .evaluate(&call("data.deep.allow", None), &bag)
                .await
                .unwrap();
            assert_eq!(denied_too_deep(&out), too_deep, "{segments}: {out:?}");
        }
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn an_evaluation_frees_its_blocking_thread_within_its_time_budget() {
        let resolver = resolver(&[PAIRWISE_JOIN], OnError::Deny);
        let structured = items_input(20_000);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (timed_out, unrelated) = runtime.block_on(async {
            let timed_out = tokio::time::timeout(
                std::time::Duration::from_millis(DEFAULT_MAX_EVALUATION_MS / 5),
                resolver.evaluate_structured(
                    &call("data.join.allow", None),
                    &AttributeBag::new(),
                    &structured,
                ),
            )
            .await
            .is_err();
            let unrelated = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::task::spawn_blocking(|| ()),
            )
            .await;
            (timed_out, unrelated.is_ok())
        });
        runtime.shutdown_background();
        assert!(timed_out, "the caller must give up first");
        assert!(
            unrelated,
            "unrelated blocking work must not wait behind an evaluation past its budget"
        );
    }

    #[tokio::test]
    async fn an_evaluation_past_its_time_budget_denies_under_on_error_allow() {
        let resolver = resolver(&[PAIRWISE_JOIN], OnError::Allow)
            .with_max_evaluation_ms(NonZeroU64::new(50).unwrap());
        let started = Instant::now();
        let out = resolver
            .evaluate_structured(
                &call("data.join.allow", None),
                &AttributeBag::new(),
                &items_input(20_000),
            )
            .await
            .unwrap();
        assert!(
            denied_with(&out, EVALUATION_BUDGET_EXCEEDED_CODE),
            "a quadratic join over 20k items must exceed 50 ms: {out:?}"
        );
        assert!(!out.cacheable, "a budget deny is not cached");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the evaluation stops near its budget, not after {:?}",
            started.elapsed()
        );
    }

    /// A builtin this build leaves out denies even under `on_error: allow`,
    /// so a policy written for a build that had it cannot start allowing.
    #[tokio::test]
    async fn an_unavailable_builtin_denies_under_on_error_allow() {
        let resolver = resolver(&[], OnError::Allow);
        for call_expr in [
            r#"count(graph.reachable_paths({"a": ["b"]}, ["a"])) > 0"#,
            r#"http.send({"method": "get", "url": "http://example.com"})"#,
            r#"rand.intn("seed", 1) == 0"#,
        ] {
            let inline = format!("package missing\nallow if {call_expr}\n");
            let out = resolver
                .evaluate(&call("data.missing.allow", Some(&inline)), &bag("alice"))
                .await
                .unwrap();
            let Decision::Deny { reason, .. } = &out.decision else {
                panic!("{call_expr} must deny under on_error: allow: {out:?}");
            };
            assert!(
                reason
                    .as_deref()
                    .is_some_and(|r| r.contains("does not provide")),
                "{call_expr}: {reason:?}"
            );
            assert!(!out.cacheable, "{call_expr}: an error deny is not cached");
        }
    }

    /// `numbers.range` and `numbers.range_step` keep regorus's results, up
    /// to the element cap.
    #[tokio::test]
    async fn bounded_ranges_match_the_builtins() {
        let resolver = resolver(&[], OnError::Deny);
        for expr in [
            "numbers.range(1, 3) == [1, 2, 3]",
            "numbers.range(3, 1) == [3, 2, 1]",
            "numbers.range(-1, -1) == [-1]",
            "numbers.range_step(0, 10, 5) == [0, 5, 10]",
            "numbers.range_step(10, 0, 5) == [10, 5, 0]",
            "numbers.range_step(0, 9, 4) == [0, 4, 8]",
            "count(numbers.range(1, 100000)) == 100000",
        ] {
            let inline = format!("package ranges\nallow if {expr}\n");
            let out = resolver
                .evaluate(&call("data.ranges.allow", Some(&inline)), &bag("alice"))
                .await
                .unwrap();
            assert_eq!(out.decision, Decision::Allow, "{expr}: {out:?}");
        }
    }

    /// A range past the cap denies as an exceeded budget, whatever
    /// `on_error` says, instead of building it in a loop the time budget
    /// cannot stop.
    #[tokio::test]
    async fn a_range_past_the_cap_denies_under_on_error_allow() {
        let resolver = resolver(&[], OnError::Allow);
        for expr in [
            "count(numbers.range(0, 100000)) > 0",
            "count(numbers.range(0, 30000000)) > 0",
            "count(numbers.range(0, 100000000000000000000)) > 0",
            "count(numbers.range_step(0, 30000000, 2)) > 0",
        ] {
            let inline = format!("package ranges\nallow if {expr}\n");
            let started = Instant::now();
            let out = resolver
                .evaluate(&call("data.ranges.allow", Some(&inline)), &bag("alice"))
                .await
                .unwrap();
            assert!(
                denied_with(&out, EVALUATION_BUDGET_EXCEEDED_CODE),
                "{expr}: {out:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "{expr} took {:?}",
                started.elapsed()
            );
        }
    }

    #[tokio::test]
    async fn the_default_time_budget_stops_an_evaluation_well_under_a_second() {
        let resolver = resolver(&[PAIRWISE_JOIN], OnError::Allow);
        let started = Instant::now();
        let out = resolver
            .evaluate_structured(
                &call("data.join.allow", None),
                &AttributeBag::new(),
                &items_input(20_000),
            )
            .await
            .unwrap();
        assert!(
            denied_with(&out, EVALUATION_BUDGET_EXCEEDED_CODE),
            "a quadratic join over 20k items must exceed the default budget: {out:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(700),
            "the default budget holds an evaluation slot for a fraction of a second, not {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn an_evaluation_within_its_time_budget_evaluates() {
        let out = resolver_from_yaml(&format!(
            "kind: opa\nmax_evaluation_ms: 5000\nmax_concurrent_evaluations: 1\nmodules:\n  - |\n{}",
            PAIRWISE_JOIN
                .lines()
                .map(|line| format!("    {line}\n"))
                .collect::<String>()
        ))
        .evaluate_structured(
            &call("data.join.allow", None),
            &AttributeBag::new(),
            &items_input(10),
        )
        .await
        .unwrap();
        assert_eq!(out.decision, Decision::Allow, "{out:?}");
    }

    #[test]
    fn from_config_rejects_a_zero_or_non_integer_limit() {
        for yaml in [
            "kind: opa\nmax_evaluation_ms: 0\n",
            "kind: opa\nmax_evaluation_ms: soon\n",
            "kind: opa\nmax_concurrent_evaluations: 0\n",
            "kind: opa\nmax_concurrent_evaluations: 1.5\n",
        ] {
            let value: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
            assert!(
                matches!(
                    OpaResolver::from_config(&value),
                    Err(BuildError::ConfigShape(m)) if m.contains("positive integer")
                ),
                "{yaml}"
            );
        }
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn an_evaluation_whose_caller_gave_up_holds_its_slot_until_it_stops() {
        let resolver = resolver(&[PAIRWISE_JOIN], OnError::Allow)
            .with_max_concurrent_evaluations(NonZeroUsize::new(1).unwrap());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (timed_out, refused, after_budget) = runtime.block_on(async {
            let query = call("data.join.allow", None);
            let timed_out = tokio::time::timeout(
                Duration::from_millis(50),
                resolver.evaluate_structured(&query, &AttributeBag::new(), &items_input(20_000)),
            )
            .await
            .is_err();
            let small = items_input(10);
            let refused = resolver
                .evaluate_structured(&query, &AttributeBag::new(), &small)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(DEFAULT_MAX_EVALUATION_MS + 500)).await;
            let after_budget = resolver
                .evaluate_structured(&query, &AttributeBag::new(), &small)
                .await
                .unwrap();
            (timed_out, refused, after_budget)
        });
        assert!(timed_out, "the slow evaluation outlives its caller");
        assert!(
            denied_with(&refused, EVALUATION_CAPACITY_EXCEEDED_CODE),
            "the abandoned evaluation still holds the only slot: {refused:?}"
        );
        assert!(!refused.cacheable, "a capacity deny is not cached");
        assert_eq!(
            after_budget.decision,
            Decision::Allow,
            "the slot frees once the time budget stops the evaluation: {after_budget:?}"
        );
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// Rego whose cost is quadratic in `input.args.items`.
    const PAIRWISE_JOIN: &str = "package join\nallow if {\n  count([1 | some i, j; \
                                 input.args.items[i] == input.args.items[j]]) >= 0\n}\n";

    /// Structured `args` holding `{"items": [1, 1, ...]}` with `len` items.
    fn items_input(len: usize) -> StructuredInput {
        let items = vec![serde_json::json!(1); len];
        StructuredInput::new(None, Some(Arc::new(serde_json::json!({ "items": items }))))
    }

    fn denied_with(out: &PdpDecision, code: &str) -> bool {
        matches!(&out.decision, Decision::Deny { rule_source, .. } if rule_source == code)
    }
}
