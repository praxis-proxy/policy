// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// `CelResolver` — the `PdpResolver` implementation. Compiles each distinct
// `cel: { expr: "..." }` expression once (cached by source string) and
// evaluates it against the policy `AttributeBag` on every call.
//
// # Decision contract
//
//   - expression → `true`   → Allow
//   - expression → `false`  → Deny  (a legitimate policy denial; always honored)
//   - non-boolean result, undeclared-variable reference, or any other
//     evaluation error → governed by `on_error` (default `Deny`, i.e.
//     fail-closed). `on_error: allow` flips these degenerate cases to Allow.
//   - custom-function registration error → reject resolver construction;
//     if it occurs later, Deny regardless of `on_error`.
//   - a panic while evaluating (a custom function, say) → `PdpError`,
//     regardless of `on_error`.
//   - a `cel:` step with no `expr` string is a config bug → `PdpError`.
//   - more comprehension iterations than the budget allows →
//     `pdp.evaluation_budget_exceeded`, and every evaluation slot in use →
//     `pdp.evaluation_capacity_exceeded`, both Deny regardless of `on_error`.
//
// A `when: { cel: "..." }` condition chooses whether steps run, so `false`
// means "skip", not "deny". An error is returned as a `PdpError`, which denies
// the request. `on_error` is not applied: reading an error as `true` or
// `false` would silently choose a branch.
//
// The cause of any Deny / error is recorded in `PdpDecision.diagnostics`
// for audit, and is the `rule_source` on the resulting Deny.
//
// Payload values never reach a reason, diagnostic, or log line. A non-bool
// result names only its type, an eval error becomes a fixed category that
// keeps only names the expression itself spells, and the deny snapshot shows
// payload namespaces as type labels.

use std::collections::HashMap;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use cel::parser::ExpressionReferences;
use cel::{Context, DeclarationError, Env, ExecutionError, Program, RuntimeOptions, Value};

use praxis_policy_apl_core::attributes::AttributeBag;
use praxis_policy_apl_core::evaluator::Decision;
use praxis_policy_apl_core::redact::{TypeLabel, payload_namespace};
use praxis_policy_apl_core::route::StructuredInput;
use praxis_policy_apl_core::step::{PdpCall, PdpDecision, PdpDialect, PdpError, PdpResolver};

use crate::pdps::cel::activation::{bag_to_context, condition_to_context};
use crate::pdps::cel::error::BuildError;
use crate::pdps::limits::{EvaluationAlarms, EvaluationSlots, read_positive, read_positive_usize};
use crate::pdps::stack;

/// What to do when an expression errors at runtime (an undeclared
/// variable, a type error) or returns a non-boolean value. A `false`
/// result is never affected — it is always a Deny.
///
/// **Compile and function-registration errors are NOT governed by this enum.** A compile error
/// means an author wrote malformed CEL; there's no legitimate reason
/// to flip that to Allow, so it ALWAYS resolves to Deny + a loud
/// `tracing::error!`. If you flipped a compile error to Allow you'd
/// be silently turning malformed policy into "always allow" — which
/// is a security-hostile default we deliberately don't expose.
/// Function-registration failures always reject construction or deny an
/// evaluation, including under `OnError::Allow`.
/// Cache-full rejections (the cap was hit) are treated as eval errors
/// — they're a runtime resource limit, not an author bug.
/// A panic during evaluation, such as one in a custom function, is not an
/// expression error either: the evaluation fails with a `PdpError`, which
/// the engine denies, including under `OnError::Allow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnError {
    /// Fail-closed: a degenerate runtime outcome denies. The APL
    /// default and the safe choice for access decisions.
    #[default]
    Deny,
    /// Fail-open: a degenerate runtime outcome allows through.
    /// Intended for when CEL is a soft/advisory check layered behind a
    /// hard PDP — but **APL does not enforce that layering**. Nothing
    /// stops an operator from making a `cel:` step with `on_error:
    /// allow` the only gate on a route, which turns every runtime error
    /// into an allow. Layering is the operator's responsibility. The
    /// Allow path emits `tracing::error!` (not warn) so runtime errors
    /// masquerading as Allows are not invisible in production logs.
    Allow,
}

/// `PdpResolver` that evaluates CEL boolean expressions. Holds a
/// compile cache so each distinct expression string compiles a single
/// time over the resolver's lifetime.
/// Default upper bound on the compile cache. `cel:` steps are author-
/// supplied in route YAML, so the cache fills with the policy's static
/// set of distinct expressions. 1024 is generous for any realistic
/// policy file and small enough that a templating bug (or a future
/// feature that lets steps build exprs from request data) trips the
/// cap before it can balloon memory.
pub const DEFAULT_MAX_CACHE_ENTRIES: usize = 1024;

/// Default cap on comprehension iterations (`all`, `exists`, `map`,
/// `filter`, ...) in one evaluation, nested ones included. A policy that
/// loops over client-supplied lists, such as tool arguments, spends at most
/// this many.
pub const DEFAULT_MAX_ITERATIONS: u64 = 100_000;

/// A function-registration callback. The host calls
/// [`CelResolver::with_functions`] with one of these and the resolver
/// runs it against the `cel::Context` it builds for every evaluation
/// — registering whatever custom functions the host wants exposed to
/// policy authors. The callback gets full access to clarkmcc's
/// `IntoFunction` magic, so closures can be written in the natural
/// `|s: Arc<String>, n: i64| -> bool` form, not just the raw
/// `&mut FunctionContext` shape.
///
/// The boxed callback is `Send + Sync + 'static` because the resolver
/// is shared across worker threads via `Arc<dyn PdpResolver>` and lives
/// for the process.
pub type CelFunctionSetup =
    dyn Fn(&mut Context<'static, 'static>) -> Result<(), DeclarationError> + Send + Sync + 'static;

/// Evaluates CEL expressions, caching compiled programs under a bounded cap.
///
/// When `praxis-policy-orchestration`'s `tokio` feature is in effect and a
/// Tokio runtime drives the call, each evaluation runs on its blocking pool,
/// and a caller that stops waiting stops the evaluation at its next
/// comprehension iteration. The policy `tokio` feature turns that feature on,
/// and so can any other crate in the build. Otherwise it runs inline and the
/// call blocks until the evaluation returns: on the calling thread under the
/// `*_blocking` methods, which drive the call there even on a runtime thread,
/// and on the runtime worker itself when the feature is not in effect, where a
/// caller's timeout cannot interrupt it. Either way, each evaluation spends at
/// most [`DEFAULT_MAX_ITERATIONS`] iterations, and at most 64 run at once; both
/// are configurable.
pub struct CelResolver {
    dialect: PdpDialect,
    /// The standard library, carrying the iteration budget every evaluation
    /// runs under.
    env: Arc<Env>,
    /// Evaluations in progress, bounded so slow policy cannot fill the shared
    /// blocking pool.
    evaluation_slots: EvaluationSlots,
    on_error: OnError,
    /// Upper bound on cached compiled programs. `cache_full` rejects
    /// new entries past this; existing entries are never evicted (per
    /// the workspace-wide "cap + reject + log, never evict" convention,
    /// see `feedback_cache_eviction`).
    max_cache_entries: usize,
    /// Host-supplied custom-function registration callbacks. Each is
    /// invoked on every freshly-built `Context` before evaluation so
    /// expressions can reference the registered names. Multiple
    /// callbacks compose — register e.g. one bundle of regex helpers
    /// and one bundle of time helpers.
    function_setups: Vec<Arc<CelFunctionSetup>>,
    /// Compiled-program cache keyed by expression source. `RwLock` so
    /// the steady-state read-many path (every request hits this once
    /// the route's expr has compiled the first time) is uncontended
    /// — only the rare insert path takes the write lock. APL compiles
    /// route YAML once, so the set of distinct exprs is small and
    /// fixed; concurrent reads dominate the lifecycle.
    cache: RwLock<HashMap<String, Arc<Program>>>,
}

impl CelResolver {
    /// A resolver with default settings (`PdpDialect::Cel`, fail-closed,
    /// cache capped at [`DEFAULT_MAX_CACHE_ENTRIES`]).
    pub fn new() -> Self {
        Self {
            dialect: PdpDialect::Cel,
            env: budget_env(DEFAULT_MAX_ITERATIONS),
            evaluation_slots: EvaluationSlots::default(),
            on_error: OnError::Deny,
            max_cache_entries: DEFAULT_MAX_CACHE_ENTRIES,
            function_setups: Vec::new(),
            cache: RwLock::new(HashMap::new()),
        }
    }

    /// Cap the evaluations in progress at once (default 64). Past it, a step
    /// denies with `pdp.evaluation_capacity_exceeded` and a condition errors,
    /// whatever `on_error` says. An evaluation counts until it returns, even
    /// after its caller gave up.
    pub fn with_max_concurrent_evaluations(mut self, limit: NonZeroUsize) -> Self {
        self.evaluation_slots = EvaluationSlots::new(limit);
        self
    }

    /// Cap the comprehension iterations in one evaluation (default
    /// [`DEFAULT_MAX_ITERATIONS`]). Past it, a step denies with
    /// `pdp.evaluation_budget_exceeded` and a condition errors, whatever
    /// `on_error` says.
    pub fn with_max_iterations(mut self, limit: NonZeroU64) -> Self {
        self.env = budget_env(limit.get());
        self
    }

    /// Set the error-handling mode (default `Deny`).
    pub fn with_on_error(mut self, on_error: OnError) -> Self {
        self.on_error = on_error;
        self
    }

    /// Override the compile-cache cap (default
    /// [`DEFAULT_MAX_CACHE_ENTRIES`]). Past this bound, new exprs are
    /// rejected at request time and the call is routed through
    /// [`OnError`] — never evict an existing entry. Use this only when
    /// you have hard evidence the default is wrong for your policy size.
    pub fn with_max_cache_entries(mut self, max_cache_entries: usize) -> Self {
        self.max_cache_entries = max_cache_entries;
        self
    }

    /// Register custom CEL functions. The supplied callback is invoked
    /// against every freshly-built evaluation `Context`, so any
    /// `add_function` calls it makes are available to author
    /// expressions on every request.
    ///
    /// Composes: calling `with_functions` more than once stacks the
    /// callbacks. Each runs in registration order on every context.
    /// Later registrations replace earlier custom functions with the same name.
    /// A standard-library overload name causes a registration error;
    /// `has` is parser-reserved.
    /// Registration callbacks run once at construction for validation and
    /// again for each evaluation. Keep them pure and propagate errors with `?`.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use std::sync::Arc;
    /// use praxis_policy_builtins::pdps::cel::CelResolver;
    ///
    /// let resolver = CelResolver::new().with_functions(|ctx| {
    ///     // Regex helper — authors can write `args.path.matches_prefix("/api/")`.
    ///     ctx.add_function("matches_prefix",
    ///         |s: Arc<String>, prefix: Arc<String>| -> bool {
    ///             s.starts_with(prefix.as_str())
    ///         })?;
    ///     // Clock helper — authors can write `now() < session.expires_at`.
    ///     ctx.add_function("now", || -> i64 {
    ///         std::time::SystemTime::now()
    ///             .duration_since(std::time::UNIX_EPOCH)
    ///             .map(|d| d.as_secs() as i64).unwrap_or(0)
    ///     })?;
    ///     Ok(())
    /// }).expect("valid CEL function registrations");
    /// ```
    ///
    /// # Ownership of the function set
    ///
    /// The custom-function set is a **host concern**, registered once
    /// when the host wires up the resolver (typically via the
    /// `CelPdpFactory` in the host project), not authored per-route in
    /// policy YAML. The host owns the stable contract of which functions
    /// exist; policy authors only call them. Adding or removing a
    /// function changes that contract for every route at once, so treat
    /// the set like any other host API surface — version it, and avoid
    /// renaming/removing functions that live policies depend on.
    ///
    /// # Errors
    ///
    /// Returns a build error if a callback rejects a function registration.
    /// In particular, `Context::add_function` rejects names used by
    /// standard-library overloads in CEL 0.15.
    pub fn with_functions<F>(mut self, setup: F) -> Result<Self, BuildError>
    where
        F: Fn(&mut Context<'static, 'static>) -> Result<(), DeclarationError>
            + Send
            + Sync
            + 'static,
    {
        let mut ctx = Context::default();
        for previous in &self.function_setups {
            previous(&mut ctx)?;
        }
        setup(&mut ctx)?;
        self.function_setups.push(Arc::new(setup));
        Ok(self)
    }

    /// Override the resolver's dialect. Lets operators register a CEL
    /// engine under a custom name so two CEL resolvers (e.g. different
    /// `on_error` modes) can coexist on one `PdpRouter`.
    pub fn with_dialect(mut self, dialect: PdpDialect) -> Self {
        self.dialect = dialect;
        self
    }

    /// Build a resolver from a unified-config block. Shape:
    ///
    /// ```yaml
    /// kind: cel                       # matched by the factory, not read here
    /// on_error: deny                  # optional; deny | allow, default deny
    /// max_iterations: 100000          # optional; comprehension iterations per evaluation
    /// max_concurrent_evaluations: 64  # optional; evaluations in progress at once
    /// ```
    ///
    /// The actual policy predicate isn't on this block — it's inlined
    /// at each route's `cel: { expr: "..." }` step. Operators who want
    /// to surface bad CEL at *deploy* time rather than at *first
    /// request* should ship a CI smoke test that calls
    /// `load_config_yaml` against their config and exercises one
    /// request per `cel:` step; this resolver doesn't carry an
    /// eager-compile knob of its own.
    /// # Errors
    ///
    /// Returns `BuildError` when the block is not a mapping or a setting is out
    /// of range, such as a zero cache cap.
    pub fn from_config(value: &serde_yaml::Value) -> Result<Self, BuildError> {
        let map = value
            .as_mapping()
            .ok_or_else(|| BuildError::ConfigShape("CEL PDP config must be a mapping".into()))?;

        // Reject unknown keys so a typo (`on_errr: deny`) fails loud at
        // load rather than being silently dropped and defaulting. `kind`
        // is consumed by the visitor/factory but is present on the block.
        const KNOWN_KEYS: &[&str] = &[
            "kind",
            "on_error",
            "max_iterations",
            "max_concurrent_evaluations",
        ];
        for (key, _) in map {
            let Some(name) = key.as_str() else {
                return Err(BuildError::ConfigShape(
                    "CEL PDP config keys must be strings".into(),
                ));
            };
            if !KNOWN_KEYS.contains(&name) {
                return Err(BuildError::ConfigShape(format!(
                    "unknown CEL PDP config key `{name}`; expected one of {KNOWN_KEYS:?}"
                )));
            }
        }

        let on_error = match read_yaml_string(map, "on_error").as_deref() {
            None | Some("deny") => OnError::Deny,
            Some("allow") => OnError::Allow,
            Some(other) => {
                return Err(BuildError::ConfigShape(format!(
                    "`on_error` must be `deny` or `allow`, got `{other}`"
                )));
            },
        };

        let mut resolver = Self::new().with_on_error(on_error);
        if let Some(limit) =
            read_positive(map, "max_iterations").map_err(BuildError::ConfigShape)?
        {
            resolver = resolver.with_max_iterations(limit);
        }
        if let Some(limit) = read_positive_usize(map, "max_concurrent_evaluations")
            .map_err(BuildError::ConfigShape)?
        {
            resolver = resolver.with_max_concurrent_evaluations(limit);
        }
        Ok(resolver)
    }

    /// Get a compiled program for `expr` from the cache, compiling and
    /// caching it on first use.
    ///
    /// Read-many fast path under the `RwLock` (uncontended once the
    /// route's expr has compiled); first-miss falls through to the
    /// write lock to compile + insert. APL compiles all routes at
    /// `load_config_yaml` time — single-threaded — so the realistic
    /// race window is zero. A duplicate concurrent compile would
    /// merely overwrite an equivalent entry and drop the loser's
    /// `Arc`, so no extra double-checked-locking machinery is
    /// warranted here.
    ///
    /// Cap enforcement: at `max_cache_entries` the next *new* expr is
    /// rejected with `CacheFull`. The caller treats it as a degenerate
    /// outcome and routes through [`OnError`]. Existing entries are
    /// never evicted.
    fn get_or_compile(&self, expr: &str) -> Result<Arc<Program>, GetOrCompileError> {
        if let Some(program) = self
            .cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(expr)
        {
            return Ok(Arc::clone(program));
        }
        let program = Arc::new(
            Program::compile(expr).map_err(|e| GetOrCompileError::Compile(e.to_string()))?,
        );
        // The capacity check and the insert stay under one guard: splitting them
        // would let two threads both observe room and push the cache past its
        // cap. Only the logging moves out, since emitting a warning is not part
        // of the invariant.
        let rejected = {
            let mut cache = self
                .cache
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.len() >= self.max_cache_entries && !cache.contains_key(expr) {
                true
            } else {
                cache.insert(expr.to_owned(), Arc::clone(&program));
                false
            }
        };
        if rejected {
            tracing::warn!(
                cap = self.max_cache_entries,
                "CEL compile cache full; rejecting new expression. Existing entries are not \
                 evicted. Increase `with_max_cache_entries` if your policy legitimately exceeds \
                 the default bound."
            );
            return Err(GetOrCompileError::CacheFull {
                cap: self.max_cache_entries,
            });
        }
        Ok(program)
    }

    /// Apply the `on_error` policy to a degenerate RUNTIME outcome
    /// (eval error, non-boolean result, cache-full rejection),
    /// producing a `PdpDecision` with the cause recorded in
    /// diagnostics. Allow uses `tracing::error!` (not warn) so an
    /// operator misusing the flag sees it loudly in production logs.
    ///
    /// Compile errors do NOT come through here — see
    /// [`Self::compile_error_decision`].
    ///
    /// No error decision is cacheable: a cause may be transient, so the next
    /// request evaluates again.
    fn on_error_decision(&self, cause: String) -> PdpDecision {
        match self.on_error {
            OnError::Allow => {
                tracing::error!(
                    cause = %cause,
                    "CEL runtime error; on_error=allow → allowing through. \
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
                    rule_source: "cel".to_owned(),
                },
                diagnostics: vec![cause],
            },
        }
    }

    /// Compile errors always fail closed — a malformed `expr` is an
    /// author bug, not a runtime condition, and silently flipping it
    /// to Allow would let broken policy bypass the gate. Logs at
    /// `error!` so the operator notices in CI / production.
    fn compile_error_decision(&self, cause: String) -> PdpDecision {
        tracing::error!(
            cause = %cause,
            "CEL compile error — author-supplied expression failed to parse. \
             Denying request regardless of on_error mode."
        );
        PdpDecision {
            cacheable: false,
            decision: Decision::Deny {
                reason: Some(cause.clone()),
                rule_source: "cel".to_owned(),
            },
            diagnostics: vec![cause],
        }
    }

    /// Registration is host configuration, so a request-time failure must
    /// deny even if runtime expression errors are configured to allow.
    fn registration_error_decision(&self) -> PdpDecision {
        tracing::error!("CEL function registration failed during evaluation; denying request");
        let cause = "CEL function registration failed".to_owned();
        PdpDecision {
            cacheable: false,
            decision: Decision::Deny {
                reason: Some(cause.clone()),
                rule_source: "cel".to_owned(),
            },
            diagnostics: vec![cause],
        }
    }
}

impl Default for CelResolver {
    fn default() -> Self {
        Self::new()
    }
}

/// Internal — failure shapes from `get_or_compile`. Folds into
/// `on_error_decision` at the eval call site; not part of the public
/// surface.
enum GetOrCompileError {
    Compile(String),
    CacheFull { cap: usize },
}

impl std::fmt::Display for GetOrCompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Compile(e) => write!(f, "CEL compile error: {e}"),
            Self::CacheFull { cap } => write!(
                f,
                "CEL compile-cache full (cap={cap}); refusing to compile a new expression. \
                 Bump `with_max_cache_entries` if the policy legitimately needs more, otherwise \
                 investigate a templating or generation bug producing unbounded distinct exprs."
            ),
        }
    }
}

/// Why a compiled program gave no boolean result.
enum ExecuteError {
    /// The iteration budget ran out, or the caller gave up. `on_error` never
    /// applies to it.
    Budget,
    /// A host function failed to register. `on_error` never applies to it.
    Registration,
    /// An evaluation error or a non-boolean result, described without values.
    Runtime(String),
}

impl std::fmt::Display for ExecuteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Budget => f.write_str("CEL evaluation exceeded its budget"),
            Self::Registration => f.write_str("CEL function registration failed"),
            Self::Runtime(cause) => f.write_str(cause),
        }
    }
}

#[async_trait]
impl PdpResolver for CelResolver {
    fn dialect(&self) -> PdpDialect {
        self.dialect.clone()
    }

    fn requires_metadata(&self, call: &PdpCall) -> bool {
        let Some(expr) = call
            .args
            .as_mapping()
            .and_then(|map| map.get(serde_yaml::Value::String("expr".to_owned())))
            .and_then(serde_yaml::Value::as_str)
        else {
            return true;
        };
        Program::compile(expr).map_or(true, |program| {
            let references = program.references();
            references.has_variable("metadata") || references.has_variable(".metadata")
        })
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
        // 1. Pull the expression text from the step args. A `cel:` step
        //    with no `expr` string is an author/config bug — hard error.
        let expr = call
            .args
            .as_mapping()
            .and_then(|m| m.get(serde_yaml::Value::String("expr".into())))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                PdpError::Dispatch("cel:() step requires a string `expr` argument".to_owned())
            })?;

        // 2. Compile (cached). Compile errors always Deny (an author
        //    bug, never legitimately flippable). Cache-full rejections
        //    are runtime conditions and route through on_error.
        let program = match self.get_or_compile(expr) {
            Ok(p) => p,
            Err(e @ GetOrCompileError::Compile(_)) => {
                return Ok(self.compile_error_decision(e.to_string()));
            },
            Err(e @ GetOrCompileError::CacheFull { .. }) => {
                return Ok(self.on_error_decision(e.to_string()));
            },
        };

        // 3. Evaluate on a blocking thread. The interpreter is synchronous,
        //    and its cost grows with the expression and with client-supplied
        //    input, so it must not hold the async worker: other tasks and the
        //    caller's deadlines need that worker to make progress.
        //
        //    Converting, evaluating and dropping nested client JSON recurses,
        //    so the closure owns its inputs and they are dropped, like the
        //    activation built from them, with stack headroom. Cloning nested
        //    step args recurses as well.
        //
        //    The slot and the bounds move into the closure, so an evaluation
        //    whose caller gave up keeps its slot until it stops.
        let Some(slot) = self.evaluation_slots.try_acquire(self.dialect.key()) else {
            return Ok(PdpDecision::evaluation_capacity_exceeded());
        };
        let (bounds, _stop_on_drop) = self.bounds();
        let structured = referenced_structured(&program, structured);
        let expr = expr.to_owned();
        let args = stack::guarded(|| call.args.clone());
        let bag = bag.clone();
        let function_setups = self.function_setups.clone();
        let evaluated = praxis_policy_orchestration::blocking(move || {
            let _slot = slot;
            stack::guarded(move || {
                Self::decide(
                    &expr,
                    &program,
                    &bag,
                    &args,
                    &structured,
                    &function_setups,
                    &bounds,
                )
            })
        })
        .await;

        // 4. A panic or a cancelled task is not an expression error, so it is
        //    a dispatch error rather than an `on_error` outcome: it must never
        //    allow, and an error is never cached. The join error is dropped
        //    because a panic message can quote request data.
        match evaluated {
            Ok(Evaluated::Decision(decision)) => Ok(decision),
            Ok(Evaluated::RuntimeError(cause)) => Ok(self.on_error_decision(cause)),
            Ok(Evaluated::RegistrationFailed) => Ok(self.registration_error_decision()),
            Err(_) => Err(PdpError::Dispatch("CEL evaluation task failed".to_owned())),
        }
    }

    /// Compiles into the same cache as evaluation, so a condition the cache has
    /// no room for fails the load rather than every request that reaches it.
    fn condition_variables(&self, call: &PdpCall) -> Result<Vec<String>, String> {
        let program = self
            .get_or_compile(condition_expression(call)?)
            .map_err(|e| e.to_string())?;
        let references = program.references();
        let mut variables: Vec<String> = references
            .variables()
            .into_iter()
            .map(str::to_owned)
            .collect();
        variables.sort_unstable();
        Ok(variables)
    }

    async fn evaluate_condition(
        &self,
        call: &PdpCall,
        bag: &AttributeBag,
        structured: &StructuredInput,
    ) -> Result<bool, PdpError> {
        let expr = condition_expression(call).map_err(PdpError::Dispatch)?;
        let program = self
            .get_or_compile(expr)
            .map_err(|e| PdpError::Dispatch(e.to_string()))?;
        // Off the async worker and bounded, as a step is evaluated.
        let slot = self
            .evaluation_slots
            .try_acquire(self.dialect.key())
            .ok_or_else(|| {
                PdpError::Dispatch(
                    "CEL condition refused: too many evaluations in progress".to_owned(),
                )
            })?;
        let (bounds, _stop_on_drop) = self.bounds();
        let structured = referenced_structured(&program, structured);
        let bag = bag.clone();
        let function_setups = self.function_setups.clone();
        praxis_policy_orchestration::blocking(move || {
            let _slot = slot;
            stack::guarded(move || {
                let ctx = condition_to_context(&bag, &structured)
                    .map_err(|e| PdpError::Dispatch(e.to_string()))?;
                Self::execute(&program, ctx, &bag, &structured, &function_setups, &bounds)
                    .map_err(|e| PdpError::Dispatch(e.to_string()))
            })
        })
        .await
        .map_err(|_may_quote_request| PdpError::Dispatch("CEL evaluation task failed".to_owned()))?
    }
}

/// What a blocking evaluation produced. `on_error` and its logging are applied
/// by the caller, in the request's span.
enum Evaluated {
    /// The expression returned a boolean.
    Decision(PdpDecision),
    /// A degenerate runtime outcome whose disposition depends on `on_error`.
    RuntimeError(String),
    /// A host function-registration callback failed.
    RegistrationFailed,
}

/// What bounds one evaluation: the env carrying the iteration budget, and a
/// flag set once the caller stops waiting. The alarms and dialect report an
/// evaluation past its budget.
struct Bounds {
    alarms: Arc<EvaluationAlarms>,
    dialect: PdpDialect,
    env: Arc<Env>,
    stopped: Arc<AtomicBool>,
}

/// Sets the evaluation's stop flag when the awaiting future drops, whether it
/// finished or its caller gave up.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl CelResolver {
    /// Bounds for one evaluation, and the guard that stops it when dropped.
    fn bounds(&self) -> (Bounds, StopOnDrop) {
        let stopped = Arc::new(AtomicBool::new(false));
        let bounds = Bounds {
            alarms: self.evaluation_slots.alarms(),
            dialect: self.dialect.clone(),
            env: Arc::clone(&self.env),
            stopped: Arc::clone(&stopped),
        };
        (bounds, StopOnDrop(stopped))
    }

    /// Evaluate a compiled program on the current thread and map the result.
    fn decide(
        expr: &str,
        program: &Program,
        bag: &AttributeBag,
        args: &serde_yaml::Value,
        structured: &StructuredInput,
        function_setups: &[Arc<CelFunctionSetup>],
        bounds: &Bounds,
    ) -> Evaluated {
        // A key too deep to nest denies whatever `on_error` says.
        let Ok(ctx) = bag_to_context(bag, args, structured) else {
            return Evaluated::Decision(PdpDecision::input_too_deep());
        };
        match Self::execute(program, ctx, bag, structured, function_setups, bounds) {
            Ok(true) => Evaluated::Decision(PdpDecision {
                cacheable: true,
                decision: Decision::Allow,
                diagnostics: vec![],
            }),
            Ok(false) => {
                // Enrich the deny diagnostics with a snapshot of the
                // values the expression actually references, so an
                // auditor can see WHY without re-running with debug
                // logging. Bounded — a typical predicate touches 2-5
                // namespaces.
                let mut diagnostics = vec![format!("cel: {expr}")];
                diagnostics.extend(snapshot_referenced_values(program, bag, structured));
                Evaluated::Decision(PdpDecision {
                    cacheable: true,
                    decision: Decision::Deny {
                        reason: Some("CEL expression evaluated to false".to_owned()),
                        rule_source: "cel".to_owned(),
                    },
                    diagnostics,
                })
            },
            Err(ExecuteError::Budget) => {
                Evaluated::Decision(PdpDecision::evaluation_budget_exceeded())
            },
            Err(ExecuteError::Registration) => Evaluated::RegistrationFailed,
            Err(ExecuteError::Runtime(cause)) => Evaluated::RuntimeError(cause),
        }
    }

    /// Evaluate a compiled program in `ctx` to its boolean result, on the
    /// current thread. `bag` and `structured` are what `ctx` was built from,
    /// and only describe an error. `on_error` is not applied here: a step's
    /// decision applies it, and a condition never does. An iteration-budget
    /// overrun raises its alarm here, for a step and a condition alike. Host functions
    /// register in order, so a later one replaces an earlier one of the same
    /// name.
    fn execute(
        program: &Program,
        mut ctx: Context<'static, 'static>,
        bag: &AttributeBag,
        structured: &StructuredInput,
        function_setups: &[Arc<CelFunctionSetup>],
        bounds: &Bounds,
    ) -> Result<bool, ExecuteError> {
        for setup in function_setups {
            setup(&mut ctx).map_err(|_error| ExecuteError::Registration)?;
        }
        // The activation builds on the default env, which has no budget.
        if let Context::Root { env, .. } = &mut ctx {
            *env = Arc::clone(&bounds.env);
        }
        let mut ctx: Context<'_, '_> = ctx;
        ctx.set_interrupt(&*bounds.stopped);

        match program.execute(&ctx) {
            Ok(Value::Bool(result)) => Ok(result),
            Err(ExecutionError::IterationBudgetExceeded { .. }) => {
                bounds.alarms.budget_exceeded(bounds.dialect.key());
                Err(ExecuteError::Budget)
            },
            // The caller gave up, which is not an overrun: no alarm, and no
            // one reads the decision.
            Err(ExecutionError::Interrupted) => Err(ExecuteError::Budget),
            Ok(other) => Err(ExecuteError::Runtime(format!(
                "CEL expression must return bool, got {}",
                value_type(&other)
            ))),
            Err(e) => {
                // Eval errors are usually undeclared-variable typos.
                // Enumerate the variables the expression references AND
                // which ones the input actually has, so the operator can
                // see which name they meant.
                let refs = program.references();
                let mut cause = format!("CEL eval error: {}", eval_error_category(&e, &refs));
                let mut referenced: Vec<&str> = refs.variables();
                referenced.sort_unstable();
                if !referenced.is_empty() {
                    let (found, missing): (Vec<&str>, Vec<&str>) = referenced
                        .iter()
                        .partition(|n| variable_present(bag, structured, n));
                    cause.push_str(&format!(
                        " (expr references variables: {referenced:?}; \
                         present: {found:?}; missing: {missing:?})"
                    ));
                }
                Err(ExecuteError::Runtime(cause))
            },
        }
    }
}

/// The standard library with an iteration budget of `max_iterations`.
fn budget_env(max_iterations: u64) -> Arc<Env> {
    let mut env = Env::stdlib();
    env.set_options(RuntimeOptions::default().with_max_iterations(max_iterations));
    Arc::new(env)
}

/// The expression text of a `when:` condition, whose args are the bare string.
/// A `cel:` step's are `{ expr: "..." }`.
fn condition_expression(call: &PdpCall) -> Result<&str, String> {
    call.args
        .as_str()
        .filter(|expr| !expr.trim().is_empty())
        .ok_or_else(|| {
            "a `cel` condition must be a non-empty CEL expression string, such as \
             `cel: \"'x-api-key' in http.request_headers\"`"
                .to_owned()
        })
}

/// The structured entries the program reads: `llm.request` only when it
/// references `llm`, and `args` only when it references `args`. An entry it
/// never reads is not converted.
fn referenced_structured(program: &Program, structured: &StructuredInput) -> StructuredInput {
    let refs = program.references();
    structured
        .retain(refs.has_variable("llm"), refs.has_variable("args"))
        .retain_metadata(refs.has_variable("metadata") || refs.has_variable(".metadata"))
}

/// Snapshot the values under every top-level name the expression references,
/// one `path=value` line each, sorted. Identity and other framework values
/// print in full. A payload namespace prints only its type, and child keys
/// below it are client-chosen, so they collapse to the namespace itself.
fn snapshot_referenced_values(
    program: &Program,
    bag: &AttributeBag,
    structured: &StructuredInput,
) -> Vec<String> {
    let refs = program.references();
    let referenced = refs.variables();
    if referenced.is_empty() {
        return Vec::new();
    }
    let referenced_set: std::collections::HashSet<&str> = referenced.iter().copied().collect();

    let mut snapshot: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (key, value) in bag.iter() {
        let head = key.split('.').next().unwrap_or(key);
        if !(referenced_set.contains(head)
            || head == "metadata" && referenced_set.contains(".metadata"))
        {
            continue;
        }
        if matches!(head, "metadata" | ".metadata") {
            snapshot.insert(format!("metadata={}", TypeLabel::Map));
            continue;
        }
        match payload_namespace(key) {
            None => {
                snapshot.insert(format!("{key}={value:?}"));
            },
            Some("args") if structured.args().is_some() => {},
            Some(ns) if ns == key => {
                snapshot.insert(format!("{key}={}", TypeLabel::from(value)));
            },
            Some(ns) => {
                snapshot.insert(format!("{ns}={}", TypeLabel::Map));
            },
        }
    }
    if let Some(args) = structured.args()
        && referenced_set.contains("args")
    {
        snapshot.insert(format!("args={}", TypeLabel::of_json(args)));
    }
    if let Some(document) = structured.llm_request()
        && referenced_set.contains("llm")
    {
        snapshot.insert(format!("llm.request={}", TypeLabel::of_json(document)));
    }
    if referenced_set.contains("metadata") || referenced_set.contains(".metadata") {
        snapshot.insert(format!("metadata={}", TypeLabel::Map));
    }
    snapshot.into_iter().collect()
}

/// Is `name` a top-level variable in the activation, from the bag or from
/// structured input? Classifies referenced variables in eval-error causes.
fn variable_present(bag: &AttributeBag, structured: &StructuredInput, name: &str) -> bool {
    match name {
        "metadata" | ".metadata" => return true,
        "args" if structured.args().is_some() => return true,
        "llm" if structured.llm_request().is_some() => return true,
        _ => {},
    }
    bag.iter().any(|(key, _)| {
        let head: &str = key.split('.').next().unwrap_or(key);
        head == name
    })
}

/// The type of a CEL value, never its contents.
fn value_type(value: &Value) -> String {
    let label = match value {
        Value::Null => TypeLabel::Null,
        Value::Bool(_) => TypeLabel::Bool,
        Value::Int(_) => TypeLabel::Int,
        Value::Float(_) => TypeLabel::Float,
        Value::String(_) => TypeLabel::String,
        Value::List(items) => TypeLabel::List(items.len()),
        Value::Map(_) => TypeLabel::Map,
        other => return other.type_of().to_string(),
    };
    label.to_string()
}

/// A value-free cause for a CEL eval error. Values in the error render as
/// types, and a name is kept only when the expression spells it, so a key or
/// message derived from the data never appears. `NoSuchKey` drops its key,
/// since a map index can compute it from the data.
pub(crate) fn eval_error_category(
    error: &ExecutionError,
    refs: &ExpressionReferences<'_>,
) -> String {
    let named = |kind: &str, name: &str, known: bool| {
        if known {
            format!("{kind} `{name}`")
        } else {
            kind.to_owned()
        }
    };
    match error {
        ExecutionError::InvalidArgumentCount { expected, actual } => {
            format!("invalid argument count: expected {expected}, got {actual}")
        },
        ExecutionError::UnsupportedTargetType { target } => {
            format!("unsupported target type {}", value_type(target))
        },
        ExecutionError::NotSupportedAsMethod { method, target } => format!(
            "{} not supported on {}",
            named("method", method, refs.has_function(method)),
            value_type(target)
        ),
        ExecutionError::UnsupportedKeyType(key) => {
            format!("unsupported map key type {}", value_type(key))
        },
        ExecutionError::UnexpectedType { .. } => "unexpected type".to_owned(),
        ExecutionError::NoSuchKey(_) => "no such key".to_owned(),
        ExecutionError::NoSuchOverload(_) => "no such overload".to_owned(),
        ExecutionError::UndeclaredReference(name) => named(
            "undeclared reference to",
            name,
            refs.has_variable(name.as_str()) || refs.has_function(name.as_str()),
        ),
        ExecutionError::MissingArgumentOrTarget => "missing argument or target".to_owned(),
        ExecutionError::ValuesNotComparable(a, b) => {
            format!("{} can not be compared to {}", value_type(a), value_type(b))
        },
        ExecutionError::UnsupportedBinaryOperator(op, a, b) => format!(
            "unsupported binary operator `{op}` on {} and {}",
            value_type(a),
            value_type(b)
        ),
        ExecutionError::UnsupportedIndex(index, target) => format!(
            "cannot use {} to index {}",
            value_type(index),
            value_type(target)
        ),
        ExecutionError::FunctionError { function, .. } => {
            named("error in function", function, refs.has_function(function))
        },
        ExecutionError::DivisionByZero(_) => "division by zero".to_owned(),
        ExecutionError::RemainderByZero(_) => "remainder by zero".to_owned(),
        ExecutionError::Overflow(op, ..) => format!("overflow in `{op}`"),
        ExecutionError::IndexOutOfBounds(_) => "index out of bounds".to_owned(),
        ExecutionError::InternalError(_) => "internal error".to_owned(),
        _ => "evaluation error".to_owned(),
    }
}

/// Read a string field from a YAML mapping (mirrors the cedar-direct helper).
fn read_yaml_string(map: &serde_yaml::Mapping, key: &str) -> Option<String> {
    map.get(serde_yaml::Value::String(key.to_owned()))?
        .as_str()
        .map(std::borrow::ToOwned::to_owned)
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::atomic::AtomicUsize;

    #[cfg(feature = "tokio")]
    use praxis_policy_apl_core::route::EVALUATION_CAPACITY_EXCEEDED_CODE;
    use praxis_policy_apl_core::route::{
        EVALUATION_BUDGET_EXCEEDED_CODE, INPUT_TOO_DEEP_CODE, MAX_STRUCTURED_DEPTH,
    };

    fn cel_call(expr: &str) -> PdpCall {
        let mut m = serde_yaml::Mapping::new();
        m.insert(
            serde_yaml::Value::String("expr".into()),
            serde_yaml::Value::String(expr.into()),
        );
        PdpCall {
            dialect: PdpDialect::Cel,
            args: serde_yaml::Value::Mapping(m),
        }
    }

    fn bag_with(pairs: &[(&str, &str)]) -> AttributeBag {
        let mut bag = AttributeBag::new();
        for (k, v) in pairs {
            bag.set(*k, *v);
        }
        bag
    }

    #[test]
    fn compiled_references_report_metadata_dependencies() {
        let resolver = CelResolver::new();

        assert!(resolver.requires_metadata(&cel_call("metadata[\"account\"].active")));
        assert!(resolver.requires_metadata(&cel_call("size(metadata) > 0")));
        assert!(resolver.requires_metadata(&cel_call("!.metadata.account.suspended")));
        assert!(resolver.requires_metadata(&cel_call("size(.metadata) > 0")));
        assert!(!resolver.requires_metadata(&cel_call("subject.note == 'metadata.account'")));
        assert!(!resolver.requires_metadata(&cel_call("subject.note == '.metadata.account'")));
        assert!(!resolver.requires_metadata(&cel_call(".subject.active == true")));
        assert!(!resolver.requires_metadata(&cel_call("subject.active == true")));
    }

    #[test]
    fn metadata_dependency_analysis_does_not_consume_execution_cache_capacity() {
        let resolver = CelResolver::new().with_max_cache_entries(0);
        assert!(resolver.requires_metadata(&cel_call("metadata.account.active")));
        assert!(!resolver.requires_metadata(&cel_call("subject.active")));
    }

    #[test]
    fn invalid_call_shape_conservatively_requires_metadata() {
        let resolver = CelResolver::new();
        let call = PdpCall {
            dialect: PdpDialect::Cel,
            args: serde_yaml::Value::Null,
        };

        assert!(resolver.requires_metadata(&call));
    }

    #[tokio::test]
    async fn true_allows_false_denies() {
        let r = CelResolver::new();
        let bag = bag_with(&[("subject.id", "alice")]);

        let allow = r
            .evaluate(&cel_call("subject.id == 'alice'"), &bag)
            .await
            .unwrap();
        assert_eq!(allow.decision, Decision::Allow);

        let deny = r
            .evaluate(&cel_call("subject.id == 'bob'"), &bag)
            .await
            .unwrap();
        assert!(matches!(deny.decision, Decision::Deny { .. }));
    }

    #[tokio::test]
    async fn direct_api_preserves_bag_metadata_and_structured_input_overrides_it() {
        let r = CelResolver::new();
        let mut bag = bag_with(&[("subject.id", "alice")]);
        bag.set("metadata.account.active", true);

        let direct = r
            .evaluate(&cel_call("metadata.account.active"), &bag)
            .await
            .unwrap();
        assert_eq!(direct.decision, Decision::Allow);

        let structured = StructuredInput::default().with_metadata(
            Arc::new(serde_json::json!({"account": {"active": false}})),
            Arc::new(serde_json::json!({})),
            Arc::new(serde_json::json!({})),
        );
        let overridden = r
            .evaluate_structured(&cel_call("metadata.account.active"), &bag, &structured)
            .await
            .unwrap();
        assert!(matches!(overridden.decision, Decision::Deny { .. }));
    }

    #[tokio::test]
    async fn missing_expr_is_dispatch_error() {
        let r = CelResolver::new();
        let call = PdpCall {
            dialect: PdpDialect::Cel,
            args: serde_yaml::Value::Null,
        };
        let err = r.evaluate(&call, &AttributeBag::new()).await.unwrap_err();
        assert!(matches!(err, PdpError::Dispatch(_)));
    }

    /// Pins the CEL semantics that the CMF bridge's "empty sets are
    /// emitted, not omitted" rule exists to accommodate.
    ///
    /// A membership test against an *absent* key is an evaluation error,
    /// which fail-closed handling turns into a denial — so a bridge that
    /// dropped `subject.roles` when a subject had no roles made
    /// `!("banned" in subject.roles)` deny every unroled subject. Against
    /// an *empty set* the same expression simply evaluates false.
    ///
    /// If a future cel-rust release makes missing-key selection return a
    /// falsy value instead of erroring, this test fails — which is the
    /// signal to revisit whether the bridge still needs the rule.
    #[tokio::test]
    async fn membership_on_absent_key_denies_but_empty_set_evaluates() {
        let r = CelResolver::new();

        // Absent key: `subject` exists as a namespace (id is set) but has
        // no `roles` member. This is the pre-fix bag shape.
        let absent = bag_with(&[("subject.id", "alice")]);
        let out = r
            .evaluate(&cel_call("!('banned' in subject.roles)"), &absent)
            .await
            .unwrap();
        assert!(
            matches!(out.decision, Decision::Deny { .. }),
            "a missing key must fail closed — this is the behavior the \
             bridge's always-emit rule is designed to avoid",
        );

        // Empty set present: the post-fix bag shape. The subject still has
        // no roles, but the key exists, so the test resolves to false and
        // the negation allows.
        let mut empty = bag_with(&[("subject.id", "alice")]);
        empty.set("subject.roles", HashSet::new());
        let out = r
            .evaluate(&cel_call("!('banned' in subject.roles)"), &empty)
            .await
            .unwrap();
        assert_eq!(
            out.decision,
            Decision::Allow,
            "an empty set must evaluate as a normal negative membership test",
        );

        // And a populated set still matches, so the fix did not invert it.
        let mut populated = bag_with(&[("subject.id", "alice")]);
        populated.set("subject.roles", HashSet::from(["banned".to_owned()]));
        let out = r
            .evaluate(&cel_call("!('banned' in subject.roles)"), &populated)
            .await
            .unwrap();
        assert!(matches!(out.decision, Decision::Deny { .. }));
    }

    /// A host can register a custom CEL function via `with_functions`
    /// and expressions can call it. Registration composes: a second
    /// `with_functions` call stacks on top of the first.
    #[tokio::test]
    async fn custom_function_registration_round_trips() {
        let r = CelResolver::new()
            .with_functions(|ctx| ctx.add_function("twice", |n: i64| -> i64 { n * 2 }))
            .expect("twice is not a stdlib name")
            .with_functions(|ctx| {
                ctx.add_function("shout", |s: Arc<String>| -> String { s.to_uppercase() })
            })
            .expect("shout is not a stdlib name");
        let bag = bag_with(&[("subject.id", "alice")]);

        // First registered function works.
        let out = r
            .evaluate(&cel_call("twice(21) == 42"), &bag)
            .await
            .unwrap();
        assert_eq!(
            out.decision,
            Decision::Allow,
            "first registered function must be callable",
        );

        // Second composed function works (and reads a bag value).
        let out = r
            .evaluate(&cel_call("shout(subject.id) == 'ALICE'"), &bag)
            .await
            .unwrap();
        assert_eq!(
            out.decision,
            Decision::Allow,
            "subsequent with_functions calls must compose, not replace",
        );
    }

    /// CEL 0.15 rejects a custom function that shares a stdlib overload
    /// name. The resolver must surface that error before serving policies,
    /// even when expression errors are configured to allow.
    #[test]
    fn custom_size_stdlib_overload_rejected_at_construction() {
        let error = CelResolver::new()
            .with_on_error(OnError::Allow)
            .with_functions(|ctx| ctx.add_function("size", |_n: i64| -> i64 { 777 }))
            .err()
            .expect("size must conflict with a standard-library overload");
        assert!(matches!(
            error,
            BuildError::FunctionRegistration(DeclarationError::OverloadConflict { function })
                if function == "size"
        ));
    }

    /// If a callback that passed preflight later fails, the host setup
    /// error must deny rather than flowing through `on_error: allow`.
    #[tokio::test]
    async fn runtime_function_registration_error_denies_under_on_error_allow() {
        let calls = Arc::new(AtomicUsize::new(0));
        let r = CelResolver::new()
            .with_on_error(OnError::Allow)
            .with_functions({
                let calls = Arc::clone(&calls);
                move |ctx| {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        ctx.add_function("custom", |_n: i64| -> i64 { 777 })
                    } else {
                        ctx.add_function("size", |_n: i64| -> i64 { 777 })
                    }
                }
            })
            .expect("initial registration must pass preflight");

        let out = r
            .evaluate(&cel_call("true"), &AttributeBag::new())
            .await
            .unwrap();
        assert!(matches!(out.decision, Decision::Deny { .. }));
        assert_eq!(out.diagnostics, ["CEL function registration failed"]);
        assert!(!out.cacheable, "a registration failure is not cached");
    }

    /// For non-stdlib names, a later `with_functions` callback can overwrite
    /// an earlier registration of the same name (no conflict in the env).
    /// Stdlib names (`size`, etc.) return `Err` from `add_function` and are
    /// not overwritten.
    #[tokio::test]
    async fn later_custom_function_overwrites_earlier_one() {
        let r = CelResolver::new()
            .with_functions(|ctx| ctx.add_function("magic", |n: i64| -> i64 { n + 100 }))
            .expect("magic is not a stdlib name")
            .with_functions(|ctx| {
                // A second registration of the same non-stdlib name overwrites the
                // first (no env-level conflict, so add_function succeeds again).
                ctx.add_function("magic", |n: i64| -> i64 { n + 999 })
            })
            .expect("magic overwrite is allowed for non-stdlib names");
        let bag = bag_with(&[("subject.id", "alice")]);

        let out = r
            .evaluate(&cel_call("magic(1) == 1000"), &bag)
            .await
            .unwrap();
        assert_eq!(out.decision, Decision::Allow);

        let out = r
            .evaluate(&cel_call("magic(1) == 101"), &bag)
            .await
            .unwrap();
        assert!(matches!(out.decision, Decision::Deny { .. }));
    }

    /// The `regex` cel-feature is explicitly enabled in our Cargo.toml.
    /// Pin that `matches(s, pattern)` actually works through the
    /// resolver so a future feature-set churn breaks loudly here.
    #[tokio::test]
    async fn matches_regex_function_is_available() {
        let r = CelResolver::new();
        let bag = bag_with(&[("args.path", "/api/v1/tools/call")]);
        let out = r
            .evaluate(&cel_call("args.path.matches('^/api/v[0-9]+/')"), &bag)
            .await
            .unwrap();
        assert_eq!(
            out.decision,
            Decision::Allow,
            "the regex CEL feature must be enabled so authors can match paths",
        );
    }

    #[tokio::test]
    async fn undeclared_variable_fails_closed_by_default() {
        let r = CelResolver::new();
        // `nonexistent` is not in the bag → eval error → fail-closed Deny.
        let out = r
            .evaluate(&cel_call("nonexistent.field == 1"), &AttributeBag::new())
            .await
            .unwrap();
        assert!(matches!(out.decision, Decision::Deny { .. }));
    }

    /// On Deny, diagnostics include a snapshot of the bag values for
    /// every top-level namespace the expression references. Auditors
    /// reading the diagnostics see WHY the predicate evaluated false
    /// without re-running with debug logging.
    #[tokio::test]
    async fn deny_diagnostics_snapshot_referenced_bag_values() {
        let r = CelResolver::new();
        let bag = bag_with(&[
            ("subject.id", "eve"),
            ("subject.type", "user"),
            ("unrelated.key", "ignore-me"),
        ]);
        let out = r
            .evaluate(&cel_call("subject.id == 'alice'"), &bag)
            .await
            .unwrap();
        assert!(matches!(out.decision, Decision::Deny { .. }));
        let snapshot = out
            .diagnostics
            .iter()
            .find(|d| d.contains("subject.id="))
            .unwrap_or_else(|| panic!("expected subject.id snapshot; got {:?}", out.diagnostics));
        assert!(
            snapshot.contains("\"eve\""),
            "snapshot must carry the actual bag value; got {snapshot:?}",
        );
        // Unrelated namespaces stay out — keeps the diagnostic bounded.
        assert!(
            !out.diagnostics.iter().any(|d| d.contains("unrelated")),
            "snapshot must be scoped to referenced namespaces; got {:?}",
            out.diagnostics,
        );
    }

    /// On an eval error (undeclared variable), the cause string lists
    /// the referenced variables AND classifies them present-vs-missing
    /// in the bag, so the operator can see which typo they made.
    #[tokio::test]
    async fn eval_error_diagnostics_classify_referenced_variables() {
        let r = CelResolver::new();
        let bag = bag_with(&[("subject.id", "alice")]);
        // `subjcet` is a typo for `subject` — eval error, fail-closed.
        let out = r
            .evaluate(&cel_call("subjcet.id == 'alice'"), &bag)
            .await
            .unwrap();
        let cause = match out.decision {
            Decision::Deny { reason, .. } => reason.unwrap_or_default(),
            other => panic!("expected Deny; got {other:?}"),
        };
        assert!(
            cause.contains("missing: [\"subjcet\"]"),
            "cause must classify the typo as missing; got {cause:?}",
        );
    }

    /// A malformed `expr` always Denies, even with `on_error: allow`.
    /// Compile errors are author bugs — silently flipping them to Allow
    /// would let broken policy bypass the gate. Pins the asymmetry
    /// between compile errors and runtime errors.
    #[tokio::test]
    async fn compile_error_always_denies_even_with_on_error_allow() {
        let r = CelResolver::new().with_on_error(OnError::Allow);
        // `1 +` is a syntax error → compile failure → unconditional Deny.
        let out = r
            .evaluate(&cel_call("1 +"), &AttributeBag::new())
            .await
            .unwrap();
        match out.decision {
            Decision::Deny {
                reason,
                rule_source,
            } => {
                assert_eq!(rule_source, "cel");
                let r = reason.unwrap_or_default();
                assert!(
                    r.contains("compile error"),
                    "deny reason must name the compile failure; got {r:?}",
                );
            },
            other => panic!("compile error must deny regardless of on_error; got {other:?}"),
        }
    }

    #[tokio::test]
    async fn on_error_allow_flips_eval_error_to_allow() {
        let r = CelResolver::new().with_on_error(OnError::Allow);
        let out = r
            .evaluate(&cel_call("nonexistent.field == 1"), &AttributeBag::new())
            .await
            .unwrap();
        assert_eq!(out.decision, Decision::Allow);
    }

    /// An error may be transient, so a decision cache must not keep serving its
    /// fallback. An evaluated result stays cacheable.
    #[tokio::test]
    async fn error_decisions_are_not_cacheable() {
        let bag = bag_with(&[("subject.id", "alice")]);
        for on_error in [OnError::Allow, OnError::Deny] {
            let r = CelResolver::new().with_on_error(on_error);
            let runtime = r
                .evaluate(&cel_call("nonexistent.field == 1"), &bag)
                .await
                .unwrap();
            assert!(!runtime.cacheable, "{on_error:?}: runtime error fallback");
            let compile = r.evaluate(&cel_call("1 +"), &bag).await.unwrap();
            assert!(!compile.cacheable, "{on_error:?}: compile error deny");
            let evaluated = r
                .evaluate(&cel_call("subject.id == 'alice'"), &bag)
                .await
                .unwrap();
            assert!(evaluated.cacheable, "{on_error:?}: evaluated allow");
        }
        let full = CelResolver::new()
            .with_on_error(OnError::Allow)
            .with_max_cache_entries(1);
        let _ = full.evaluate(&cel_call("true"), &bag).await.unwrap();
        let rejected = full.evaluate(&cel_call("false"), &bag).await.unwrap();
        assert_eq!(rejected.decision, Decision::Allow, "cache-full fallback");
        assert!(!rejected.cacheable, "cache-full fallback");
    }

    #[tokio::test]
    async fn non_boolean_result_fails_closed() {
        let r = CelResolver::new();
        let bag = bag_with(&[("subject.id", "alice")]);
        // Returns a string, not a bool → degenerate → fail-closed Deny.
        let out = r.evaluate(&cel_call("subject.id"), &bag).await.unwrap();
        assert!(matches!(out.decision, Decision::Deny { .. }));
    }

    #[tokio::test]
    async fn compile_cache_reuses_program() {
        let r = CelResolver::new();
        let bag = bag_with(&[("subject.id", "alice")]);
        let expr = "subject.id == 'alice'";
        let _ = r.evaluate(&cel_call(expr), &bag).await.unwrap();
        let _ = r.evaluate(&cel_call(expr), &bag).await.unwrap();
        // One distinct expr → exactly one cached program (compiled once).
        let cache = r.cache.read().unwrap();
        assert_eq!(cache.len(), 1);
        assert!(cache.contains_key(expr));
    }

    /// At the cache cap, the *next new* expr is rejected — but already-
    /// cached exprs still evaluate normally. The rejected call is routed
    /// through `on_error` (default Deny), so policy still gets a
    /// decision even when the operator's cap is too tight.
    #[tokio::test]
    async fn cache_cap_rejects_new_exprs_but_keeps_old_ones() {
        let r = CelResolver::new().with_max_cache_entries(1);
        let bag = bag_with(&[("subject.id", "alice")]);

        // First expr fills the cache.
        let first = r
            .evaluate(&cel_call("subject.id == 'alice'"), &bag)
            .await
            .unwrap();
        assert_eq!(first.decision, Decision::Allow);
        assert_eq!(r.cache.read().unwrap().len(), 1);

        // Second distinct expr → rejected by the cap → on_error Deny.
        let second = r
            .evaluate(&cel_call("subject.id != ''"), &bag)
            .await
            .unwrap();
        assert!(
            matches!(second.decision, Decision::Deny { .. }),
            "cap rejection must route through on_error Deny by default",
        );
        assert!(
            second.diagnostics.iter().any(|d| d.contains("cache full")),
            "rejection diagnostic must name the cause; got {:?}",
            second.diagnostics,
        );
        assert_eq!(
            r.cache.read().unwrap().len(),
            1,
            "rejected expr must not be inserted",
        );

        // Cached expr still works.
        let third = r
            .evaluate(&cel_call("subject.id == 'alice'"), &bag)
            .await
            .unwrap();
        assert_eq!(third.decision, Decision::Allow);
    }

    /// `on_error: allow` flips a cache-full rejection to Allow — same
    /// path as compile / eval errors. Pins that the fail-open knob is
    /// uniform across all degenerate outcomes.
    #[tokio::test]
    async fn cache_cap_respects_on_error_allow() {
        let r = CelResolver::new()
            .with_max_cache_entries(1)
            .with_on_error(OnError::Allow);
        let bag = bag_with(&[("subject.id", "alice")]);

        // Fill the cache.
        let _ = r
            .evaluate(&cel_call("subject.id == 'alice'"), &bag)
            .await
            .unwrap();

        // Second distinct expr is cap-rejected → on_error Allow.
        let out = r
            .evaluate(&cel_call("subject.id != ''"), &bag)
            .await
            .unwrap();
        assert_eq!(out.decision, Decision::Allow);
    }

    #[test]
    fn from_config_parses_on_error() {
        let yaml: serde_yaml::Value = serde_yaml::from_str("kind: cel\non_error: allow\n").unwrap();
        let r = CelResolver::from_config(&yaml).unwrap();
        assert_eq!(r.on_error, OnError::Allow);
    }

    #[test]
    fn from_config_rejects_bad_on_error() {
        let yaml: serde_yaml::Value = serde_yaml::from_str("kind: cel\non_error: maybe\n").unwrap();
        assert!(matches!(
            CelResolver::from_config(&yaml),
            Err(BuildError::ConfigShape(_))
        ));
    }

    /// An unknown config key (here `on_errr`, a typo for `on_error`) is
    /// rejected at config-parse time rather than silently dropped — a
    /// dropped key would mask the typo and use the default `Deny`,
    /// leaving the operator believing they'd set `allow`. The error
    /// names the offending key.
    #[test]
    fn from_config_rejects_unknown_key() {
        let yaml: serde_yaml::Value = serde_yaml::from_str("kind: cel\non_errr: allow\n").unwrap();
        match CelResolver::from_config(&yaml) {
            Err(BuildError::ConfigShape(msg)) => assert!(
                msg.contains("on_errr"),
                "error must name the unknown key; got {msg:?}",
            ),
            Err(other) => panic!("expected a config-shape error, got {other}"),
            Ok(_) => panic!("unknown key `on_errr` must be rejected"),
        }
    }

    /// Many threads evaluating the same expression on one shared
    /// resolver must all get the right decision, and the compile cache
    /// must hold exactly one entry (the `RwLock` read path is
    /// uncontended in steady state; this pins that concurrent reads
    /// don't double-insert or deadlock).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_evaluation_shares_one_cached_program() {
        let resolver = Arc::new(CelResolver::new());
        let expr = "subject.id == 'alice'";

        let tasks: Vec<_> = (0..64)
            .map(|i| {
                let r = Arc::clone(&resolver);
                tokio::spawn(async move {
                    // Half match, half don't — exercises both Allow and
                    // Deny through the shared cache concurrently.
                    let id = if i % 2 == 0 { "alice" } else { "bob" };
                    let bag = bag_with(&[("subject.id", id)]);
                    let out = r.evaluate(&cel_call(expr), &bag).await.unwrap();
                    (id, out.decision)
                })
            })
            .collect();

        for task in tasks {
            let (id, decision) = task.await.unwrap();
            if id == "alice" {
                assert_eq!(decision, Decision::Allow);
            } else {
                assert!(matches!(decision, Decision::Deny { .. }));
            }
        }

        // One distinct expr → exactly one compiled program despite the
        // concurrent first-miss race.
        let cache = resolver.cache.read().unwrap();
        assert_eq!(
            cache.len(),
            1,
            "concurrent compiles must converge to one entry"
        );
        assert!(cache.contains_key(expr));
    }

    const MARKER: &str = "SECRET-MARKER";

    fn leaky_input() -> (AttributeBag, StructuredInput) {
        let mut bag = bag_with(&[("subject.id", "alice")]);
        bag.set("args.hidden_key", MARKER);
        bag.set("custom.llm.client_value", MARKER);
        bag.set("custom.anything_else", MARKER);
        bag.set("http.request_headers.authorization", MARKER);
        bag.set("http.response_headers.server", MARKER);
        bag.set("http.query", MARKER);
        let structured = StructuredInput::new(
            Some(Arc::new(serde_json::json!({
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": MARKER}],
                "hidden_key": MARKER,
            }))),
            None,
        );
        (bag, structured)
    }

    /// Renders the whole decision, reason and diagnostics included.
    fn assert_no_leak(out: &PdpDecision) {
        let rendered = format!("{out:?}");
        assert!(!rendered.contains(MARKER), "{rendered}");
        assert!(!rendered.contains("hidden_key"), "{rendered}");
    }

    fn reason_of(out: &PdpDecision) -> &str {
        match &out.decision {
            Decision::Deny { reason, .. } => reason.as_deref().unwrap_or_default(),
            other => panic!("expected Deny; got {other:?}"),
        }
    }

    #[tokio::test]
    async fn false_result_snapshot_redacts_payload_values() {
        let r = CelResolver::new();
        let (bag, structured) = leaky_input();
        let out = r
            .evaluate_structured(
                &cel_call("subject.id == 'alice' && llm.request.model == 'other' && has(args.x)"),
                &bag,
                &structured,
            )
            .await
            .unwrap();
        assert_eq!(reason_of(&out), "CEL expression evaluated to false");
        assert_no_leak(&out);
        assert!(
            out.diagnostics
                .contains(&"subject.id=String(\"alice\")".to_owned())
        );
        assert!(out.diagnostics.contains(&"llm.request=map".to_owned()));
        assert!(out.diagnostics.contains(&"args=map".to_owned()));
    }

    #[tokio::test]
    async fn false_result_snapshot_redacts_projected_values_and_headers() {
        let r = CelResolver::new();
        let (bag, structured) = leaky_input();
        let out = r
            .evaluate_structured(
                &cel_call(
                    "custom.llm.client_value == 'other' && \
                     custom.anything_else == 'other' && \
                     http.request_headers.authorization == 'other' && \
                     http.response_headers.server == 'other'",
                ),
                &bag,
                &structured,
            )
            .await
            .unwrap();
        assert_no_leak(&out);
        assert!(out.diagnostics.contains(&"custom=map".to_owned()));
        assert!(
            out.diagnostics
                .contains(&"http.request_headers=map".to_owned())
        );
        assert!(
            out.diagnostics
                .contains(&"http.response_headers=map".to_owned())
        );
    }

    #[tokio::test]
    async fn metadata_diagnostics_redact_values_and_reserved_provenance() {
        let r = CelResolver::new();
        let structured = StructuredInput::default().with_metadata(
            Arc::new(serde_json::json!({
                "account": {
                    "nested": {"secret": MARKER},
                    "$error_code": format!("metadata.{MARKER}")
                }
            })),
            Arc::new(serde_json::json!({})),
            Arc::new(serde_json::json!({})),
        );
        for expr in [
            "metadata.account.nested.secret == 'other'",
            ".metadata.account.nested.secret == 'other'",
            "metadata.account['$error_code'] == 'metadata.other'",
            "subject.id == 'alice' && metadata.account.nested.secret == 'other'",
        ] {
            let call = cel_call(expr);
            let bag = bag_with(&[("subject.id", "alice")]);
            let out = r
                .evaluate_structured(&call, &bag, &structured)
                .await
                .unwrap();
            assert_no_leak(&out);
            assert!(out.diagnostics.contains(&"metadata=map".to_owned()));
            if expr.starts_with("subject") {
                assert!(
                    out.diagnostics
                        .contains(&"subject.id=String(\"alice\")".to_owned())
                );
            }
        }
    }

    #[tokio::test]
    async fn false_result_snapshot_redacts_query_value() {
        // A query can embed a credential (a query-parameter JWT, say). On a
        // false result, the snapshot must label `http.query` by type, never
        // print its value — the same treatment the header namespaces get. The
        // expression need only mention `http` for the whole namespace to be
        // referenced, so a rule checking `http.method` alone still triggers the
        // snapshot that would otherwise print the query.
        let r = CelResolver::new();
        let (bag, structured) = leaky_input();
        let out = r
            .evaluate_structured(
                &cel_call("http.method == 'PATCH' && http.query == 'other'"),
                &bag,
                &structured,
            )
            .await
            .unwrap();
        assert_no_leak(&out);
        // Labeled by type (a string), value withheld.
        assert!(
            out.diagnostics.contains(&"http.query=string".to_owned()),
            "{:?}",
            out.diagnostics
        );
        // And the raw value is nowhere in the diagnostics.
        assert!(
            !out.diagnostics.iter().any(|d| d.contains(MARKER)),
            "{:?}",
            out.diagnostics
        );
    }

    #[tokio::test]
    async fn false_result_snapshot_labels_structured_args() {
        let r = CelResolver::new();
        let mut bag = AttributeBag::new();
        bag.set("args.hidden_key", MARKER);
        let structured = StructuredInput::new(
            None,
            Some(Arc::new(
                serde_json::json!({"hidden_key": [MARKER, MARKER]}),
            )),
        );
        let out = r
            .evaluate_structured(&cel_call("size(args) == 0"), &bag, &structured)
            .await
            .unwrap();
        assert_no_leak(&out);
        assert_eq!(out.diagnostics, ["cel: size(args) == 0", "args=map"]);
    }

    #[tokio::test]
    async fn non_bool_result_names_only_its_type() {
        let r = CelResolver::new();
        let (bag, structured) = leaky_input();
        let out = r
            .evaluate_structured(&cel_call("llm.request.messages"), &bag, &structured)
            .await
            .unwrap();
        assert_eq!(
            reason_of(&out),
            "CEL expression must return bool, got list(1)"
        );
        assert_no_leak(&out);
    }

    #[tokio::test]
    async fn type_mismatch_error_omits_payload_values() {
        let r = CelResolver::new();
        let (bag, structured) = leaky_input();
        let out = r
            .evaluate_structured(
                &cel_call("llm.request.messages[0].content + 1 == 2"),
                &bag,
                &structured,
            )
            .await
            .unwrap();
        let reason = reason_of(&out);
        assert!(
            reason
                .starts_with("CEL eval error: unsupported binary operator `add` on string and int"),
            "{reason}"
        );
        assert_no_leak(&out);
    }

    #[tokio::test]
    async fn comparison_error_on_bag_args_omits_values() {
        let r = CelResolver::new();
        let (bag, structured) = leaky_input();
        let out = r
            .evaluate_structured(&cel_call("args.hidden_key < 3"), &bag, &structured)
            .await
            .unwrap();
        // The key is spelled by this expression, so only the value is checked.
        let rendered = format!("{out:?}");
        assert!(!rendered.contains(MARKER), "{rendered}");
        assert!(reason_of(&out).starts_with("CEL eval error: "));
    }

    /// A map index computed from the data names no key.
    #[tokio::test]
    async fn data_derived_missing_key_is_not_named() {
        let r = CelResolver::new();
        let structured = StructuredInput::new(
            None,
            Some(Arc::new(serde_json::json!({"m": {}, "k": MARKER}))),
        );
        let out = r
            .evaluate_structured(
                &cel_call("args.m[args.k] == 1"),
                &AttributeBag::new(),
                &structured,
            )
            .await
            .unwrap();
        assert!(
            reason_of(&out).starts_with("CEL eval error: no such key ("),
            "{out:?}"
        );
        assert_no_leak(&out);
    }

    #[tokio::test]
    async fn on_error_allow_diagnostics_omit_payload_values() {
        let r = CelResolver::new().with_on_error(OnError::Allow);
        let (bag, structured) = leaky_input();
        let out = r
            .evaluate_structured(&cel_call("llm.request.messages"), &bag, &structured)
            .await
            .unwrap();
        assert_eq!(out.decision, Decision::Allow);
        assert_eq!(
            out.diagnostics,
            ["CEL expression must return bool, got list(1)"]
        );
        assert_no_leak(&out);
    }

    #[tokio::test]
    async fn missing_request_document_denies_and_is_classified_missing() {
        let r = CelResolver::new();
        let out = r
            .evaluate_structured(
                &cel_call("size(llm.request.tools) == 0"),
                &bag_with(&[("llm.model_id", "gpt-4o")]),
                &StructuredInput::default(),
            )
            .await
            .unwrap();
        let reason = reason_of(&out);
        assert!(
            reason.starts_with("CEL eval error: no such key ("),
            "{reason}"
        );

        let out = r
            .evaluate_structured(
                &cel_call("llm.request.model == 'm'"),
                &AttributeBag::new(),
                &StructuredInput::default(),
            )
            .await
            .unwrap();
        assert!(
            reason_of(&out).contains("undeclared reference to `llm`"),
            "{out:?}"
        );
    }

    #[tokio::test]
    async fn structured_variables_count_as_present() {
        let r = CelResolver::new();
        let structured = StructuredInput::new(
            Some(Arc::new(serde_json::json!({}))),
            Some(Arc::new(serde_json::json!({}))),
        );
        let out = r
            .evaluate_structured(
                &cel_call("args.a == llm.request.b"),
                &AttributeBag::new(),
                &structured,
            )
            .await
            .unwrap();
        assert!(
            reason_of(&out).contains("present: [\"args\", \"llm\"]; missing: []"),
            "{out:?}"
        );
    }

    /// Nesting that overflows a 256 `KiB` stack without headroom, yet fits the
    /// grown segment. CEL's own variable conversion recurses at several `KiB`
    /// per level in unoptimized builds, so a much deeper document overflows
    /// even the grown segment.
    const DEEP: usize = 1_000;

    /// Evaluate `call` on 256 `KiB` threads, for both the caller and the
    /// blocking pool. The program is compiled first on a large stack, and the
    /// nested inputs are dropped there, since dropping them recurses too.
    fn evaluate_on_small_stacks(call: PdpCall, structured: StructuredInput) -> PdpDecision {
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let resolver = CelResolver::new();
                let bag = AttributeBag::new();
                let expr = call
                    .args
                    .get("expr")
                    .and_then(|expr| expr.as_str())
                    .unwrap();
                resolver
                    .get_or_compile(expr)
                    .map_err(|e| e.to_string())
                    .unwrap();
                std::thread::scope(|scope| {
                    std::thread::Builder::new()
                        .stack_size(256 * 1024)
                        .spawn_scoped(scope, || {
                            let runtime = tokio::runtime::Builder::new_current_thread()
                                .thread_stack_size(256 * 1024)
                                .build()
                                .unwrap();
                            runtime.block_on(resolver.evaluate_structured(&call, &bag, &structured))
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
        let mut doc = serde_json::json!(true);
        for _ in 0..DEEP {
            let mut level = serde_json::Map::new();
            level.insert("a".to_owned(), doc);
            doc = serde_json::Value::Object(level);
        }
        let structured = StructuredInput::new(None, Some(Arc::new(doc)));

        let out = evaluate_on_small_stacks(cel_call("has(args.a)"), structured);

        assert_eq!(out.decision, Decision::Allow, "{out:?}");
    }

    #[test]
    fn deeply_nested_call_args_evaluate_on_a_small_stack() {
        let mut nested = serde_yaml::Value::Bool(true);
        for _ in 0..DEEP {
            let mut level = serde_yaml::Mapping::new();
            level.insert("a".into(), nested);
            nested = serde_yaml::Value::Mapping(level);
        }
        let mut call = cel_call("has(resource.a)");
        call.args
            .as_mapping_mut()
            .unwrap()
            .insert("resource".into(), nested);

        let out = evaluate_on_small_stacks(call, StructuredInput::default());

        assert_eq!(out.decision, Decision::Allow, "{out:?}");
    }

    #[test]
    fn only_referenced_structured_entries_are_kept() {
        let structured = StructuredInput::new(
            Some(Arc::new(serde_json::json!({"model": "m"}))),
            Some(Arc::new(serde_json::json!({"a": 1}))),
        )
        .with_metadata(
            Arc::new(serde_json::json!({"account": {"active": true}})),
            Arc::new(serde_json::json!({"account": {"active": true}})),
            Arc::new(serde_json::json!({"account": {"source": "http"}})),
        );
        let kept = |expr: &str| {
            let program = Program::compile(expr).unwrap();
            let out = referenced_structured(&program, &structured);
            (
                out.llm_request().is_some(),
                out.args().is_some(),
                out.metadata().is_some(),
            )
        };
        assert_eq!(kept("subject.id == 'alice'"), (false, false, false));
        assert_eq!(kept("args.a == 1"), (false, true, false));
        assert_eq!(kept("metadata.account.active"), (false, false, true));
        assert_eq!(kept(".metadata.account.active"), (false, false, true));
        assert_eq!(kept("has(llm.request.model)"), (true, false, false));
        assert_eq!(
            kept("[1].all(x, x == args.a) && llm.request.model == 'm'"),
            (true, true, false)
        );
    }

    /// An expression that never reads `args` evaluates as before when
    /// structured args are present.
    #[tokio::test]
    async fn unreferenced_structured_args_do_not_change_the_decision() {
        let structured =
            StructuredInput::new(None, Some(Arc::new(serde_json::json!({"subject": "x"}))));
        let out = CelResolver::new()
            .evaluate_structured(
                &cel_call("subject.id == 'alice'"),
                &bag_with(&[("subject.id", "alice")]),
                &structured,
            )
            .await
            .unwrap();
        assert_eq!(out.decision, Decision::Allow, "{out:?}");
    }

    fn condition(args: impl Into<serde_yaml::Value>) -> PdpCall {
        PdpCall {
            dialect: PdpDialect::Cel,
            args: args.into(),
        }
    }

    fn evaluate_condition(
        resolver: &CelResolver,
        expr: &str,
        bag: &AttributeBag,
    ) -> Result<bool, String> {
        // A runtime, since the condition is evaluated on its blocking pool.
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a test runtime")
            .block_on(resolver.evaluate_condition(
                &condition(expr),
                bag,
                &StructuredInput::default(),
            ))
            .map_err(|e| e.to_string())
    }

    #[test]
    fn a_condition_names_the_variables_it_reads() {
        let r = CelResolver::new();
        let variables = |expr: &str| r.condition_variables(&condition(expr)).unwrap();

        assert_eq!(
            variables("'x-api-key' in http.request_headers && http.method == 'GET'"),
            ["http"]
        );
        assert_eq!(variables("subject.id == http.host"), ["http", "subject"]);
        assert_eq!(
            variables("http.request_headers.exists(h, h == 'a')"),
            ["http"]
        );
        // A leading dot is the same variable, so it cannot hide one.
        assert_eq!(variables(".subject.id == 'alice'"), ["subject"]);
        assert!(variables("true").is_empty());
    }

    #[test]
    fn an_invalid_condition_is_refused_at_load() {
        let r = CelResolver::new();
        let step_args: serde_yaml::Value = serde_yaml::from_str("expr: 'true'").unwrap();
        for args in [
            serde_yaml::Value::Null,
            true.into(),
            "".into(),
            "  \n".into(),
            step_args,
        ] {
            let error = r.condition_variables(&condition(args)).unwrap_err();
            assert!(error.contains("non-empty CEL expression string"), "{error}");
        }

        let error = r
            .condition_variables(&condition("http.method =="))
            .unwrap_err();
        assert!(error.contains("CEL compile error"), "{error}");

        let full = CelResolver::new().with_max_cache_entries(0);
        let error = full.condition_variables(&condition("true")).unwrap_err();
        assert!(error.contains("cache full"), "{error}");
    }

    #[test]
    fn a_condition_is_true_or_false() {
        let r = CelResolver::new();
        let bag = bag_with(&[("http.request_headers.x-api-key", "k")]);

        let present = "'x-api-key' in http.request_headers";
        assert_eq!(evaluate_condition(&r, present, &bag), Ok(true));
        let absent = "'authorization' in http.request_headers";
        assert_eq!(evaluate_condition(&r, absent, &bag), Ok(false));
    }

    #[tokio::test]
    async fn a_condition_reads_structured_input() {
        let structured = StructuredInput::new(None, Some(Arc::new(serde_json::json!({"n": [1]}))));
        let result = CelResolver::new()
            .evaluate_condition(
                &condition("args.n[0] == 1"),
                &AttributeBag::new(),
                &structured,
            )
            .await;
        assert!(matches!(result, Ok(true)), "{result:?}");
    }

    /// `on_error: allow` would otherwise turn each of these into a chosen branch.
    #[test]
    fn a_condition_without_a_boolean_result_is_an_error_whatever_on_error_says() {
        let bag = bag_with(&[("http.request_headers.x-api-key", MARKER)]);
        for on_error in [OnError::Deny, OnError::Allow] {
            let r = CelResolver::new().with_on_error(on_error);
            for (expr, expected) in [
                ("http.request_headers.missing == 'a'", "no such key"),
                ("subject.id == 'alice'", "undeclared reference to `subject`"),
                (
                    "http.request_headers['x-api-key']",
                    "must return bool, got string",
                ),
                ("http.method ==", "CEL compile error"),
            ] {
                let error = evaluate_condition(&r, expr, &bag).unwrap_err();
                assert!(error.contains(expected), "{expr}: {error}");
                assert!(!error.contains(MARKER), "{expr}: {error}");
            }
        }
    }

    /// CEL defines `&&` and `||` so that an operand that settles the result
    /// hides an error in the other, in either order.
    #[test]
    fn a_settled_condition_hides_an_error_in_the_other_operand() {
        let r = CelResolver::new();
        let bag = bag_with(&[("http.method", "GET")]);
        let error = "http.missing == 'a'";
        for (expr, expected) in [
            (format!("http.method == 'GET' || {error}"), Some(true)),
            (format!("{error} || http.method == 'GET'"), Some(true)),
            (format!("{error} && http.method == 'POST'"), Some(false)),
            (format!("{error} && http.method == 'GET'"), None),
            (format!("{error} || http.method == 'POST'"), None),
        ] {
            assert_eq!(evaluate_condition(&r, &expr, &bag).ok(), expected, "{expr}");
        }
    }

    #[test]
    fn a_condition_calls_host_functions() {
        let r = CelResolver::new()
            .with_functions(|ctx| ctx.add_function("is_get", |m: Arc<String>| *m == "GET"))
            .unwrap();
        let bag = bag_with(&[("http.method", "GET")]);
        assert_eq!(
            evaluate_condition(&r, "is_get(http.method)", &bag),
            Ok(true)
        );
    }

    #[test]
    fn error_categories_keep_only_policy_names() {
        let program = Program::compile("f(x) && y.method()").unwrap();
        let refs = program.references();
        let secret = || Value::from(MARKER.to_owned());
        let cases = [
            (
                ExecutionError::undeclared_reference("x"),
                "undeclared reference to `x`",
            ),
            (
                ExecutionError::undeclared_reference(MARKER),
                "undeclared reference to",
            ),
            (
                ExecutionError::function_error("f", MARKER),
                "error in function `f`",
            ),
            (
                ExecutionError::function_error(MARKER, MARKER),
                "error in function",
            ),
            (ExecutionError::no_such_key(MARKER), "no such key"),
            (
                ExecutionError::NotSupportedAsMethod {
                    method: "method".to_owned(),
                    target: secret(),
                },
                "method `method` not supported on string",
            ),
            (
                ExecutionError::ValuesNotComparable(secret(), Value::from(1_i64)),
                "string can not be compared to int",
            ),
            (
                ExecutionError::UnsupportedIndex(secret(), Value::from(vec![secret()])),
                "cannot use string to index list(1)",
            ),
            (
                ExecutionError::UnexpectedType {
                    got: MARKER.to_owned(),
                    want: MARKER.to_owned(),
                },
                "unexpected type",
            ),
            (
                ExecutionError::InternalError(MARKER.to_owned()),
                "internal error",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(eval_error_category(&error, &refs), expected);
        }
    }

    /// A bag key below `args` that splits into `segments` dotted names.
    fn dotted_args_key(segments: usize) -> String {
        format!("args.{}z", "a.".repeat(segments - 2))
    }

    fn denied_too_deep(out: &PdpDecision) -> bool {
        matches!(
            &out.decision,
            Decision::Deny { rule_source, .. } if rule_source == INPUT_TOO_DEEP_CODE
        )
    }

    /// One shallow member name holding 100k dots passes the structured-depth
    /// check. Split into a 100k-level tree, it overflowed the stack and aborted
    /// the process. It denies instead, even under `on_error: allow`, on a
    /// runtime as a host would run it.
    #[test]
    fn a_key_with_too_many_dotted_segments_denies_without_overflowing() {
        let mut bag = AttributeBag::new();
        bag.set(dotted_args_key(100_000), 1_i64);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let out = runtime
            .block_on(async move {
                tokio::spawn(async move {
                    CelResolver::new()
                        .with_on_error(OnError::Allow)
                        .evaluate(&cel_call("true"), &bag)
                        .await
                })
                .await
                .expect("the evaluation task must not die")
            })
            .unwrap();
        assert!(denied_too_deep(&out), "{out:?}");
    }

    #[tokio::test]
    async fn a_key_may_split_into_as_many_segments_as_structured_input_nests() {
        let r = CelResolver::new();
        for (segments, too_deep) in [
            (MAX_STRUCTURED_DEPTH, false),
            (MAX_STRUCTURED_DEPTH + 1, true),
        ] {
            let mut bag = AttributeBag::new();
            bag.set(dotted_args_key(segments), 1_i64);
            let out = r.evaluate(&cel_call("true"), &bag).await.unwrap();
            assert_eq!(denied_too_deep(&out), too_deep, "{segments}: {out:?}");
        }
    }

    #[test]
    fn a_condition_errors_on_a_key_with_too_many_dotted_segments() {
        let mut bag = AttributeBag::new();
        bag.set(dotted_args_key(MAX_STRUCTURED_DEPTH + 1), 1_i64);
        let error = evaluate_condition(&CelResolver::new(), "true", &bag).unwrap_err();
        assert!(error.contains("nests deeper"), "{error}");
    }

    /// A header name is one segment, however many dots it holds.
    #[tokio::test]
    async fn a_dotted_header_name_is_not_too_deep() {
        let mut bag = AttributeBag::new();
        bag.set(
            format!(
                "http.request_headers.{}z",
                "a.".repeat(MAX_STRUCTURED_DEPTH)
            ),
            "1",
        );
        let out = CelResolver::new()
            .evaluate(&cel_call("true"), &bag)
            .await
            .unwrap();
        assert_eq!(out.decision, Decision::Allow, "{out:?}");
    }

    #[tokio::test]
    async fn a_comprehension_past_the_iteration_budget_denies_under_on_error_allow() {
        let out = CelResolver::new()
            .with_on_error(OnError::Allow)
            .evaluate_structured(
                &cel_call("args.items.all(x, args.items.all(y, y == 1))"),
                &AttributeBag::new(),
                &items_input(1_000),
            )
            .await
            .unwrap();
        assert!(
            denied_with(&out, EVALUATION_BUDGET_EXCEEDED_CODE),
            "a million iterations must exceed the default budget: {out:?}"
        );
        assert!(!out.cacheable, "a budget deny is not cached");
    }

    #[tokio::test]
    async fn a_comprehension_within_a_configured_budget_evaluates() {
        let yaml = serde_yaml::from_str("kind: cel\nmax_iterations: 2000000\n").unwrap();
        let out = CelResolver::from_config(&yaml)
            .unwrap()
            .evaluate_structured(
                &cel_call("args.items.all(x, args.items.all(y, y == 1))"),
                &AttributeBag::new(),
                &items_input(1_000),
            )
            .await
            .unwrap();
        assert_eq!(out.decision, Decision::Allow, "{out:?}");
    }

    #[test]
    fn a_condition_past_the_iteration_budget_errors() {
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "alice");
        let resolver = CelResolver::new().with_max_iterations(NonZeroU64::new(2).unwrap());
        let error = evaluate_condition(&resolver, "[1, 2, 3].all(x, x > 0)", &bag).unwrap_err();
        assert!(error.contains("budget"), "{error}");
        assert!(
            evaluate_condition(&resolver, "[1, 2].all(x, x > 0)", &bag).unwrap(),
            "two iterations fit a budget of two"
        );
    }

    #[test]
    fn a_condition_past_the_iteration_budget_raises_the_budget_alarm() {
        let bag = AttributeBag::new();
        let resolver = CelResolver::new().with_max_iterations(NonZeroU64::new(2).unwrap());
        let alarms = resolver.evaluation_slots.alarms();
        evaluate_condition(&resolver, "[1, 2, 3].all(x, x > 0)", &bag).unwrap_err();
        assert!(
            !alarms.admit_budget_alarm(),
            "the overrun already raised this interval's budget alarm"
        );

        let idle = CelResolver::new().evaluation_slots.alarms();
        assert!(idle.admit_budget_alarm(), "no overrun, no alarm raised yet");
    }

    #[test]
    fn from_config_rejects_a_zero_or_non_integer_limit() {
        for yaml in [
            "kind: cel\nmax_iterations: 0\n",
            "kind: cel\nmax_iterations: lots\n",
            "kind: cel\nmax_concurrent_evaluations: 0\n",
            "kind: cel\nmax_concurrent_evaluations: -1\n",
        ] {
            let value: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
            assert!(
                matches!(
                    CelResolver::from_config(&value),
                    Err(BuildError::ConfigShape(m)) if m.contains("positive integer")
                ),
                "{yaml}"
            );
        }
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn an_evaluation_whose_caller_gave_up_holds_its_slot_until_it_stops() {
        let release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let gate = Arc::clone(&release);
        let resolver = CelResolver::new()
            .with_on_error(OnError::Allow)
            .with_max_concurrent_evaluations(NonZeroUsize::new(1).unwrap())
            .with_functions(move |ctx| {
                let gate = Arc::clone(&gate);
                ctx.add_function("hold", move || -> bool {
                    let (released, wake) = &*gate;
                    let released = wake
                        .wait_while(released.lock().unwrap(), |released| !*released)
                        .unwrap();
                    *released
                })
            })
            .unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (timed_out, refused, condition, after_release) = runtime.block_on(async {
            let bag = bag_with(&[("subject.id", "alice")]);
            let timed_out = tokio::time::timeout(
                std::time::Duration::from_millis(50),
                resolver.evaluate(&cel_call("hold()"), &bag),
            )
            .await
            .is_err();
            let refused = resolver.evaluate(&cel_call("true"), &bag).await.unwrap();
            let condition = resolver
                .evaluate_condition(&condition("true"), &bag, &StructuredInput::default())
                .await;
            *release.0.lock().unwrap() = true;
            release.1.notify_all();
            let mut after_release = resolver.evaluate(&cel_call("true"), &bag).await.unwrap();
            for _ in 0..200 {
                if after_release.decision == Decision::Allow {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                after_release = resolver.evaluate(&cel_call("true"), &bag).await.unwrap();
            }
            (timed_out, refused, condition, after_release)
        });
        assert!(timed_out, "the held evaluation outlives its caller");
        assert!(
            denied_with(&refused, EVALUATION_CAPACITY_EXCEEDED_CODE),
            "the abandoned evaluation still holds the only slot: {refused:?}"
        );
        assert!(!refused.cacheable, "a capacity deny is not cached");
        assert!(
            matches!(&condition, Err(PdpError::Dispatch(m)) if m.contains("too many")),
            "a condition errors while the slot is held: {condition:?}"
        );
        assert_eq!(
            after_release.decision,
            Decision::Allow,
            "the slot frees once the evaluation returns: {after_release:?}"
        );
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn an_evaluation_stops_when_its_caller_gives_up() {
        let ticks = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&ticks);
        let resolver = CelResolver::new()
            .with_max_iterations(NonZeroU64::MAX)
            .with_functions(move |ctx| {
                let counter = Arc::clone(&counter);
                ctx.add_function("tick", move |_y: i64| -> bool {
                    counter.fetch_add(1, Ordering::Relaxed);
                    true
                })
            })
            .unwrap();
        let structured = items_input(20_000);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (timed_out, after_timeout, later) = runtime.block_on(async {
            let call = cel_call("args.items.all(x, args.items.all(y, tick(y)))");
            let timed_out = tokio::time::timeout(
                std::time::Duration::from_millis(300),
                resolver.evaluate_structured(&call, &AttributeBag::new(), &structured),
            )
            .await
            .is_err();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let after_timeout = ticks.load(Ordering::Relaxed);
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            (timed_out, after_timeout, ticks.load(Ordering::Relaxed))
        });
        runtime.shutdown_background();
        assert!(timed_out, "the caller must give up first");
        assert_eq!(
            later,
            after_timeout,
            "the evaluation ran {} more iterations after its caller gave up",
            later - after_timeout
        );
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// Structured `args` holding `{"items": [1, 1, ...]}` with `len` items.
    fn items_input(len: usize) -> StructuredInput {
        let items = vec![serde_json::json!(1); len];
        StructuredInput::new(None, Some(Arc::new(serde_json::json!({ "items": items }))))
    }

    fn denied_with(out: &PdpDecision, code: &str) -> bool {
        matches!(&out.decision, Decision::Deny { rule_source, .. } if rule_source == code)
    }
}
