// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// CEL decision point: a `PdpResolver` over the `cel` (Common Expression
// Language) interpreter.
//
// # Where this lives in the stack
//
//   APL evaluator (praxis-policy-apl-core)
//        │  `cel: { expr: "..." }` step
//        ▼
//   PdpRouter (praxis-policy-apl-runtime)        — dispatches by dialect (PdpDialect::Cel)
//        │  resolver.evaluate(call, bag)
//        ▼
//   CelResolver                 — THIS CRATE
//        │  bag → CEL activation, compile-once / eval-many
//        ▼
//   cel::Program::execute       — clarkmcc's CEL interpreter
//
// # Inputs (`PdpCall.args`)
//
// APL routes call CEL like:
//
// ```yaml
// policy:
//   - cel:
//       expr: |
//         subject.id in ["alice", "bob"]
//         && delegation.depth <= 2
//         && !("compensation" in session.labels)
//     on_deny:
//       - deny("cel policy denied access")
//     on_allow:
//       - taint(audit_pass, session)
// ```
//
// Required key: `expr` (a string). Any other keys in `args` (e.g.
// `resource`, `context`) are surfaced to the expression as additional
// top-level CEL variables, mirroring how `cedar:` exposes resource/context.
//
// The canonical step form is the block-map shown above (`cel: { expr:
// "..." }`); it's what the integration tests and most policies use. The
// parser also accepts the call form `cel:(expr: "...")` — both compile to
// the same `PdpCall`. Prefer the map form in new policy: it reads cleanly
// when the `expr` spans multiple lines.
//
// # The attribute vocabulary (bag → CEL activation)
//
// APL's `AttributeBag` is a flat namespace of dotted keys
// (`subject.id`, `role.hr`, `delegation.depth`, `session.labels`). The
// resolver rebuilds those into nested CEL maps so authors write natural
// field selection:
//
//   - `subject.id`          → string         `subject.id == "alice"`
//   - `role.hr` (=true)      → bool           `role.hr`
//   - `delegation.depth`     → int            `delegation.depth <= 2`
//   - `session.labels`       → list(string)   `"PII" in session.labels`
//   - `intent.confidence`    → double         `intent.confidence > 0.9`
//
// Structured input adds native JSON values. `llm.request` holds the parsed
// request document when the host supplies one, and structured `args` on a
// tool route replaces the flattened `args` namespace. Lists keep their order,
// duplicates, and number types, and an explicit `null` is a present field.
//
// See `activation::bag_to_context` for the exact mapping and the
// leaf-vs-namespace collision rule.
//
// # Decision contract
//
// The expression MUST evaluate to a boolean. `true → Allow`,
// `false → Deny`. A non-boolean result, an undeclared-variable reference,
// a compile error, or any other evaluation error is **fail-closed → Deny**
// with the cause in `PdpDecision.diagnostics` (matches APL's PDP
// fail-closed default). Operators can flip a *runtime* error
// (undeclared variable, type error, non-boolean) to allow-through via
// `on_error: allow` in the PDP config block, but the default is `deny`.
// Compile and host function-registration errors are never flippable —
// see `resolver::OnError`.
//
// "Non-boolean" means the expression's top-level value is anything other
// than `true`/`false`. Common author mistakes:
//
//   - `subject.id`                  → a string  → degenerate → Deny
//   - `delegation.depth`            → an int    → degenerate → Deny
//   - `subject.roles`               → a list    → degenerate → Deny
//   - `has(session.token) ? 1 : 0`  → an int    → degenerate → Deny
//
// Note CEL `null` is its own value, distinct from `false`: an expression
// that yields `null` (e.g. an optional field selected without a guard) is
// non-boolean and therefore Deny under the default — it is NOT treated as
// a `false` policy decision. Guard optional fields with `has(...)` and
// compare explicitly (`has(role.reader) && role.reader`) so the result is
// always a real boolean.
//
// # Conditions
//
// `when: { cel: "..." }` uses the same language, but its value is the bare
// expression string and its result chooses whether steps run rather than
// allowing or denying. Anything other than `true` or `false` is an error, and
// `on_error: allow` does not change that.
//
// What a condition reads depends on where it sits. In `authorization:` it
// reads what a `cel:` step reads, `subject` and `args` included. In
// `authentication:` it runs before any identity exists and reads only `http`,
// so `subject.id` there fails the load. Neither form takes the extra YAML
// arguments a standalone `cel:` step can pass.
//
// # CEL vs Cedar (which backend?)
//
// Reach for **cel** when the decision is a self-contained boolean
// predicate over the common attribute vocabulary, authored inline in the
// route YAML, with no external policy store — relevance / consistency /
// lightweight ABAC. Reach for **cedar / opa** when policy
// lives outside the route (versioned/signed policy sets, central
// management) or needs the full entity/relationship model. CEL trades
// Cedar's policy-set machinery for zero-glue, in-line expressiveness.
//
// # Synchronous interpreter, evaluated off the async worker
//
// The CEL interpreter is synchronous and side-effect-free — no network,
// no I/O, no async. That's deliberate: attribute resolution and any
// side-effecting work (remote lookups, credential exchange) belong in APL
// plugin steps that populate the bag *before* the `cel:` step runs.
//
// Its cost grows with the expression and the input, and a macro such as
// `exists` or `map` can walk a large client-supplied list. So when
// `praxis-policy-orchestration`'s `tokio` feature is in effect (the policy
// `tokio` feature enables it, as can any other crate in the build) and a
// runtime drives the call, the resolver runs each evaluation on the blocking
// pool and awaits the result, which keeps the calling worker free for other
// requests and lets the executor's per-handler timeout fire on time. Otherwise
// it evaluates inline, and a timeout is checked once it returns: under the
// `*_blocking` methods, which drive the call on the calling thread, and on a
// Tokio worker when the feature is not in effect, where it blocks the worker.
//
// A blocking evaluation that has started cannot be cancelled. When its caller
// times out, it runs to completion and its result is discarded. Custom
// functions registered via `CelResolver::with_functions` run on every
// evaluation, so they should stay pure and fast. A panic in one fails the
// evaluation closed whatever `on_error` says.
//
// # Compile cache
//
// Each distinct `expr` string compiles to a `cel::Program` exactly once;
// the resolver caches programs keyed by source string and reuses them on
// every subsequent call. Because APL compiles route YAML once at config
// load, a given route's `cel:` expression compiles a single time over the
// process lifetime.

//! CEL decision point, over the `cel` interpreter.
//!
//! Serves a route's `cel:` step. Compiles the expression once, caches it under
//! a bounded cap, and evaluates it against the attribute bag. A non-boolean
//! result is a policy error rather than a permit.

/// Exposes the attribute bag to the expression as CEL variables.
pub mod activation;
/// Errors raised while compiling or evaluating an expression.
pub mod error;
/// Constructs the resolver from configuration.
pub mod factory;
/// The `PdpResolver` implementation, including the compile cache.
pub mod resolver;

pub use error::BuildError;
pub use factory::CelPdpFactory;
pub use resolver::{CelResolver, OnError};
