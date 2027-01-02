# Agent Guidance

This file provides guidance to coding agents when
working with code in this repository.

AI tools may assist with implementation, but do not
add Claude or another AI tool as a commit
collaborator, co-author, or signatory. Commit
sign-off belongs to the human contributor responsible
for the change.

## Commits

Use short Conventional Commit subjects. Always create commits with `-s` so
the responsible human contributor signs off. Do not add AI tool trailers.

## Requirements

- Rust stable 1.92+ (development toolchain pinned in `rust-toolchain.toml`)
- No nightly required (formatting uses stable)

## Quick Reference

```console
make check          # type-check both feature sets (never links)
make check-crypto-consumer  # standalone backend composition and reports
make build          # workspace build (debug)
make test           # all workspace tests (two passes)
make test-integration  # integration + resilience + security suites
make test-resilience   # resilience suite only
make test-security     # security suite only
make lint           # fmt --check + clippy -D warnings
make lint-extra     # typos + taplo fmt --check
make audit          # cargo deny check
make coverage       # line coverage gated at 96%
make coverage-lcov  # same gate, plus an lcov.info artifact
make doc            # rustdoc with -D warnings
make ci             # lint + test (what CI runs)
make setup-hooks    # install pre-commit hook
```

Run a single test:

```console
cargo test -p praxis-policy-core --lib -- test_name
```

## Architecture

Cargo workspace implementing a policy engine for
AI agent traffic. The engine decides who may call
which tool, what data comes back, and where that
data goes next.

**Crate layout:**

```text
crates/
  ppe           facade crate (praxis-policy), re-exports
  ppe-core      config, context, extensions, hooks,
                identity, delegation, elicitation
  ppe-orchestration  async branch concurrency
  ppe-apl-core  policy language parser + evaluator
  ppe-apl-cmf   Common Message Format transforms
  ppe-apl-runtime  host runtime, plugin invokers,
                   route handler, session management
  ppe-pdp-diff  differential tests across cedar/cel/opa
  ppe-benches   criterion benches, not a default member

  builtins      the nine bundled extensions, one
                Cargo feature each:
                  plugins::  identity_jwt, identity_api_key,
                             identity_kubernetes,
                             delegator_oauth, elicitation_ciba
                  pdps::     cedar_direct, cel, opa
                  session::  valkey
                  secrets::  vault

reference/
  plugins/      pii-scanner, audit-logger,
                transcript-scanner (examples)

tests/          suites, second test pass only
  integration   demo scenarios via the reference host,
                live mode (env-gated)
  resilience    dependency failure, concurrency
  security      adversarial inputs
  utils         reference host, scripted IdP, fixtures

verification/   proofs, see its README.md
  verus         tools that run the proofs
  dispatch-checker  compares a recorded call with what
                    PPE allowed (own workspace)
  models        TLA+ model of session labels
  broken        broken versions that must be rejected
```

**Dependency flow:**

```text
ppe (facade)
 -> ppe-apl-runtime -> ppe-apl-cmf -> ppe-apl-core
 -> ppe-orchestration
 -> ppe-core
```

## Conventions

Before reviewing or changing code, open and read the
[development conventions](docs/dev/conventions.md) in this working session,
then follow them. The repository-specific decisions below take precedence
over the shared style recommendations.

### Deliberate divergences from conventions template

These are settled decisions, not a backlog:

- **rustfmt**: stable-only, `max_width = 100` (not
  nightly, not 120)
- **30+ clippy lints at `allow`**: documented in
  `Cargo.toml` with per-group rationale. Do not
  change without reviewer approval.
- **No `panic = "abort"`**: this is a library; abort
  would take the host process down on a recoverable
  policy panic
- **`elided_lifetimes_in_paths`,
  `single_use_lifetimes` at `allow`**: style
  items that do not affect runtime behavior
- **`mod.rs` module style**: several module
  directories use `mod.rs`, including every group and
  extension in `crates/builtins`; not switching to
  file-adjacent style

### File headers

Every source file starts with:

```rust
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors
```

No author lines, no path lines.

### Lint rules

- Do not add new violations of a non-enforced lint
- Suppress lints at the narrowest scope, with a
  `reason`
- `[workspace.lints]` in `Cargo.toml` is the
  authority
- `dead_code` is denied. Keep an unused public item
  only with a reason that names the host or other
  out-of-tree caller. Do not silence it for future
  work; delete the item.

### Tests

Two test passes: default features, then the RustCrypto
`WORKSPACE_TEST_FEATURES` set. `--all-features` is not
used: it would select both crypto backends. FIPS runs in
its own targets, `make test-fips-no-provider` and `make
test-fips-provider`. The facade's builtin tests are
feature-gated, so dropping either pass hides tests.

The Valkey session store tests are `#[ignore]`-gated
and need `VALKEY_TEST_URL` set to run against a real
server. `make coverage` runs them with
`VALKEY_TESTS_OPTIONAL=1` so they skip gracefully.

The suites under `tests/` skip their `#[ignore]`d
`scenarios::live` tests unless `VALKEY_TEST_URL`,
`PPE_KEYCLOAK_URL` or `VAULT_*` is set. A test for an
open defect is `known_gap_*` with
`#[should_panic(expected = "known gap #<issue>")]`.
See `docs/content/guides/testing.md`, Integration suites.

Prefer one test binary per concern over many small
ones. Cargo builds one binary per `tests/*.rs`, and a
`tests/<dir>/main.rs` harness that gathers related
cases links once instead of a dozen times.

While iterating:

- Use `make check` for fast compile-time feedback.
- Run tests for affected crates:
  `cargo nextest run -p <crate> --lib`.
- Reserve full workspace test runs for commit boundaries.

Newly linked test binaries may be delayed by endpoint
security. The test workflow above helps mitigate this issue.

## Supply Chain

```console
make audit          # cargo deny check
make publish-dry    # package without uploading
```

`deny.toml` has MPL-2.0 in the license allow-list
(for a dev-only HTTP mocking crate) and advisory
ignores for dev-only transitive dependencies.
