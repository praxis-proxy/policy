# Benchmark suite (issue [#19](https://github.com/praxis-proxy/policy/issues/19))

This document is the acceptance write-up for the Criterion suite under
`crates/ppe-benches/` (`ppe-benches`). It records **how to run**, **what each target
measures**, **CI policy**, and **baseline / profile** results.

To run the suite rather than read its results, see
[Benchmarks](../content/reference/benchmarks.md).

**Framework:** Criterion **0.7** (`html_reports`, `async_tokio`).

## Framework choice

**Criterion only** (with `async_tokio`). One framework keeps the suite
runnable and comparable over time; mixing Divan / iai / ad-hoc `Instant`
instrumentation on the request path was rejected for this ticket.

## What is in scope

The hot path is `PolicyEngine::invoke_named` (and, for PDP microbenches,
`PdpResolver::evaluate`). **Out of scope:** Praxis HTTP, Pingora, JWKS,
upstream I/O, Valkey.

YAML parse, Cedar compile, and APL visitor annotation run in **setup**,
never inside Criterion iters. Compile cost matters at load, not per request.

## Targets

| Target | Ticket axis | What it isolates |
|--------|-------------|------------------|
| `hook_overhead` | Time — plugin dispatch | N no-op plugins, sequential + concurrent modes, no APL/PDP |
| `full_decision` | Time — full decision; eval vs dispatch | APL `plugin_only` / `cedar_only` / `plugin_then_cedar` |
| `throughput` | Throughput | Concurrent Tokio callers; YAML `mode: concurrent` |
| `pdp_cost` | Per-PDP cost | Cedar / CEL / OPA `evaluate` only |
| `memory` | Memory | Session taint; policy-size decision sweep; optional dhat |
| `heap_profile` | Memory (bytes) | Per-decision alloc + policy-size footprint (`dhat-heap`) |
| `dpop` | Time — `DPoP` proof check | What `DPoP` adds to a request: the proof check, and recording its `jti` in the in-memory replay store |
| `basic_verify` | Time — `identity/basic` per request | Credential decode, the `.htpasswd` index probe at two directory sizes, and the password verify per hashing scheme, for a known user and an unknown one |

Criterion’s console/HTML report mean / median / slope. It does **not** print
p95/p99 by default. Benches use `SamplingMode::Flat` so each sample runs the
same iteration count; `bench_percentiles.py` divides `sample_time / iters` and
takes p50/p95/p99 across those sample means. After a bench run:

```bash
make bench-percentiles
# → python3 tools/bench_percentiles.py  (reads target/criterion/**/new/sample.json)
```

## How to run

```bash
# Full suite (on demand)
make bench
# equivalent:
cargo bench -p ppe-benches

# One target
cargo bench -p ppe-benches --bench full_decision
cargo bench -p ppe-benches --bench pdp_cost

# Percentiles for docs / review
make bench-percentiles

# Heap bytes (requires dhat-heap)
make bench-heap
```

### CPU profile (flamegraph)

```bash
# Linux with perf (not WSL2). Build with symbols, then profile the binary:
#   CARGO_PROFILE_BENCH_DEBUG=1 RUSTFLAGS='-C force-frame-pointers=yes'
#   cargo bench -p ppe-benches --bench full_decision --no-run
# Direct binary run needs --bench or Criterion stays in test mode:
BIN=target/release/deps/full_decision-*
perf record -g -F 99 -o perf.data -- \
  $BIN --bench cedar_only --warm-up-time 1 --measurement-time 8 --sample-size 25
perf script | inferno-collapse-perf | inferno-flamegraph > flamegraph.svg
```

The SVG is not checked in. A flamegraph is a point-in-time capture and goes
stale as soon as the hot path changes, so regenerate it with the recipe above
rather than reading a stored one. The distilled result is under **CPU profile
findings**.

On hosts without `perf`, the Criterion differential table under **CPU profile
findings** remains a useful cross-check.

### Memory profile (dhat)

```bash
# Criterion memory target (optional allocator; wall-clock not comparable)
cargo bench -p ppe-benches --features dhat-heap --bench memory

# Isolated per-decision + policy-size footprint (preferred for byte numbers)
make bench-heap
# → prints per_decision_bytes and max_bytes vs policy count; writes
#    dhat-heap-per-decision.json and dhat-heap-policy-{1,10,50}.json
```

Cargo runs bench binaries from the package root, so every dhat JSON lands in
`crates/ppe-benches/`, not the workspace root. They are gitignored.

`session_append_one` reseeds the store to exactly `n_labels` every iteration
(`iter_batched` setup) and reports `Throughput::Elements(1)`. The row includes
runtime entry overhead (`block_on`); compare shape against `session_load_labels`,
not absolute nanoseconds.

## CI decision (acceptance criterion)

| Question | Decision |
|----------|----------|
| Do benchmarks gate CI / PRs? | **No.** |
| Why? | Wall-clock p99 on shared runners is noise-dominated; a flaky gate trains people to ignore red CI. |
| What *does* CI do? | `make lint` runs workspace `clippy --all-targets` plus `clippy -p ppe-benches --features dhat-heap` so every `[[bench]]` (including `heap_profile`) compiles. `make coverage` excludes `ppe-benches` from the floor. |
| Is `make bench` part of `make ci`? | **No.** Documented on-demand only. |
| If we ever gate later | Prefer a relative regression threshold ≥ **15–20%** on p50 (not p99) against a stored baseline on dedicated hardware — not default GitHub-hosted runners. |

## Baseline numbers

Captured locally on the hardware below. Do **not** treat GitHub-hosted CI
runners as a source of truth for these numbers.

### Hardware (record when capturing)

| Field | Value |
|-------|-------|
| Date | 2026-08-26 |
| Host | WSL2 (`C-PF4TF3ED`) |
| CPU | AMD Ryzen 7 PRO 7840HS (8c/16t) |
| Cores / threads | 8 / 16 |
| RAM | 30 GiB (WSL2) |
| OS | Linux 6.18 (WSL2 on Windows 10) |
| `rustc` | 1.96.0 (ac68faa20 2026-05-25) |
| Profile | Criterion default (release for benches) |

> Re-run `make bench` on bare metal and replace this table if you need
> numbers for release notes — WSL2 adds scheduler noise.

### Latency (p50 / p95 / p99)

Derived with `tools/bench_percentiles.py` from Criterion `sample.json`
(`Flat` sampling: `time_per_iter = sample_time / iters` per sample; percentiles
are across sample means). Means included for comparison. Re-run `make bench`
before refreshing these numbers.

| Bench | p50 | p95 | p99 | mean | notes |
|-------|-----|-----|-----|------|-------|
| `hook_overhead/empty_registry` | 270 ns | 278 ns | 284 ns | 272 ns | floor: invoke with no plugins |
| `hook_overhead/sequential/1` | 1.04 µs | 1.11 µs | 1.16 µs | 1.06 µs | real plugin dispatch (fixed hook name) |
| `hook_overhead/sequential/4` | 2.88 µs | 3.01 µs | 3.23 µs | 2.90 µs | |
| `hook_overhead/sequential/16` | 8.48 µs | 8.95 µs | 9.11 µs | 8.55 µs | |
| `hook_overhead/concurrent/1` | 39.8 µs | 44.9 µs | 49.0 µs | 40.4 µs | concurrent-mode executor cost |
| `hook_overhead/concurrent/4` | 46.9 µs | 50.2 µs | 53.1 µs | 47.2 µs | |
| `hook_overhead/concurrent/16` | 70.7 µs | 73.5 µs | 77.3 µs | 70.5 µs | |
| `full_decision/plugin_only` | 5.75 µs | 6.03 µs | 6.29 µs | 5.78 µs | APL + noop plugin |
| `full_decision/cedar_only` | 57.5 µs | 59.1 µs | 63.3 µs | 57.6 µs | APL + Cedar |
| `full_decision/plugin_then_cedar` | 59.9 µs | 62.1 µs | 65.7 µs | 60.2 µs | operator shape |
| `pdp_cost/cel_evaluate` | 7.27 µs | 7.78 µs | 8.34 µs | 7.32 µs | `evaluate` only |
| `pdp_cost/cedar_evaluate` | 40.3 µs | 43.6 µs | 44.8 µs | 40.4 µs | |
| `pdp_cost/opa_evaluate` | 47.0 µs | 50.0 µs | 50.8 µs | 46.5 µs | |

### Throughput

32 concurrent Tokio callers per sample (Criterion `thrpt`). Percentiles are
**per burst** (not per single decision).

| Bench | tasks | p50 / burst | p95 | p99 | elems/s (approx) | notes |
|-------|-------|-------------|-----|-----|------------------|-------|
| `throughput/plugins_concurrent_mode` | 32 | 148 µs | 153 µs | 156 µs | ~216 Kelem/s | plugins only, concurrent mode |
| `throughput/apl_yaml_mode_concurrent` | 32 | 241 µs | 314 µs | 352 µs | ~131 Kelem/s | YAML `mode: concurrent` |
| `throughput/apl_plugin_then_cedar` | 32 | 609 µs | 640 µs | 803 µs | ~52 Kelem/s | APL plugin → Cedar |

### Memory / session

| Bench | input | p50 (approx) | observation |
|-------|-------|--------------|-------------|
| `memory/session_load_labels` | 8 / 64 / 512 | 115 ns / 1.58 µs / 12.8 µs | scales with label cardinality |
| `memory/session_append_one` | 8 / 64 / 512 | superseded, see below | reseed each iter; includes `block_on` overhead |
| `memory/session_snapshot` | 10 / 100 / 1000 | 844 ns / 10.6 µs / 115 µs | scales with session count |
| `memory/full_decision_with_session_id` | — | 88.4 µs (p50) | `YAML_PLUGIN_THEN_CEDAR` + session hydrate/persist |
| `memory/policy_size_decision` | 1 / 10 / 50 policies | 58.2 / 67.0 / 103 µs | decision latency vs Cedar rule count |

The `session_append_one` numbers previously recorded here (~0.46 / 2.1 / 16 µs)
grew roughly 35x from 8 to 512 labels. The bench cannot produce that shape: the
reseed moved into the `iter_batched` setup closure, which Criterion does not
time, and appending one label is constant work regardless of how many are
already present. The row needs a re-capture on the reference host. Both other
session rows still scale with their input and are unaffected.

### `DPoP` proof check

What a `DPoP`-bound request adds to `identity/jwt`, on top of validating the
access token (praxis-proxy/policy#204). Captured 2026-10-17 with
`cargo bench -p ppe-benches --bench dpop` on an Apple M2 Max (12 cores,
64 GiB, macOS 26.6.2), `rustc` 1.96.0.

| Benchmark | Median | What it measures |
|---|---|---|
| `dpop/verify_proof` | 49.5 µs | Decode, `typ`, `jwk` thumbprint, ES256 signature, `htm`/`htu`/`iat`/`ath` |
| `dpop/replay_guard_first_use` | 0.30 µs | Recording a proof id in `InMemoryReplayGuard`, steady state |

The ES256 signature check dominates. The cost applies only to issuers with
`dpop.mode` set to `optional` or `required`, and only to bound tokens; with the
default `off` there is none.

### Basic credential check

What `identity/basic` costs on every request. Basic has no session, so the
password is verified on each one. Captured 2026-12-01 with
`cargo bench -p ppe-benches --bench basic_verify` on an Apple M5 Max (18 cores,
64 GiB, macOS 27.2.1), `rustc` 1.96.0, against the `.htpasswd` backend.

| Benchmark | Median | What it measures |
|---|---|---|
| `basic/decode` | 0.12 µs | Base64 decode, split, and NFC normalisation of one header payload |
| `basic/lookup/hit/100` | 0.09 µs | Index probe and record clone, 100 users |
| `basic/lookup/hit/100000` | 0.09 µs | The same, 100,000 users |
| `basic/lookup/miss/100000` | 0.08 µs | Probe for an unknown user, 100,000 users |
| `basic/verify/sha512crypt_rounds_5000/hit` | 0.69 ms | sha512crypt at the glibc default |
| `basic/verify/argon2id_m19456_t2/hit` | 9.7 ms | argon2id at the OWASP minimum (19 MiB, 2 passes) |
| `basic/verify/sha512crypt_rounds_100000/hit` | 13.7 ms | sha512crypt at a hardened round count |
| `basic/verify/bcrypt_cost_10/hit` | 40.5 ms | bcrypt at cost 10 |
| `basic/verify/bcrypt_cost_12/hit` | 161.6 ms | bcrypt at cost 12, the common recommendation |

Each `verify` row runs on the blocking pool under the directory's concurrency
cap, as a request does. Its `miss` twin, an unknown user verified against the
dummy, came within 2% of the hit for every scheme (argon2id 9.8 ms, bcrypt 12
161.7 ms). That is the property the single-cost-profile rule exists for: a miss
is not observably cheaper than a hit. The probe is flat across directory sizes,
so the work factor is the entire per-request cost: decode and lookup together
are about 0.2 µs, and the slowest verify is roughly 800,000 times that.

Size `max_concurrent_verifications` and the work factor together. At bcrypt
cost 12 one core verifies about six requests a second, so the default cap of 32
holds about 5 seconds of CPU work when every slot is busy.

### CPU profile findings (captured flamegraph)

**Capture host (RHEL lab VM, 2026-08-26):**

| Field | Value |
|-------|-------|
| Host | `rhel.mmv9t.sandbox694.opentlc.com` (OpenTLC RHEL 10) |
| CPU / RAM | 2 vCPU / 3.5 GiB |
| Kernel | 6.12.0-55.9.1.el10_0.x86_64 |
| Tool | `perf record -g -F 99` → `inferno-collapse-perf` → `inferno-flamegraph` |
| Case | `full_decision/cedar_only` (APL + Cedar allow path) |
| Binary | bench profile with `debug=1`, `strip=none`, frame pointers |
| Samples | 1889 (`perf.data`); SVG not retained |

**What the capture showed:** a large share of samples sits in Criterion/rayon
bootstrap worker threads (analysis after measurement). The **PPE hot path**
is the stack under `ppe_benches::invoke_once` / `PolicyEngine::invoke_named`
(~25% of process samples in this capture). Expect the same split when you
regenerate. Within that path:

| Frame (approx share of process samples) | Role |
|-------------------------------------------|------|
| `PolicyEngine::invoke_named` → `Executor::execute` / `run_serial_phase` | Engine dispatch |
| `AplRouteHandler::invoke` → `evaluate_effects` | APL orchestration |
| `PdpRouter` / `CedarDirectResolver::evaluate` | PDP entry (~22%) |
| `cedar_direct::request::parse` | Request construction (~7%) |
| `cedar_direct::entities::build` / `build_principal` | Entity bag lift (~7%) |
| `cedar_policy` `Entity::from_json_value` / `Context::from_json_value` | Cedar JSON entity/context build |

**Findings:**

- On the APL+Cedar path, **time is dominated by Cedar evaluate and its
  request/entity construction**, not by sequential no-op plugin dispatch.
  Concurrent-mode plugin dispatch is a separate cost center (~40-70 µs
  on the capture host).
- YAML parse / Cedar **policy compile** do not appear on the hot stacks
  (they run in Criterion setup, outside timed iters) — matches the ticket.
- WSL Criterion differentials (below) agree once hook registration is fixed:
  sequential PDP ≫ sequential dispatch; concurrent-mode dispatch is not free
  on that host. The sequential/concurrent ordering is not portable, see
  below.

**WSL cross-check (differentials, after hook-registration fix):**

| Slice | Evidence | Finding |
|-------|----------|---------|
| Empty invoke | `hook_overhead/empty_registry` p50 ≈ 270 ns | Floor without plugins |
| Sequential dispatch | `sequential/1` ≈ 1.0 µs → `sequential/16` ≈ 8.5 µs | Real no-op handler cost; scales with N |
| Concurrent-mode dispatch | `concurrent/1` ≈ 40 µs → `concurrent/16` ≈ 71 µs | Concurrent executor path costs more than sequential on this host. Inverts elsewhere, see [Host sensitivity](#host-sensitivity-of-the-dispatch-rows) |
| APL + plugin | `full_decision/plugin_only` p50 ≈ 5.8 µs vs `sequential/1` ≈ 1.0 µs | APL orchestration ≈ 4–5 µs over bare sequential dispatch |
| Cedar eval | `pdp_cost/cedar` p50 ≈ 40 µs vs `cedar_only` p50 ≈ 58 µs | PDP dominates; APL tax ≈ 18 µs on Cedar path |
| Session path | `full_decision_with_session_id` p50 ≈ 88 µs vs `plugin_then_cedar` ≈ 60 µs | Session hydrate/persist adds ~28 µs on this fixture |
| PDP ranking | CEL ≪ Cedar ≈ OPA (same reader-role rule) | Dialect/runtime cost; fixtures aligned in `pdp_cost` |

### Host sensitivity of the dispatch rows

The `hook_overhead` rows are a property of the capture host, not of the
engine. The sequential/concurrent ordering inverts between hosts.

Apple Silicon (macOS 24.6, `rustc` 1.96.0), two consecutive runs:

| Bench | WSL2 Ryzen (above) | Apple Silicon | Ratio |
|-------|--------------------|---------------|-------|
| `empty_registry` | 270 ns | 458 ns | 1.7x |
| `sequential/1` | 1.04 µs | 8.63 µs | 8x |
| `sequential/4` | 2.88 µs | 35.6 µs | 12x |
| `sequential/16` | 8.48 µs | 150 µs | 18x |
| `concurrent/1` | 39.8 µs | 9.29 µs | 0.23x |
| `concurrent/4` | 46.9 µs | 10.9 µs | 0.23x |
| `concurrent/16` | 70.7 µs | 26.5 µs | 0.37x |

At N >= 4 concurrent dispatch is 3x to 6x cheaper than sequential here, the
opposite of the WSL2 ordering. Same-host run-to-run drift is at most 9%, so
the gap is not noise.

The two machines are comparable for CPU-bound work: `pdp_cost/cedar_evaluate`
agrees within 1% (40.3 µs vs 40.6 µs). Only the plugin-dispatch path diverges.
Per-plugin sequential cost is about 8.7 µs here against about 0.5 µs on WSL2.
That is the size of a cross-core task wakeup, but the cause is unconfirmed.

Do not cite these rows as engine characteristics. Re-capture locally before
using them to choose a plugin mode.

### Memory profile findings

**Session-taint curve (Criterion):**

- `load_labels` grows with label set size (~100× from 8 → 512).
- `snapshot` grows with session count (~100× from 10 → 1000).
- `session_append_one` keeps starting size fixed via per-iter reseed.

**Policy size (Criterion latency):** decision p50 rises ~58 µs → ~103 µs as
Cedar policies go 1 → 50 (fillers do not match `reader`, but still participate
in evaluation work).

**Per-decision allocation + policy-size footprint** (`make bench-heap`,
`dhat::HeapStats`, 2026-08-26):

| Measurement | Result |
|-------------|--------|
| Per-decision (`delta_total_bytes / 500` after setup) | ≈ **209 KiB / decision** |
| Peak during that window (`max_bytes`) | ≈ 415 KiB |
| Policy count 1 — `max_bytes` / live `curr_bytes` | ≈ 127 KiB / ≈ 16 KiB |
| Policy count 10 — `max_bytes` / `curr_bytes` | ≈ 212 KiB / ≈ 47 KiB |
| Policy count 50 — `max_bytes` / `curr_bytes` | ≈ 608 KiB / ≈ 184 KiB |

Notes:

- Prefer `make bench-heap` over Criterion+dhat totals: fixed N, setup excluded
  from the per-decision delta.
- `max_bytes` includes load transients; `curr_bytes` after load+one decide is
  the steadier footprint signal as policy size grows.
- dhat slows wall-clock heavily — use it for **bytes**, not latency.

## Mapping to ticket acceptance criteria

| Acceptance criterion | Where it lives |
|----------------------|----------------|
| Suite under `crates/ppe-benches/` covering hook, full-decision, throughput, per-PDP | `hook_overhead`, `full_decision`, `throughput`, `pdp_cost` |
| `make bench` | `Makefile` target `bench` |
| Baseline numbers in `docs/` with hardware | this file (p50/p95/p99 via `bench-percentiles`) |
| CPU + memory profiles + findings | **CPU profile findings** (capture recipe + results); `make bench-heap` |
| CI gate decision (+ threshold if gating) | **CI decision** section — not gating; threshold guidance if revisited |
