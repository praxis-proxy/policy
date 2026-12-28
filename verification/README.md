# Verification

Claim-driven, incremental verification of PPE's security-critical core. It covers
selected claims about selected functions, not all of PPE.

The claims are in [Safety invariants](../docs/dev/safety-invariants.md), from
I16 on, and one is under I7. Each says whether it is proved, tested or checked
on a model, and what it does not cover. The contracts and proofs are beside the
code, in `crates/`.

| Folder or file | What it holds |
|---|---|
| `verus/` | The tools that install Verus, run the proofs and check what they trust |
| `trusted.toml` | What the proofs believe without proving, with a test for each entry |
| [`dispatch-checker/`](dispatch-checker/README.md) | Compares a recorded call with what PPE allowed |
| [`models/session/`](models/session/README.md) | A TLA+ model of when a decision sees session labels |
| `broken/` | Broken versions of PPE, in a folder for each claim |

## Commands

| Command | What it does | In CI |
|---|---|---|
| `make setup-verus` | Installs Verus, about 1 GB, under `target/` | yes |
| `make prove` | Checks what the proofs trust, then proves every contract | yes, does not block merging |
| `make test-verification` | Tests the proof tools and the dispatch checker | yes, in the same job |
| `make prove-broken` | Checks that every broken version is rejected | no, takes about 20 minutes on 16 cores |
| `make check-session-model` | Checks the session model. Needs Java | no |

## When `make prove` fails

- **Not proved.** A change may have broken a rule. Verus names the contract. If
  the rule itself should change, change the contract and the claim with it, and
  say so in the pull request.
- **Could not tell.** Most often, the change uses Rust that Verus does not
  support. This is not a sign of a bug. Move that code out of the function with
  the contract, or give it a trusted statement.
- **Not as listed.** The proofs believe something new, such as a trusted
  statement. Avoid it if you can. Otherwise add it to `trusted.toml`, with a
  test against the real code. Code that only one of the two builds compiles
  cannot be listed: rewrite it, or move it to a file that Verus does not read.
  The same check fails if a claim names a file, test or contract that is gone.
  In `builtins`, a module with contracts also needs an entry in
  `CHOOSES_MODULES` in `verus/check_trusted.py`, so that the proofs turn on the
  Cargo feature that builds it.

## When you change a contract or a claim

No tool notices a contract that says less than before: `make prove` still
passes. So a change to a contract, a claim or `trusted.toml` needs a reviewer who
compares the old and new text, and a run of the broken versions of that claim:

```console
make prove-broken BROKEN=labels
```

## Broken versions

A proof that nothing can fail shows nothing. Each patch in `broken/` breaks one
rule, and its first line, `Breaks:`, says which test or contract clause must
reject it. A new claim needs patches of its own.

A patch stops applying when the code around it changes. That does not fail CI.
Update the patch when you next change that claim.
