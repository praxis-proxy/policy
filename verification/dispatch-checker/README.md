# Dispatch checker

PPE decides, and a host such as Praxis sends the call. This tool compares the two
for one recorded call. It accepts an allowed call only if no step failed and
exactly one request was sent, the one that PPE authorized. It accepts a denied
call only if nothing was sent.

Verus proves that `check` in `src/lib.rs` accepts exactly the calls that satisfy
this rule. Reading a recording, in `src/trace.rs`, is tested, not proved.

```console
cargo run -- traces/*.json       # prints a verdict for each recording
```

It has a workspace and a lock file of its own, because it needs the Verus
library, which PPE does not.

## The sample recordings

Each file in `traces/` is one `tools/call` sent through a real Praxis proxy, by a
test. All data is invented.

| File | PPE's verdict | Authorized value | The backend received | The checker |
|---|---|---|---|---|
| `redaction-read-write` | allow | redacted | redacted | accepts |
| `redaction-default-access` | allow | redacted | original | rejects |
| `transform-succeeds` | allow | redacted | redacted | accepts |
| `transform-fails` | allow | original | original, after the redactor failed | rejects |
| `transform-denies` | allow | original | original, after the plugin denied | rejects |
| `sequential-fails` | deny | | nothing | accepts |
| `denied` | deny | | nothing | accepts |

The rejected calls show documented behavior. Praxis forwards a changed body only
with `body_access: read_write`, and a transform plugin cannot block a request.
The checker is stricter: it asks whether the backend received what policy
authorized.

## Format, version 1

- `request`: the client's request ID, with its JSON type, and the method.
- `decision`: the verdict, tool and arguments in the last audit record made before
  the first send. `backend` and `credential_sha256` are what the policy expects.
  `caller_credential_allowed` says whether the caller's own credential may be
  forwarded.
- `steps`: every plugin step from every audit record of the request. A plugin that
  a policy runs has a record of its own, and only that record shows its failure.
  An action is `allowed`, `denied`, `modified_payload`, `modified_extensions`,
  `deny_ignored`, `aborted` or `error`.
- `sent`: each request the backend received. `body` is the exact text, so that the
  checker can find duplicate keys. Credentials appear only as a hash or a flag.

## Limits

- The verdict is only as good as the recording. In the samples, the backend, the
  credential and the caller's permission are fixed by the test, not read from PPE.
- A failed step is one that errors, is aborted, or denies and is ignored. A step
  recorded as `denied` does not count as failed.
- Other headers and other parts of the request are not compared, and neither are
  extension updates that PPE rejects.
- Integers are compared exactly, and decimals as 64-bit floating point.
