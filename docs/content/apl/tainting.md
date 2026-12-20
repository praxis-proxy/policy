# Session Taint and Information Flow

Some controls cannot be decided from a single request. "Do not send anything
externally after reading secret data" depends on what the session did earlier.
PPE tracks that history as Session Taint: labels attached to a session that
later policy can read. This is how PPE enforces information-flow control,
including write-down prevention.

## Information-flow requirement

A caller reads compensation data, then asks the agent to send an email. The
email body is clean: no SSN, no salary, nothing sensitive in the text. It should
still be blocked, because this session has handled secret data and an external
send is a write-down. The LLM cannot be trusted to remember this or to refuse on
its own, and a content scan of the email body would not catch it. The control
must live in state the model cannot see.

## Setting Session Taint

A `taint` effect attaches a label. The scenario marks the session when
compensation is read:

```yaml
routes:
  - tool: get_compensation
    authorization:
      pre_invocation:
        - "require(role.hr)"
        - "taint(secret, session)"
    result:
      ssn: "str | redact(!perm.view_ssn)"
```

`taint(secret, session)` records the label `secret` for the rest of the session.
Labels are monotonic: once set, they persist. The second argument is the scope.

| Scope | Lifetime |
|-------|----------|
| `session` | Persists for the whole session, across requests. |
| `message` | Applies to the current message only. |

## Reading Session Taint in a later policy

A different route, later in the same session, refuses based on the label, even
with a clean payload:

```yaml
routes:
  - tool: send_email
    authorization:
      pre_invocation:
        - "require(perm.email_send)"
        - "security.labels contains \"secret\": deny('session touched secret data', 'session_tainted')"
```

![The taint produce-and-consume flow: get_compensation runs taint(secret, session), writing the secret label into session state; later in the same session, send_email with a clean body is checked against that PPE-owned state and denied with session_tainted when the label is present, allowed otherwise](../../images/apl_tainting_flow.svg)

The email is denied because the session is tainted, not because of anything in
its body. The decision is made from PPE-owned state, so the model cannot route
around it by rewording the email.

## Persistence and isolation

Session Taint labels live in a session store. The default is in-process
memory, capped at 100,000 sessions in all and 1,000 per subject. Session ids
are client-chosen, so the per-subject cap keeps one subject minting fresh ids
from taking every slot. Set both with `kind: memory`:

```yaml
global:
  session_store:
    kind: memory
    max_sessions: 100000
    max_sessions_per_subject: 1000
```

Each limit must be at least 1, the per-subject limit must not exceed
`max_sessions`, and an unknown key fails the load. Without
`max_sessions_per_subject`, it is 1,000 or `max_sessions`, whichever is
smaller. Reloading config into the same engine keeps the stored labels while
the block stays `kind: memory`; adding or removing the block switches to
another store, which starts empty, as does a host that builds a new engine per
reload.

The memory store fails closed. It never evicts or expires a session, since that
would drop its taint: when either cap is reached, a request that would start a
new session is denied with `session.capacity_exceeded`, and existing sessions
keep working. A refusal logs a warning with alarm
`session_store_capacity_exceeded`, naming the cap (`global` or `per_subject`)
and its limit but not the session or subject, at most once a minute per cap.
A session takes a slot when its first label is stored. The
per-subject cap counts by `security.subject.id`. Unauthenticated requests have
no session, so they take no slot, but a subject id shared by many callers (a
shared service account, say) shares one quota. Slots are freed only when the
process restarts, so a long-running or multi-replica deployment should use the
bundled `valkey` store with `ttl_seconds` set to the real session lifetime. It
persists labels across processes and restarts:

```yaml
global:
  session_store:
    kind: valkey
    endpoint: localhost:6379
```

`password` accepts a string, `{ env: NAME }`, or `{ file: PATH }`. File
contents are trimmed to support mounted secrets. An unset variable or
unreadable file fails at load.

This store does not hold CIBA approvals. Those have their own `store:` block,
which may reuse this connection; see
[Elicitation](elicitation.md#correlation-store).

Labels are scoped per subject. Two callers sharing a session identifier do not
share taint: a label set while acting as one subject does not leak into another
subject's decisions. With the Valkey store, labels survive a gateway restart, so
a long-running session's information-flow history is not lost.

## Pipeline integration

`taint` is an effect; reading labels is an attribute check (`security.labels
contains ...`) like any other predicate. The session store is a registered
capability the runtime writes to after a tainting effect and reads from when
building the attribute bag. Both operations happen inside PPE, so the untrusted
model cannot forge the Session Taint history used for write-down enforcement.

## Next

- [Backend Restriction](restrict.md): apply Session Taint labels to backend
  selection.
- [Configuration](../reference/configuration.md): configure the session store
  and other runtime components.
