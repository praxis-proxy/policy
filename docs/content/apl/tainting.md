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
    ttl_seconds: 86400
```

Each limit must be at least 1, the per-subject limit must not exceed
`max_sessions`, and an unknown key fails the load. Without
`max_sessions_per_subject`, it is 1,000 or `max_sessions`, whichever is
smaller. Reloading config into the same engine keeps the stored labels while
the block stays `kind: memory`; adding or removing the block switches to
another store and carries no labels over. A host that builds a new engine per
reload starts with an empty store each time, unless it gives all of them the same
`MemorySessionStoreFactory`.

The memory store fails closed. It never evicts a live session to make room,
since that would drop its taint: when either cap is reached, a request that
would start a new session is denied with `session.capacity_exceeded`, and
existing sessions keep working. A refusal logs a warning with alarm
`session_store_capacity_exceeded`, naming the cap (`global` or `per_subject`)
and its limit but not the session or subject, at most once a minute per cap.
A session takes a slot when its first label is stored. The
per-subject cap counts by `security.subject.id`. Unauthenticated requests, and
subjects with an empty id, have no session, so they take no slot, but a subject id shared by many callers (a
shared service account, say) shares one quota.

Without `ttl_seconds`, sessions never expire, so the caps count every session
since the process started: a subject whose agent opens a new session per
conversation is refused its 1,001st tainted session until the process
restarts. `ttl_seconds` (at least 1, no expiry by default) expires a session
once that many seconds pass with no load or append of its labels, the same
sliding TTL the `valkey` store applies, and frees its slots, so the caps count
live sessions. Its labels expire with it, so set `ttl_seconds` no shorter than
the longest idle gap within a session whose taint must hold. An expired
session is dropped when it is next used, and the expired sessions are swept
before a cap refuses, so a refusal means the live sessions really are at the
cap.

A multi-replica deployment, or one whose taint must survive a restart, should
use the bundled `valkey` store with `ttl_seconds` set to the real session
lifetime. It persists labels across processes and restarts:

```yaml
global:
  session_store:
    kind: valkey
    endpoint: localhost:6379
```

Its `ttl_seconds` is a sliding TTL, refreshed by each load and append, and
must be at least 1: a TTL of 0 would delete a session's labels as soon as they
are written, so it fails the load. Without it, keys never expire.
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

### Where the session comes from

A host-supplied session id (`agent.session_id`) ranks first. It is for a
session the host or an issuer established, and it is bound to the subject. A
host that passes in a client-asserted value there, such as a request header,
lets the client start a clean session and reset its own session taint.

Without a host-supplied session id, the session is the subject's session id,
then an asserted session id, or failing both one derived from the caller's
identity. The `identity/jwt`
resolver sets the subject's session id through its claim map, and every preset
reads it from the `session_id` claim. To scope taint to an IdP login, map the
claim the IdP signs its login session into. For Keycloak, that is `sid`:

```yaml
plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks: [identity.resolve]
    capabilities: [perform_http]
    config:
      role: user
      claim_mapper: keycloak
      claim_map:
        subject:
          session_id: sid
      trusted_issuers:
        - issuer: https://idp.example.com/realms/corp
          audiences: [gateway]
          algorithms: [RS256]
          decoding_key:
            kind: jwks_url
            url: https://idp.example.com/realms/corp/protocol/openid-connect/certs

global:
  authentication: [jwt-user]
```

The `sid` is issuer-signed, so a client cannot pick it. Each new login gets a
new `sid` and starts a clean session-scoped taint history; tokens refreshed
within one login keep the same `sid` and share it. Nothing here survives
re-login: a label set in one login is not visible to the next. The session id
travels with the subject, so a plugin with subject access sees it. See
[Identity and delegation](../guides/identity-delegation.md#taking-the-session-from-a-token-claim)
for the field's rules.

The introspection and API-key resolvers map `session_id` the same way, through
`record_map`: `sid` from an introspection answer for opaque tokens, or a per-key
directory field so separate automation jobs under one account keep separate
taint histories. The session id comes only from data the engine verified or
looked up itself (a signed token, the authorization server's answer, the
operator's key directory), never from the request. Whoever controls that source
decides session boundaries: a new login, or switching keys, starts a different
session-scoped history.
A label the host puts on a request is not part of the session on its own. It is
saved when a policy adds the same label with `taint(label, session)`. A plugin that
appends a label the request already has does not save it, so use a `taint` step for
that.

Which session a request belongs to does not depend on the route it takes or on
what that route's plugins may read, so every route in a session sees the labels
the others saved.

A `subject` scope for taint that must survive a new session is tracked in
[#217](https://github.com/praxis-proxy/policy/issues/217).

An asserted session id (`agent.asserted_session_id`) is one the request named
and nothing verified, such as a header a host maps when an operator opts in. It
is used only when there is no host or subject session id, so it can split an
identity-derived session but never a verified login. Like the identity-derived
session, it is keyed by the subject, the calling workload and this gateway, so
an agent whose attested `client_id` differs cannot name another's (callers with
no attested workload share one), and audit records its source as `asserted`. A caller that chooses it can still leave a session it
tainted by naming a new one, so a host should fill it only from a value a
trusted layer set or checked. Falling back from an asserted session to the
identity-derived one is a session switch too, so a client must not be able to
drop the value either.

Policy can see which tier a session came from: `session.source` is `agent`,
`credential`, `asserted` or `identity`, or `none` without a session, and is
always set. A host that fills asserted ids for some callers can keep a route
where taint matters, such as a tool that can send data out, on verified or
identity-derived sessions:

```yaml
routes:
  - tool: send_email
    authorization:
      pre_invocation:
        - 'require(session.source != "asserted")'
```

Check `session.source`, not `agent.asserted_session_id`: a credential session
outranks an asserted id sent with it, so the id's presence does not mean the
session is asserted.

Asserted sessions count against a per-subject budget of their own, the same
size as `max_sessions_per_subject`. A client naming fresh values fills only
that budget, not the per-subject slots of its subject's verified or
identity-derived sessions. Every session still counts toward `max_sessions`,
so a full global cap refuses new sessions of every tier. Set `ttl_seconds` when a
host fills asserted ids, or that budget stays full until the process restarts;
the `valkey` store has no session cap, so without `ttl_seconds` its keys grow
without bound.

### What audit records about the session

Audit records name the session without exposing it. Each record the route
handler decides on, allowed or denied, carries `security.session`:

- `audit_id`: an opaque, stable id, the SHA-256 digest of the session store
  key under a fixed prefix. Every record of one session carries the same id and
  a new login gets a new one, so records join on it. It is neither the store
  key nor the raw session id, and cannot be used to address session state.
- `source`: the tier the session came from, `agent`, `credential`,
  `asserted` or `identity`, which says how tightly the session is bound to one
  login.

Only the engine sets the field. A value a host passes in is cleared at entry,
and a plugin cannot write it. An audit sink sees it with subject or labels
access. The OCSF reference sink uses it as `ai_agent.instance_uid` when the
agent sent no session id of its own.

Some records carry no session: those from a hook with no plugins, a request
denied before a route resolved, a denial in the identity stage, a request
denied because the session store could not be loaded, and one denied because
the session id could not be hashed. The session is resolved after identity,
inside the route handler, and published once the route decides, so these
records end before it is published.

## Pipeline integration

`taint` is an effect; reading labels is an attribute check (`security.labels
contains ...`) like any other predicate. The session store is a registered
capability the runtime writes to after a tainting effect and reads from when
building the attribute bag. Both operations happen inside PPE, so the untrusted
model cannot rewrite the Session Taint history used for write-down enforcement.
Whoever controls the session id can still step around it by starting a new
session, which is why the id must come from the host or the identity provider.

## Next

- [Backend Restriction](restrict.md): apply Session Taint labels to backend
  selection.
- [Configuration](../reference/configuration.md): configure the session store
  and other runtime components.
