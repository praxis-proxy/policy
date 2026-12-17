# Fetched Metadata

`fetch(name)` acquires one immutable fact record from the named plugin before
the next policy step runs. It is available only in
`authorization.pre_invocation`; the result appears immediately under
`metadata.<name>.*` in the APL bag, including for a following PDP call.

```yaml
plugins:
  - name: account
    kind: metadata/account-service
    hooks: [metadata.fetch]
    on_error: fail

routes:
  - tool: submit_payment
    authorization:
      pre_invocation:
        - "fetch(account)"
        - "require(metadata.account.active)"
        - "require(metadata.account.credit_limit >= 100)"
```

The source returns one typed `AcquiredFacts` record. PPE validates it, stamps
the configured source name and kind, installs it in the request extensions,
and refreshes the APL bag. A source cannot forge another source's provenance.

CEL receives each projected record at `metadata.<name>`, and OPA receives it at
`input.metadata.<name>`. Object-valued responses expose their members directly
under that record; arrays and other non-object roots are stored under its
`value` member. Nulls, object shape, array order, duplicate elements, and mixed
arrays are preserved. Provenance is available through the reserved `$source`,
`$outcome`, `$fetched_at`, `$cache`, `$status`, `$stale`, and `$error_code`
sibling fields. The top-level `metadata` object is always present, including
when no fetch ran. CEL deny diagnostics report only `metadata=map`, never
fetched values or raw source errors.

Cedar receives values at `context.metadata` and identifier-safe provenance at
`context.metadata_provenance`. Cedar omits nulls, converts arrays to sets
(collapsing duplicates), and renders numbers outside `Long` as strings. A
schema-backed Cedar resolver must declare both records in the action context,
including when they are empty.

The common accepted numeric domain is signed 64-bit integers and exactly
representable finite binary64 decimals. Values such as `0.5` and `1.25` are
accepted; unsigned values beyond `i64::MAX` and rounding decimals such as
`0.1` reject the entire acquired record.

A source parsing a raw JSON response must construct successful facts with
`AcquiredFacts::success_json`. It validates the original number tokens before
accepting the parser's potentially rounded values. `AcquiredFacts::success`
remains available for sources whose SDK already provides a typed
`serde_json::Value`; those sources are responsible for ensuring the SDK did
not round an earlier wire token.

Each source name may occur syntactically only once in a compiled route. This
also applies across mutually exclusive `when` branches: use one fetch followed
by conditional predicates instead. Fetches are sequential effects and are not
allowed inside `parallel`.

## Source errors

An attempted source can return an error record with a normalized error code in
the reserved `metadata.*` namespace. Other code namespaces are rejected so a
source cannot impersonate a policy denial or framework control signal.
HTTP metadata sources use the following stable codes:

| Code | Class | Meaning |
|---|---|---|
| `metadata.subject_required` | fatal | no authenticated subject |
| `metadata.timeout` | recoverable | connect, attempt, or invocation timeout |
| `metadata.upstream_error` | recoverable | transport failure or upstream 5xx |
| `metadata.overloaded` | recoverable | per-source concurrency limit reached |
| `metadata.circuit_open` | recoverable | source circuit breaker is open |
| `metadata.auth_failed` | fatal | source authentication failed |
| `metadata.response_too_large` | fatal | configured byte ceiling exceeded |
| `metadata.bad_response` | fatal | invalid status, media type, shape, or projection |
| `metadata.rejected_destination` | fatal | host egress policy rejected the destination |

The plugin's configured `on_error` determines publication:

- `fail` stops the route and publishes no record.
- `ignore` publishes the source-owned error record and continues. Later policy
  can inspect `metadata.<name>.$outcome == 'error'` and
  `metadata.<name>.$error_code`; no acquired value is present.

A conditional fetch whose predicate is false publishes no instance at all.
That absence is distinct from an ignored source error. Malformed records,
missing records, and framework dispatch failures always fail closed.

`on_error: ignore` applies only when the source completes and returns a valid
error record. An executor timeout, panic, or source error returns no trusted
`AcquiredFacts`; the fetch therefore denies even under `ignore`. The same holds
when the source denies, or returns without a record.

The fetch runs inside the APL route handler, and both share the invocation's
remaining deadline. The Praxis embedding must seed that budget on request-time
`Extensions` with `Extensions::with_invocation_deadline`; Policy cannot infer a
gateway deadline. Request-time host services then preserve the absolute deadline
across nested dispatches and cap every HTTP attempt, connect hint, retry budget,
and backoff before transport dispatch. An adapter may configure a stricter
deadline but cannot extend the invocation budget. If no time remains, the host
service returns the stable transport timeout classification without dispatching
the request. Sources using `on_error: ignore` must set a request deadline within
the route budget remaining after earlier steps, leaving enough time to build
and return a trusted `metadata.timeout` record. If the route deadline expires
before the source can return that record, the framework timeout still fails
closed and `ignore` does not apply.

## Builtin HTTP source

Enable the `metadata-http` Cargo feature and call
`praxis_policy::install_builtins` to register `kind: metadata/http`. The
[loaded example](metadata-http.example.yaml) shows a complete source and route.

`require_authenticated` defaults to `true`: without an authenticated subject the
source makes no call and returns `metadata.subject_required`. The default needs
a capability that exposes the subject, such as `read_subject`, or the source
fails to load. Set it to `false` only for a lookup that is safe for anonymous
callers. The example does so because it looks up the tool, not the caller.

The source fixes scheme, host, and port at load. Templates are allowed only in
path segments, query values, header values, and whole JSON or form fields. PPE
encodes each destination in its own context, rejects empty and dot segments and
`Host` headers, and requires HTTPS unless `request.insecure_http: true` is
explicit. Each protected template reference requires its matching read
capability; `meta.*` is unrestricted. Credential interpolation additionally
requires the source capability, `allow_credential_interpolation: true`, and the
exact target in `credential_fields`. It covers `raw_credentials.*`, the
inbound `Authorization`, `Cookie`, `Proxy-Authorization`, and `X-API-Key`
headers, and `http.authorization.credentials`, the `Authorization` header's
credential without its scheme. A source cannot see which other headers or query parameters the
deployment authenticates with, so `read_headers` and `read_query` alone release
those; do not template them.

For HTTPS callouts, `request.tls_profile` optionally names a TLS profile owned
by the host. The profile name selects host-managed trust and optional mTLS
material; CA bundles, certificates, and private keys never belong in policy
configuration.

The host decides where each profile may be used. With the bundled transport,
the host binds every profile to the HTTPS destinations it serves, as `host` or
`host:port`:

```rust
let profile = TlsProfile::for_destinations(["billing.internal"])?
    .with_roots(vec![billing_ca_der])?
    .with_client_identity(vec![client_cert_der], client_key_pkcs8)?;
let transport = HyperTransport::new().with_tls_profile("billing-mtls", profile);
```

The OAuth2 token request of a source uses the same profile, so bind it to the
`token_endpoint` host as well. A source that names an unknown profile, or a
profile not bound to its URL's or token endpoint's host and port, fails to
load. The transport checks again before every request,
so a policy cannot present a registered client identity to any other server.

Profile roots are added to the default Web-PKI roots; they do not pin. A
server for a bound destination that presents a publicly trusted certificate is
still accepted, and receives the profile's client identity. Bind profiles only
to destinations whose names the host controls.

`HyperTransport::replace_tls_profiles` rotates profile material. It drops every
pooled connection, including those of the default pool, before new requests
use the replacement; in-flight requests finish with the old material.

A `credential_fields` entry names a destination as `request.query.<name>`,
`request.headers.<name>`, `request.path_segments[<index>]`,
`request.form.<name>`, or `request.json` followed by `.<key>` and `[<index>]`
steps. Quote an empty JSON key, or one containing `.`, `[`, or `]`, as a JSON
string: `request.json["a.b"]`.

Raw inbound tokens use `raw_credentials.inbound_tokens.<role>.token`; they
resolve directly from the filtered request extensions and never enter the
general policy attribute bag. Missing, empty, ambiguous, or unsupported raw
credential paths fail closed.

`auth` attaches a value declared under the top-level `secrets:` block; the
[authenticated example](metadata-http-auth.example.yaml) shows one. The source
must hold `read_secret:<name>` for that value or it fails to load. The schemes
are:

| `scheme` | Attaches |
|---|---|
| `bearer` | `Authorization: Bearer <secret>` |
| `header` | the header named by `header`, holding the secret |
| `basic` | `Authorization: Basic`, from `username` and the secret |

The credential is added after templates render. `request.headers` cannot set the
same header, and `header` cannot name `Content-Length`, `Content-Type`, `Host`,
or `Transfer-Encoding`. Each callout uses the current value, so a secret rotated
by the host's `refresh_secrets()` applies to the next one without a reload. A
value the scheme cannot carry makes no call and returns `metadata.auth_failed`:
an empty one, or for `bearer` one outside RFC 6750's token grammar. A route that
overrides the source's `capabilities` must repeat the grant, or its fetch fails.

OAuth2 client credentials are configured with
`auth.kind: oauth2_client_credentials`, an absolute HTTPS `token_endpoint`,
`client_id`, secret-backed `client_secret`, optional `scopes`, and an optional
`token_ttl_seconds` cap (default 300). The source `request.url` must use HTTPS;
OAuth2 with `insecure_http` is refused at load. Token acquisition is coalesced,
the token response must carry `token_type: Bearer` in any case, and the token
is retained for the smaller of `expires_in` and the configured cap, minus five
seconds of skew. A metadata response of `401`, including one whose body is
oversized or unreadable, invalidates both the token and every response cached
under that credential, then performs exactly one token refresh and source
retry. A second `401`, malformed token response, or token-endpoint failure
returns `metadata.auth_failed`. Tokens and client-secret
material are sensitive headers and never enter facts, cache keys, debug output,
or audit events.

`cache` keeps successful responses in this process; without the block nothing is
cached. The [cached example](metadata-http-cache.example.yaml) shows one.

`response.projection` optionally selects JSON Pointer paths before the record is
published or cached. Missing paths are omitted; selected array indices retain
their positions, and unselected positions before them read as `null`. The
projection applies equally on misses and hits.

- An array or scalar response is published under `value`, so select it with
  pointers under `/value`, such as `/value/0/name`. Other paths select nothing
  from such a response, and each one logs a warning.
- Every policy read that can be found statically must be covered, or the policy
  fails to load. That includes APL references and assertion `from` and
  `members` sources, on named routes and on the `global.defaults.<entity>`
  catch-alls. Reading a parent of a projected path, such as `profile` when only
  `/profile/name` is selected, is refused too.
- Reads through opaque PDP documents or computed subscripts cannot be checked
  statically.
- Empty keys, such as `/` or `/a//b`, are refused at load. Response object keys
  cannot contain `.`, so a response carrying one, such as `{"a.b": 1}`, fails
  with `metadata.bad_response` before projection runs.

- `key` must list every template reference. One that cannot change the answer
  may go in `key_exempt` with a reason instead; a warning is logged at load and
  each audit event counts them.
- `scope` declares `principal` and `tenant`, each as an attribute or as
  `invariant: true` with a reason. `credential` is `secret.<name>` for the secret
  `auth` attaches, and `invariant: true` with a reason when there is no `auth`.
- `ttl_seconds` defaults to 30. `volatile: true` caps it at 30, for a source
  that varies on something the request does not carry.
- `respect_cache_control` defaults to true. An eligible `Cache-Control:
  max-age` can shorten, but never extend, `ttl_seconds`. An `ETag` is retained
  and sent as `If-None-Match`; `304 Not Modified` refreshes freshness without
  replacing the canonical value and reports `$cache: revalidated`. If the
  cached response was refused or replaced while the request was away, the
  source fetches it again without a validator.
- `max_stale_seconds` defaults to zero. A positive value permits a last-good
  response only for that bounded interval after freshness expires, and only
  for timeout, transport, upstream 5xx, overload, or open-circuit failures.
  Stale use reports `$cache: stale` and `$stale: true`. Volatile sources cannot
  enable stale serving. A response the source refuses outright, such as a 403
  or an unparseable 2xx, drops the cached answer, so a later outage cannot
  serve what the source withdrew.
- `max_entry_bytes` defaults to 1 MiB. The effective per-entry limit is the
  smaller of it and `max_bytes`. `on_oversize` defaults to `bypass_cache`: the
  full projected value is published, the cache insertion is skipped, and
  `$cache: oversize` plus the `oversize` metric make the result visible. A
  request that could not be cached anyway, for example because the shared
  backend is unreachable, reports `$cache: disabled` instead. Set it to
  `reject` to return `metadata.response_too_large` instead; `reject` applies
  whether or not the request could be cached. Neither mode truncates data.
- `max_entries` defaults to 10,000 and `max_bytes` to 64 MiB. Least recently
  used responses make room. The process-local backend counts retained value
  memory; the Valkey backend bounds serialized records and accounts a fixed
  index allowance per entry.

A request whose key or scope attribute is missing is not cached, and neither is
one whose credential comes from a provider that does not track rotation.
Credential interpolation and `cache` cannot be combined. The subject gate, the
source's capabilities, and the request itself are checked before the cache.
Identical concurrent misses make one call, which each request waits for within
its own deadline. If the request that made it ran out of time or was cancelled,
one waiting GET makes the call again and the others wait for it; a waiting POST
does not, because the first may have been delivered. Errors are never kept.

Rotating the secret drops everything fetched with the old one before the new one
is used, and a `401` drops what the refused secret fetched. `$cache` reports
`miss`, `hit`, `revalidated`, `stale`, `oversize`, or `disabled` for each
evaluation. Process-local keys use a per-process HMAC secret. Shared-cache keys
use the operator supplied HMAC secret and include a keyed fingerprint of the
attached credential, so different credentials cannot collide even when their
local generation numbers match. A build using the `fips` backend, which has no
HMAC, refuses `cache` at load.

For Valkey, a `401` advances the namespace refusal epoch. Entries and in-flight
fills from before the refusal are misses across all processes sharing that
namespace. The epoch is namespace-wide, not per principal: a refusal clears
every principal's entries on every replica, because a per-principal fence could
not withdraw a credential refused for everyone. A source that answers `401`
for a forwarded subject, rather than for the attached credential, therefore
flushes the shared cache on each such call. While an invalidation runs, or
after one fails, this process bypasses the cache and calls the source; one
retry at a time lifts the fence.

An optional `cache.store` selects the shared Valkey backend. It is independent
of `session_store`; metadata values never enter the session-taint store. The
[shared-cache example](metadata-http-cache-shared.example.yaml) shows the
configuration and grants. Every process sharing a namespace must use the same
HMAC secret and compatible plugin configuration. The secret must be declared
under `secrets.values` and granted with `read_secret:<name>`. Use a high-entropy
secret and rotate it only as a coordinated configuration change: changing it
creates a new key space, while old entries stay in Valkey until their retention
deadline.

Retention is longer than freshness. Valkey keeps a record for `ttl_seconds`
plus `max_stale_seconds`, so it can be served stale. A record with an `ETag` is
kept for `ttl_seconds` plus the larger of `max_stale_seconds` and 24 hours, so
it can be revalidated. Plan deletion timelines around the retention deadline,
not the TTL.

Valkey performs lookup, insertion, revalidation, expiry cleanup, and LRU
eviction atomically. Bounds apply per plugin configuration namespace. It expires
each value at its retention deadline and cleans its LRU and byte-accounting
records on cache reads or writes; the backend does not run a cleanup worker.
Cross-process cold misses are not coalesced, so separate processes can call the
source concurrently. A backend error or corrupt record bypasses the cache for
that evaluation and fetches a complete source response; partial records are
never used, and errors are never cached. If the source call also fails, normal
source error handling applies.

The shared backend stores response values in Valkey. HMAC protects cache keys,
not values at rest. Restrict Valkey access, enable TLS for remote endpoints, and
use the backend's encryption-at-rest controls where required. Freshness is
measured on the Valkey server's clock, so replica clock skew does not change
how long an entry stays fresh. External
eviction or data loss is treated as a miss; use a dedicated namespace and an
eviction policy that does not remove the cache's bookkeeping keys independently
of its entries.

`max_concurrency` defaults to 16 and is acquired only by the single-flight
leader after cache lookup; saturation rejects a distinct-key miss immediately
as `metadata.overloaded`. Cache hits and followers consume no permit. The
per-instance rolling-window breaker defaults to 20 calls, 50 percent failures,
a 30-second window, and a 15-second cooldown. Only timeout, transport, and 5xx
failures count. Open circuits still serve fresh cache hits and may serve stale
values within the explicit bound. After cooldown, one half-open probe either
closes the breaker or reopens it.

Responses default to JSON and statuses 200–299. `response.type: text` accepts
`text/plain`; configured `accepted_statuses` add statuses, and
`expose_status: true` publishes `$status`. JSON is rejected atomically on
duplicate or ambiguous keys, malformed or rounding numeric tokens, and byte,
depth, node, key, or string limit violations. Defaults are 1 MiB, depth 8, 256
nodes, 128-byte keys, and 4 KiB strings; hard ceilings are 4 MiB, depth 16,
1,024 nodes, 256-byte keys, and 16 KiB strings.

`request.attempt_timeout_milliseconds` (default 1,500) bounds one attempt and
`request.total_timeout_milliseconds` (default 5,000) bounds all attempts and the
backoff between them. The total must be greater than the attempt. The
invocation deadline caps both. For OAuth2, a source `401` permits one
reauthenticated source callout; that callout has its own configured budget but
remains capped by the invocation deadline.

A source makes at most three attempts per callout. OAuth2 may perform one
additional callout after a source `401`, and a revalidation whose cached entry
was refused or replaced meanwhile performs one unconditional callout. Each has
its own configured budget, capped by the invocation deadline.

GET retries timeouts, connection failures, and I/O failures. POST retries only
a connection failure, where the request cannot have been delivered. A rejected
destination, an oversized response, or any HTTP status is final. The source
follows no redirects: a 3xx status outside `accepted_statuses` is
`metadata.bad_response`, and the host transport must not follow them either.

## Callout audit contract

`MetadataCalloutAuditEvent` is a versioned, value-free record consumed through
`CalloutObserver`. It contains only the configured instance, parsed source
authority, outcome and normalized code, accepted status, cache and stale state,
HTTP method, bounded latency, retry count, credential-interpolation use,
bounded response counts, and an optional breaker transition. Trace and span IDs
correlate the local structured log but are not copied into this audit record.
Counts stop where validation stops, so a rejected response reports
the nodes read and at most one rejected key. It has no fields for URL paths or
queries, headers, bodies, secret identifiers or material, response values, or
raw upstream error text. Schema version `1` is serialized in every event. The
builtin emits one event for each completed source operation through its
observer, including the credential-interpolation marker when that escape hatch
was used.

Hosts can install a `CalloutObserver` with
`PolicyEngine::set_callout_observer` before initialization. The bundled
`CalloutMetrics` observer exposes `ppe_metadata_callout_total`, the latency
histogram `ppe_metadata_callout_duration_seconds`, and
`ppe_metadata_cache_total`. Keep its `Arc` in the host and read snapshots or
Prometheus text from the host's existing metrics endpoint; PPE does not select
an exporter. Metrics can be disabled by omitting the observer or using
`CalloutMetrics::disabled()`.

Metric labels contain only the configured source instance and fixed
outcome/cache values. Latency buckets are 10, 50, 100, 250, 500, and 1000
milliseconds, with `+Inf` equal to the total count; cache values are `hit`,
`miss`, `disabled`, `revalidated`, `stale`, and `oversize`. Instance labels are
bounded and sanitized. URLs, tenants, principals, credentials, response values,
and raw errors are never labels.

Outbound callouts carry no trace headers unless the host opts in, with
`HyperTransport::with_trace_context_propagation()` or by returning `true` from
`HttpTransport::propagates_trace_context` on its own transport. Opted in, each
request carries a W3C `traceparent` for a new client span. The span is a child
of a valid inbound `RequestExtension` context and inherits the sampled bit from
`trace_flags`; otherwise it starts a new, unsampled trace. Each span is logged
at debug level under `praxis_policy::outbound_trace`. Inbound `tracestate` is
never forwarded, and a plugin cannot set `traceparent` or `tracestate` itself.
