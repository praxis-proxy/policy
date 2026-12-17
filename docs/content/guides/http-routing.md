# HTTP Routing

Most routes select an operation by name: a `tool:`, a `resource:`, a
`prompt:`, an `llm:`. An `http:` route selects on the request line
instead, so plain HTTP traffic that names no entity can still be
authorized.

One PPE instance can therefore cover an agent's tool calls and the
surrounding HTTP traffic under one APL document.

## Selector forms

A bare path, or a list of them, matches exactly:

```yaml
routes:
  - http: /admin
    authorization:
      pre_invocation:
        - "require(role.admin)"

  - http: [/metrics, /healthz]
    authorization:
      pre_invocation:
        - "allow"
```

The map form takes exactly one of `path:` or `path_prefix:`, optionally
narrowed by `method:` and request `headers:`:

```yaml
routes:
  - http:
      path_prefix: /api/v1
      method: [POST, PUT, PATCH]
    authorization:
      pre_invocation:
        - "require(perm.write)"

  - http:
      path: /api/v1/status
      method: GET
    authorization:
      pre_invocation:
        - "allow"
```

Anything other than `path`, `path_prefix`, `method`, and `headers` in the
HTTP selector map is a load error.

## Header conditions

A `headers:` map narrows a route by request header. Each entry takes an
exact string or a map with a `regex:` string. This example limits requests
per model, with the model promoted from the request body into a reserved
header (see [Trusted headers](#trusted-headers)):

```yaml
plugins:
  - name: meta-model-limits
    kind: ratelimit/limitador
    hooks: [ratelimit.pre_identity]
    capabilities: [read_headers]
    config:
      namespace: meta-model
      bindings:
        client: http.client_address
      limits:
        - max: 100
          seconds: 60
          variables: [client]

  - name: meta-llama-limits
    kind: ratelimit/limitador
    hooks: [ratelimit.pre_identity]
    capabilities: [read_headers]
    config:
      namespace: meta-llama
      bindings:
        client: http.client_address
      limits:
        - max: 20
          seconds: 60
          variables: [client]

  - name: other-model-limits
    kind: ratelimit/limitador
    hooks: [ratelimit.pre_identity]
    capabilities: [read_headers]
    config:
      namespace: other-model
      bindings:
        client: http.client_address
      limits:
        - max: 10
          seconds: 60
          variables: [client]

routes:
  - http:
      path_prefix: /v1
      headers:
        x-praxis-model:
          regex: "^meta-[a-z0-9.-]+$"
    rate_limits: [meta-model-limits]

  - http:
      path_prefix: /v1
      headers:
        x-praxis-model: meta-llama
    rate_limits: [meta-llama-limits]

  - http:
      path_prefix: /v1
    rate_limits: [other-model-limits]
```

Only the winning route's `rate_limits:` run, so a `meta-llama` request
counts against `meta-llama-limits` and not against `meta-model-limits`.

Header names are case-insensitive. Exact values compare case-sensitively,
as the Praxis router and Gateway API do; write `regex: "(?i)^meta-llama$"`
for a case-insensitive match. A regex searches anywhere in the value unless
anchored with `^` and `$`. Invalid header names, regexes, and matcher shapes
fail the load.

Every condition on a route must match, and a condition compares the whole
value the host supplies. A host that receives a header more than once joins
the lines with `", "` (Praxis does), so `meta-llama` sent twice reads
`meta-llama, meta-llama`. That equals no exact value, and the pattern above
cannot match it because it excludes the comma. Write patterns that cannot
match a comma.

A condition that does not match, including on a header that is absent or
that the host could not read, means the route does not match, and the
request goes to the next best route or to global policy. A header-qualified
route usually carries the stricter policy, so give the path a route without
header conditions whose policy is at least as strict, as the last route
above does.

Logs and reports name a header-qualified route by its position and its
header names, such as `routes[1] prefix:/v1 headers:x-praxis-model:exact`.
The configured values never appear.

These `rate_limits:` entries count requests by client address. Header-selected
HTTP routes do not provide LLM token accounting: `ratelimit.llm_input` and
`ratelimit.llm_output` require an `llm:` route or another supported LLM scope.
The host must supply `http.client_address` from the TCP peer or a trusted proxy.

## Precedence

When more than one route could match, the winner is decided in this
order:

1. An exact path outranks a prefix.
2. A longer prefix outranks a shorter one.
3. A narrower method set breaks a remaining tie.
4. When path, method, and scope specificity tie, more header conditions
   outrank fewer.
5. With the same number of conditions, exact header matches outrank regex
   matches.
6. The first declared route wins any remaining tie.

Steps 1 to 4 are the [Gateway API `HTTPRoute`] order, which the Praxis
router follows too. Step 5 is PPE's own. Path comes first, so a route on
`/v1/chat` without headers outranks a header-qualified route on `/v1`.

`/api/v1/status` above wins over the `/api/v1` prefix beside it,
regardless of declaration order.

[Gateway API `HTTPRoute`]: https://gateway-api.sigs.k8s.io/reference/spec/#httprouterule

Exact paths compare byte for byte. `/admin` and `/admin/` are two
different paths, and a route declaring one does not match the other. A
prefix is normalized instead: one trailing slash is dropped at parse
time, so `path_prefix: /api/` and `path_prefix: /api` are the same
selector. A prefix matches on segment boundaries, so `/api` does not
match `/apidocs`.

## Trusted headers

A header condition decides which policy applies, so the header must be one
the client cannot set. With Praxis, use a reserved `x-praxis-*` header, such
as one `json_body_field` promotes from the request body: Praxis refuses a
client request that carries a reserved header, and passes PPE the value the
trusted filter set. Any other host must remove a client-supplied value and
set the trusted one before PPE resolves the route.

Each hook call resolves its route from the request headers the host passes
it. A host must pass the same request headers to every hook of a request,
or a header that changes between hooks can put them under different routes.

## The catch-all

A request that matches no `http:` route falls through to global policy.
That is a real decision rather than an accident, so a configuration
declaring `http:` routes without a catch-all is reported at load.

To write one, use the root prefix:

```yaml
routes:
  - http:
      path_prefix: /
    authorization:
      pre_invocation:
        - "require(authenticated)"
```

## Host obligations

Missing either obligation changes which policy runs without failing the request.

The request line at the identity hook. A route's own
`authentication:` list is only reachable if the engine knows the method
and path when identity is resolved. A host that puts them on the HTTP
extension at the identity invocation unlocks per-route authentication;
a host that does not gets global authentication instead, and the engine
warns rather than pretending the route's list ran.

The response hook, invoked explicitly. A global `result:` or
`post_invocation:` block installs a handler on `http.response`, but the
host fires it. Before turning that on, review your global post steps:
HTTP steps that were previously inert become active, and `result.*` is
absent for a request carrying no entity.

Response bodies are not modeled. The response half covers headers and
extensions.

Revocation checks need nothing new from the host. The engine runs them
while it handles `http.request`, before and after the policy pipeline, and
`http.response`, after the pipeline allows the response. Once a checker is
configured, `PolicyEngine::has_hooks_for` reports both hooks, so a host that
skips hooks with nothing on them still calls these. The response check only
happens if the host calls `http.response`. If it never does, responses go
back unchecked. Set the request line on the extensions at both hooks, as
for the identity hook: without a path, a route's own `revocation:` checkers
cannot apply, only the global and entity-default ones run, and the engine
warns once. See
[Revocation](identity-delegation.md#where-the-engine-checks).

## Rate-limit hooks

A configuration with a `rate_limits:` list needs the host to call the two
rate-limit hooks. See [Configuration](../reference/configuration.md#rate-limits)
for list syntax and [Rate Limiting](rate-limiting.md) for plugin behavior.

Order and count. Call `ratelimit.pre_identity` before the first
`identity.resolve` of a request, and `ratelimit.post_identity` after the last.
Call each once per inbound request, even when identity is resolved more than
once, as a tool call resolving at the HTTP route and again at the tool does.
Identity can run twice without side effects, provided the host passes the
returned context table into the second call (see below); a counter cannot.
`DPoP` proofs depend on this. The resolver records each accepted proof in the
table, so a second resolution reuses the proof instead of denying it as a
replay; see [Resolving identity more than once per request][dpop-twice]. A
host may skip a hook when `PolicyEngine::has_hooks_for` reports nothing on it.

[dpop-twice]: identity-delegation.md#resolving-identity-more-than-once-per-request

Request context. At both calls, set the entity metadata (`entity_type` and
`entity_name`) and the request line (method and path) on the extensions, as
for `identity.resolve`. Pre-identity runs before the request is classified,
so it uses the HTTP coordinates: `entity_type: http`, `entity_name: "*"`.
Post-identity uses the route the request resolved to, with the resolved
identity attached.

One context table. Pass the `PipelineResult.context_table` each call returns
into the next hook of the same request, starting with the pre-identity call.
That is how the engine knows the pre-identity stage ran, and how a second
`identity.resolve` knows a `DPoP` proof was already verified. The table is
request-scoped host state: start each request with `None` and never build one
from client input. When
`identity.resolve` runs on a table that never reached
`ratelimit.pre_identity`, while a pre-identity limit is in force for the
request, the engine warns once with alarm `rate_limit_stage_skipped`.

Client address. Set it with `HttpExtension::set_client_address`, from the TCP
peer, or from the rightmost untrusted hop of a proxy header you configured as
trusted. Never take it from a header the caller controls, such as an
unverified `X-Forwarded-For`. The engine normalizes the value: a port is
stripped, an IPv4-mapped IPv6 address becomes IPv4, and other IPv6 addresses
become their /64 prefix. An empty or unparseable value leaves it unset, and a
limit that binds it then denies. A host that rebuilds the extensions for
`ratelimit.post_identity` sets the address again. Plugins read it as
`http.client_address` with `read_headers` and cannot change it. `Debug`
output hides it; serialized output, which audit sinks read, includes it.

One /64 is one key. A client holding a larger IPv6 allocation, such as a /48,
can rotate across its /64s and get a fresh counter for each, and enough keys
fill the counter store. Pair a per-address limit with a coarser one, for
example a limit with no `variables` shared by every caller.

Denials. A rate-limit denial comes back as `PipelineResult.violation`, with
the HTTP status in `proto_error_code`. Stop the request there: before identity
for a pre-identity denial, before policy for a post-identity one. For a 429,
map only the `details` keys `http.status`, `limit`, `remaining`,
`retry_after_seconds` and `window_seconds` into the response, and render the
`X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset` entries
of `http.headers` as response headers.

| Code | Status | Raised by | Meaning |
| --- | --- | --- | --- |
| `ratelimit.exceeded` | 429 | the plugin | the request is over a limit |
| `ratelimit.unavailable` | 503 | the engine | a `rate_limits:` step has no limiter in the running configuration, such as after the plugin is unregistered; reload the configuration or register the plugin again |

Every rate-limit denial carries its status in `details` as `http.status`. See
the plugin's denial codes for the rest.

## Reading the response status

`http.status` carries the response status to post-phase policy. The
host sets the optional value on response invocation; it enters the
attribute bag as an integer and uses the existing `read_headers`
capability.

The key is absent on requests, so a rule reading it belongs under
`post_invocation:`.

```yaml
routes:
  - http:
      path_prefix: /api
    authorization:
      post_invocation:
        - "require(http.status < 500)"
```

## Dispatch mode

`http:` routes require the default `dispatch: policy`. Under
`dispatch: hooks` a `routes:` block is a load error outright, so a
configuration carrying an `http:` route is in policy mode by
construction.

A policy body replaces the route's structural plugin chain, so a listed
plugin runs only where a step names it with `run(name)`.

## Next

- [Identity and Delegation](identity-delegation.md): resolve inbound principals
  and mint outbound credentials.
- [Header Assertions](../reference/assertions.md): control the identity and
  response headers crossing the boundary.
- [Deployment](deployment.md): place the HTTP enforcement point.
