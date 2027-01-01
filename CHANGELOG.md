# Changelog

<!-- markdownlint-disable MD013 -->

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/).

> **Types of changes:**
>
> - **Added**: for new features.
> - **Changed**: for changes in existing functionality.
> - **Deprecated**: for soon-to-be removed features.
> - **Removed**: for now removed features.
> - **Fixed**: for any bug fixes.
> - **Security**: in case of vulnerabilities.

## [Unreleased]

### Added

- **Limitador counter-store outage policy.** Redis-backed limits can set
  `config.on_store_error: allow` to continue on eligible store failures.
  The default denies.
- **Hosts can ask which policy a hook will run.**
  `PolicyEngine::find_entity_handler` returns the policy handler installed for a
  named entity at a hook, resolved as a dispatch does.
  `AplRouteHandler::compiled_route` returns the policy with every inherited
  layer applied, and `AnyHookHandler::as_any` lets a handler type opt in to
  being inspected. ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **`MemorySessionStoreFactory` is public**, so a host that runs several engines
  on one policy can give them one `kind: memory` store.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **`PluginError::Conflict`** marks a load, secret reload or initialization that
  met another change of the engine. Nothing was applied, so the call can be
  retried. These cases were `PluginError::Config`.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **`expires_at_field` of the API-key HTTP directory** names the field that
  holds a key's expiry, `expires_at` by default. PPE takes that field out of the
  answer, so it is no longer among the caller's claims.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **`AttributeBag::notes`** returns what a bag records beside its values, such as a
  header sent under two spellings. A host with its own decision cache has to make it
  part of the key. ([#496](https://github.com/praxis-proxy/policy/pull/496))

### Changed

- **Redis operation deadline.** Existing Redis-backed limits now use a
  one-second timeout for checks and token reports when the host provides
  no invocation deadline. The timeout applies in both outage modes. A
  slow check can return 503 in the default mode. A slow token report can
  finish without a confirmed charge.
- **Breaking: some session keys change.** Every route now keys a session from
  the whole identity. Sessions from the caller's identity or an asserted id get
  a new key on routes that did not see the client ids of the calling workload or
  this gateway, so labels saved under the old key no longer apply. See the
  upgrade guide. ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: conditions that PPE cannot answer deny.** That goes for a header
  sent under two spellings, a path on its own whose value is not a Boolean,
  `contains`, `in` and `not in` on a list that cannot be searched, a comparison
  that rounding may decide, and a value between `[` and `]` that cannot be
  looked up exactly. A denied comparison now says `comparison on`, not
  `order comparison on`. ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a header under two spellings denies the steps that may read it.** A
  decision point such as OPA, CEL or Cedar is not asked, and the request gets
  `pdp.ambiguous_attribute`. An approval step denies with `elicitation.invalid` if
  the request sends `X-Policy-Elicitation-Id` twice.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a dotted field name beneath a list of objects is refused** with
  `args.ambiguous_key` or `result.ambiguous_key`, because it reads the same as a
  nested field. ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: `contains`, `in` and `not in` find numbers and Booleans**, and
  count `5.0` in a list as `5`. A policy that uses `contains` with a fraction no
  longer loads. ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: the attribute keys of a payload have a limit.** If those of `args` or
  `result` take more than 16 MiB together, the call or response is denied with
  `args.keys_too_long` or `result.keys_too_long`. The limit covers `args` and
  `result` only. A field rule denies if the paths of the fields that the rules
  find take more than 64 MiB together.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: approval plugins need `mode: sequential`.** The other modes can
  drop the answer. An approval plugin that an error has turned off, whose copy for
  a route cannot start, or that is not registered denies the calls that need it. ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: every plugin in an `authentication:` list must serve
  `identity.resolve`.** One that did not was skipped, and the request went on
  without it. Such a configuration no longer loads, and requests that need an
  unregistered or disabled resolver deny with `auth.resolver_unavailable`. A group branch or
  `when:` step that a host built without a resolver no longer loads either.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a rate limiter that is turned off denies.** After a host turned one off,
  or an error did under `on_error: disable`, it was skipped, and requests went on without
  a limit. They now get `ratelimit.unavailable` until it is registered again or the
  configuration is reloaded. One
  declared with `mode: disabled` is still skipped.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a policy step denies if the host has turned its plugin off.** This goes for
  `run(...)` and plugins in field rules with `on_error: fail` and mode `sequential` or
  `concurrent`. They were skipped. A route with its own `plugins:` settings for the plugin
  runs its own copy, which stays on.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: an HTTP directory's `expires_at` is read.** An API key stops at that
  time. `null`, a number or other text that is no RFC 3339 time denies every key.
  Set `expires_at_field` or `expiry: directory` for such a directory.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a plugin that may change the request cannot run in a `parallel:` block
  under `global`.** Its change was dropped. Such a configuration no longer loads, as
  was already so for a route.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: an unknown entity type is denied** with `unknown_entity_type` when
  the configuration declares a policy.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a field rule must be able to do what it says.** `omit` on a whole
  text, number or Boolean denies, and one on all fields of a resource or prompt
  result fails the load. Denials by `enum` or a range no longer show the refused
  value. ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a field edit denies if its tool call, result or other part is gone**,
  or if another part has the same ID and name. The code is
  `policy.envelope_replaced`. ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: `do:` without `when:`, and `when:` without `do:`, fail the load** in a
  policy step. They were read as a rule on an attribute of that name, which never
  fired. ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a plugin cannot undo the stages before it in a field rule.** In
  `redact | run(plugin)`, a new value from the plugin is redacted as well. The same
  goes for `mask`, `hash` and `pii.redact`, and for what earlier rules hid or
  omitted, also inside an object or list that the plugin writes.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a field rule goes on from what plugins wrote.** A field that a plugin
  removed stays removed. Before, a rule that had changed it wrote the old value
  back. A rule reads each field and list item as plugins left it, and what a rule
  hid is hidden in what plugins write later. A field rule after a plugin denies if
  PPE can no longer tell which part of the message it means. Every
  `PluginInvoker` needs the new methods `take_plugin_edits` and
  `field_after_plugins`, and one that wraps another must forward them. A `RoutePayload` can only be built with its constructors.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: what a field rule checked is checked again after a later plugin.** A
  plugin in a later rule or step could write a value that the rule's type, `len`,
  range, `enum` or `regex` check refuses, and it left unchecked. The value must now
  pass the checks after the last plugin of the rule, or all of them if it runs none,
  and the request denies with the code and reason of the rule. As for a hidden value,
  it also denies if a plugin changes the lists or objects around the value, if PPE can
  no longer tell which part of the message the rule read, or if a plugin adds a part
  that a later rule would read instead.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: field rules read a part that a plugin adds.** If a message had no tool
  call, result, resource or prompt and a plugin adds one, the rules after the plugin
  read it. They went on reading the text of the message, which they now leave as it is.
  If a rule before the plugin had already changed or hidden a value there, a rule after
  it denies, and so does the request if the plugin replaced what the rule had read. The same goes for a tool call added next to a prompt request on a `tool:`
  route, and the reverse on a `prompt:` route.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: the rules of an `args:` or `result:` block run in the order that
  they are written.** The order was random. `RouteYaml::args` and
  `RouteYaml::result` are now lists of pairs, which breaks code that reads them
  as maps.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: `omit` on `"**"` covers what a plugin adds later**, also if there
  was nothing to omit when the rule ran.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a host that registers an enforcing plugin again must keep it
  enforcing.**
  Requests that a revocation checker covers deny unless it is registered again
  with `mode: sequential` and `on_error: fail`. A `credential_bind:` plugin
  needs `mode: concurrent` and `on_error: fail`. A resolver, a limiter or a plugin
  that a policy runs, such as `run(gate)`, needs its declared `mode:` or `sequential`
  if the declared one can stop a request, and `on_error: fail` if it declares that. One
  that declares `on_error: ignore` cannot have `disable`.
  After an unregistration, a `rate_limits:`, `revocation:` or `credential_bind:` step
  with its own `config:` is unavailable until a configuration is loaded.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a plugin cannot make a request name another tool, prompt or
  resource.** A plugin that may change the message could give the tool call
  another name, namespace or ID, the prompt request another name, server or ID,
  or the resource reference another URI or ID, and the request went on. So did a
  response with the result of another call. This is now denied with
  `policy.envelope_replaced` under both dispatch modes and in mode `transform`,
  as it already was when a field rule read the part. So is a message that lost
  the part or holds a copy of it. Plugins may still change arguments and content,
  reorder parts and add others. The hooks of a model are not checked. A tool call
  that takes the place of a prompt request on a tool's hook, or the reverse, must
  have its ID and name, and a namespace that is the prompt's server; field rules
  after the plugin deny one that names another.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a plugin that returns a payload of another type has failed.** A
  handler registered without the typed adapter could return, say, an
  `HttpPayload` in the place of the hook's payload. It became the payload, and
  the checks that read the payload as the hook's type skipped it, so a credential
  that a resolver had declined was not refused. The payload is now dropped and
  the plugin's `on_error` applies, as for a result that PPE cannot read. A
  `transform` plugin cannot deny, so its payload no longer reaches the checks after
  the plugins: the request goes on with the payload it had, and the error is
  recorded. A plugin that denies keeps its deny. The resolver of a chosen
  `first_applicable:` branch that returns one has not completed, so the branch
  denies under `on_error: ignore` too.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a resolver that would deny every request once off does not
  load.** A plugin in an `authentication:` list may not use
  `on_error: disable`, and an entry without a condition may not have
  `mode: disabled`. A `when:` step or a `first_applicable:` branch may still
  name a disabled resolver.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a reload drops the `attribute_files` tree and the session store of
  the last document** if the new one does not name them.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking: a denial or lost answer is not taken for an allow.**
  `PluginError::Violation` from a plugin that can block, and the lost task of a
  `concurrent` plugin, deny under every `on_error`. So does an approval left
  waiting inside `parallel`.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Breaking Rust API changes.** `RouteResolutionError::UnknownEntityType`,
  `PluginError::Conflict` and `BranchOutcome::Lost` are new variants,
  `HttpDirectoryConfig` has a new field `expires_at_field`,
  `DispatchCache::get_or_build` takes `&Arc<CompiledRoute>`, and `extract_args`,
  `extract_result`, `BagBuilder::with_args` and `BagBuilder::with_result` return
  `FlattenError`. `initialize` and
  `reload_secrets` fail when a config visitor calls them during its load, and
  `config_generation` still returns the number from before the load.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))

### Fixed

- **An API key that the directory reports expired is held as a refusal.** The
  cache stored such a record already stale, so each request with it reached the
  directory. With `negative_ttl_secs` it is now held for that long, outside the
  `max_entries` ceiling, and still denies as `auth.key_expired`.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **JSON keeps the keys its sender wrote.** In a build where a crate turns on
  the `raw_value` feature of `serde_json`, as `regorus` does for `opa`, an
  object whose only key is `$serde_json::private::RawValue` was read as the
  JSON text under that key. The arguments, results and annotations of messages,
  the MCP metadata, fetched metadata, and the tokens and backend answers that
  builtins read now keep it as an ordinary key. `praxis_policy_core::json`
  reads JSON the same way for a host.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **A configuration is published once, when it is complete.** Requests could
  meet a policy whose route handlers were not installed yet, and a failed load
  could leave parts behind.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Cached dispatch plans and step instances belong to one configuration.** A
  plan could be used for another route of the same name, and an unregistered
  plugin kept running in steps with their own `config:`.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Plugins stay within their capabilities.** `write_candidate_constraint` only
  narrows the backends that are allowed. A new hop is needed to change who acts
  in a delegation, and it has to follow from the actor before; a writer that
  names no actor keeps the one before. A `delegation_update` without the
  request's whole chain is dropped. `restrict`
  narrows a constraint that is already there.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Rules on `client.*`, `caller_workload.*` and `this_workload.*` take effect**
  without a plugin that declares `read_client` or `read_workload`.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **A value between `[` and `]` reads only the entry of that name**, not one
  that is nested deeper or whose name goes on.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **`taint(label, session)` saves a label that the request already has.**
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Field rules cover every text part of a message**, and an edit stays with the
  tool call or result that the rule read.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **A replaced identity takes its inbound token along.**
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **The Vault delegator reads a secret again after `cache.ttl_seconds`** also when
  the host was suspended in between.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **The decision cache does not keep denials that come from an error.** Cedar's
  denial after an evaluation error and a Kubernetes denial with an
  `evaluationError` were kept for `ttl_seconds`.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **`allow_models` keeps the narrower of two patterns**, so `vllm/*` and
  `vllm/llama-3` leave `vllm/llama-3`, and not no model.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **A `*` in a model pattern also matches a `*` in a model name**, as it matches
  any other text, so `a*b` matches `a*xb`. This goes for `deny_models` as for
  `allow_models`. ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **A sent request is not reported as refused before it left.** `HyperTransport`
  looks for its own egress refusal only in an error from connecting, not in what
  the server said when it closed an HTTP/2 connection.
  ([#496](https://github.com/praxis-proxy/policy/pull/496))
- **Header names match by ASCII case only.**
  ([#496](https://github.com/praxis-proxy/policy/pull/496))

## [0.10.0] - 2026-12-22

### Added

- **Route authentication by claimed JWT issuer.** Authentication conditions can
  read `http.authorization.unverified_jwt_issuer`, the `iss` of a compact JWT on
  an `Authorization: Bearer` or `DPoP` header, so a `first_applicable:` group
  can send each token to the resolver that verifies its issuer and other bearer
  tokens to a fallback such as TokenReview. The claim is unverified and never
  reaches authorization input, so the resolver a branch selects must accept only
  the issuer its `when:` names. In CEL, guard it with `has()`, since an absent
  attribute is an error there. `oauth/introspection` reads the issuer with the
  same helper, so it declines as foreign only a three-part JWS.
  ([#484](https://github.com/praxis-proxy/policy/pull/484))
- **Session id from verified credential data.** `SubjectExtension::session_id`
  carries the issuer-established session the identity authenticated in, and the
  session resolver uses it after `agent.session_id`, so session-scoped taint
  follows the IdP login. Every `identity/jwt` preset maps the `session_id`
  claim, `claim_map: {subject: {session_id: sid}}` reads the OIDC `sid`, and
  `oauth/introspection` and `identity/api-key` map it with `record_map`. It is
  never taken from the request. An `authentication:` override that maps the
  session id differently from its plugin fails the load; a factory reports its
  mapping through `PluginFactory::session_id_mapping`.
  ([#217](https://github.com/praxis-proxy/policy/issues/217),
  [#474](https://github.com/praxis-proxy/policy/pull/474))
- **Asserted session tier.** `AgentExtension::asserted_session_id` is a session
  id the request named and nothing verified, such as a header a host maps when
  an operator opts in. It ranks after `agent.session_id` and the subject's
  `session_id` and before the identity-derived session, so it can split an
  identity session but never a verified login. It is keyed by the subject, the
  calling workload and this gateway, as the identity tier is, so an agent with a
  different attested `client_id` cannot name another's (callers with no attested
  workload share one), and it has its own per-subject budget within
  `max_sessions`. APL reads it as `agent.asserted_session_id` under
  `read_agent`, and audit records its tier as `asserted`. A caller that picks
  the value can leave a tainted session by naming a new one, so fill it only
  from a value a trusted layer set or checked, and set `ttl_seconds`.
  ([#487](https://github.com/praxis-proxy/policy/pull/487))
- **APL reads the resolved session tier.** `session.source` is `agent`,
  `credential`, `asserted`, `identity` or `none` on every request, so a route
  can refuse an unverified session with `require(session.source != "asserted")`.
  `BagBuilder::with_session_source` sets it for other hosts.
  ([#487](https://github.com/praxis-proxy/policy/pull/487))
- **Audit records the resolved session.** `SecurityExtension::session` holds an
  opaque `audit_id`, a SHA-256 digest of the session store key and never the raw
  id, and the tier it came from, on allows and denials alike. Only the APL route
  handler sets it, and the engine clears a caller-supplied value. Records from a
  hook with no plugins, a route-resolution denial, an identity-stage denial, a
  session-store load failure or a session-hashing failure carry no session. The
  OCSF reference sink fills `ai_agent.instance_uid` from it when the agent sent
  no session id and records both under `unmapped`.
  ([#474](https://github.com/praxis-proxy/policy/pull/474))
- **Extend a claim-map preset inline.** `identity/jwt` accepts `claim_mapper`
  and `claim_map` together: the inline map extends the preset field by field,
  `null` removes a field, and the merged map is validated like an inline map.
  Setting both used to fail the load.
  ([#474](https://github.com/praxis-proxy/policy/pull/474))

### Changed

- **Breaking: session tier 1 reads `SubjectExtension::session_id`.** A
  `session_id` in the subject claims bag no longer selects the session, so a
  host resolver that put it there must set the field. Without a host session id,
  the session key changes for an inline `claim_map` that does not map
  `session_id`, for a non-string `session_id` claim, and for a preset whose
  `claims:` excluded it. Those sessions start a fresh taint history.
  ([#474](https://github.com/praxis-proxy/policy/pull/474))
- **Breaking: every session key changes.** Keys are the full SHA-256 of a domain
  tag, the tier and length-prefixed fields (see Security). Labels a Valkey store
  wrote before the upgrade are no longer read, so a session tainted before it
  starts clean, and keys are one-way, so no migration can carry them over.
  Upgrade when no tainted session needs to survive, and set `ttl_seconds` so the
  old keys expire. ([#482](https://github.com/praxis-proxy/policy/pull/482))
- **Breaking Rust API changes.** Struct literals and exhaustive matches must
  account for `SubjectExtension::session_id`
  ([#474](https://github.com/praxis-proxy/policy/pull/474)),
  `RawCredentialsExtension::delegation_unmet`
  ([#478](https://github.com/praxis-proxy/policy/pull/478)),
  `AgentExtension::asserted_session_id` and `SessionSource::Asserted`
  ([#487](https://github.com/praxis-proxy/policy/pull/487)),
  `SecurityExtension::session` and the hidden
  `ErasedResultFields::published_session`
  ([#474](https://github.com/praxis-proxy/policy/pull/474)), and
  `SessionStoreError::CapacityExceeded`
  ([#482](https://github.com/praxis-proxy/policy/pull/482)). `SessionSource`
  moves to `praxis_policy_core::extensions`, with a re-export at the old path,
  and serializes in lowercase; `SessionSource::TokenClaim` is now `Credential`,
  written `credential` where it was `token_claim`, so logs and dashboards keyed
  on the old name must change
  ([#474](https://github.com/praxis-proxy/policy/pull/474)).
  `IdentityPayload::mark_credential_declined` takes the declining resolver's
  `TokenRole` ([#477](https://github.com/praxis-proxy/policy/pull/477)).
  `ElicitationInvoker::check` and `validate` take the resolved approver
  ([#482](https://github.com/praxis-proxy/policy/pull/482)). `extract_args`,
  `extract_result`, `BagBuilder::with_args` and `with_result` return `Result<_,
  AmbiguousKey>`, and `bag_to_context`, `bag_to_input`, `build_input` and
  `build_rego_input` return `Result<_, KeyTooDeep>`
  ([#480](https://github.com/praxis-proxy/policy/pull/480)).
- **Dependency updates.** chrono 0.4.46 and hyper-util 0.1.22
  ([#470](https://github.com/praxis-proxy/policy/pull/470)), and tokio 1.54.2,
  tracing 0.1.45, hyper-rustls 0.27.11 and redis 1.8.5
  ([#491](https://github.com/praxis-proxy/policy/pull/491)).

### Security

- **A name no route matches runs `global`.** An unrouted tool, prompt, resource
  or model skipped `global.authorization` and `global.defaults.<entity>`, so
  adding a route for one tool left every other tool ungoverned. Both now run,
  authentication included, the way a route stacks them, and an explicit
  `<entity>: "*"` route still replaces them. Where `global` cannot apply to an
  entity type, the load raises `entity_catchall_refused` and such a call denies
  with `entity_policy_unavailable` (503). `PolicyEngine::has_hooks_for` counts
  the catch-all for an entity type with a `global.defaults.<entity>` policy, not
  a `global`-only one, and the new `has_entity_catchall_for` reports it at each
  hook, `global` included.
  ([#481](https://github.com/praxis-proxy/policy/pull/481))
- **Authorization runs the route that won.** APL dispatch looked a name up under
  the request's scope first, so a scoped list could run its `authorization:`
  while authentication, assertions and credentials followed the exact route the
  route table ranks higher. Dispatch now runs the annotations of the winning
  route, and a scoped route that declares nothing for a phase no longer lets an
  unscoped route run that phase in its scope. An annotation a host installs with
  `annotate_route` applies only when a route with that name and scope wins, or
  when no route matches.
  ([#481](https://github.com/praxis-proxy/policy/pull/481))
- **A resource name with a dot segment is denied.** `resource:
  "file:///srv/public/*"` also matched `file:///srv/public/x/../secret/key`.
  When a `resource:` route is declared, a hierarchical name with a literal or
  `%2e`-encoded `.` or `..` segment now denies with `resource_dot_segment` (400)
  before any route matches, read as a URL parser reads it. Opaque names, such as
  `urn:` names or `repo:org/../x`, are not checked; route those exactly if a
  backend joins them onto a path.
  ([#481](https://github.com/praxis-proxy/policy/pull/481))
- **A `?` glob no longer ranks as an exact name.** `tool: "hr-?"` tied with
  `tool: hr-a`, so declaration order picked the route and the route table and
  APL dispatch could disagree. It now ranks below an exact name or a list.
  ([#481](https://github.com/praxis-proxy/policy/pull/481))
- **A declined credential no longer makes a resolver optional.** A resolver that
  declined a value it does not recognize was excused when any slot was filled,
  so a valid user token plus `x-partner-key: x` was admitted with no client.
  Such a request now denies with `auth.unrecognized_credential` unless another
  resolver for that role fills the slot. A flat list whose resolvers for
  different slots share one header now denies; use a `first_applicable:` group.
  ([#477](https://github.com/praxis-proxy/policy/pull/477))
- **An `authentication:` override that cannot be built denies.** A plain
  resolver step's `config:` override, such as a stricter audience on one route,
  fell back to the plugin's own config when it could not be built, so the route
  lost its narrowing. It is now built on first use and, until it builds, denies
  with `auth.resolver_unavailable` and alarm
  `authentication_override_unavailable`, retrying with backoff.
  ([#477](https://github.com/praxis-proxy/policy/pull/477))
- **The JWT resolver refuses a lenient `on_error`, and overrides are checked at
  load.** Under `on_error: ignore` an `identity/jwt` error let the request on
  unchecked, and `disable` turned the resolver off until reload. It now requires
  `fail`, as the other identity resolvers do. Every `authentication:` `config:`
  override and route `plugins:` override is checked by its plugin's factory at
  load, and an unknown `on_error` fails the load. Adds
  `PolicyEngine::validate_route_override`.
  ([#477](https://github.com/praxis-proxy/policy/pull/477))
- **A `DPoP` proof is consumed once per process.** Each resolver instance had
  its own replay store, so a proof accepted on one tool was accepted again on a
  route that overrides the resolver, and a reload emptied the store. The default
  factory keeps one store per issuer for the process. A full store denies with
  `auth.dpop_replay_unavailable` rather than evict a live entry. The facade
  exports `ReplayGuard`, `InMemoryReplayGuard` and
  `ValkeyReplayGuard::from_config`, for a host to size or share the store
  through `JwtIdentityFactory::with_replay_guard`.
  ([#477](https://github.com/praxis-proxy/policy/pull/477))
- **A failed delegation never grants.** Under `on_error: ignore`, a failed
  delegator set `delegation.granted` with no minted credential, so
  `require(delegation.granted)` passed and the host forwarded the caller's own
  credential, and an earlier grant outlived a later failed step. A `delegate`
  step now succeeds only when it mints a credential, and each step clears
  `delegation.granted*` first. A step that mints nothing sets
  `RawCredentialsExtension::delegation_unmet`, so the host can strip or refuse
  the caller's credential.
  ([#478](https://github.com/praxis-proxy/policy/pull/478))
- **The host keeps the caller's credentials after a `delegate` step.** Merging a
  plugin's capability-filtered view replaced `raw_credentials`, so
  `inbound_tokens` came back empty and the host could not strip the caller's
  credential. The merge now keeps them, only adds `delegated_tokens` entries,
  and never clears `delegation_unmet`.
  ([#478](https://github.com/praxis-proxy/policy/pull/478))
- **Only the delegation path adds delegated tokens.** Any plugin could add
  `raw_credentials.delegated_tokens` entries, which the host attaches upstream.
  Such a change is now rejected outside the APL route handler's `delegate(...)`
  steps. The `write_delegated_tokens` capability was never enforced and has no
  effect. ([#478](https://github.com/praxis-proxy/policy/pull/478))
- **Framework-only capabilities cannot be granted from configuration.** A
  `__framework_*` capability in a plugin entry or route `plugins:` override
  fails the load, and the APL route handler never takes one from a plugin.
  ([#478](https://github.com/praxis-proxy/policy/pull/478))
- **`delegator/oauth` refuses attenuation it cannot enforce, and `delegate`
  steps refuse unknown keys.** `actions` and `resource_template` were ignored,
  so the minted token was not narrowed; the step now denies with
  `delegation.attenuation_unsupported`, as `delegator/vault` does. A step key
  outside `target`, `audience`, `permissions`, `subject`, `actor`,
  `target_type`, `auth_enforced_by`, `attenuation` and `on_error` was dropped,
  so a misspelled `permissions` let the IdP pick the scope. It now fails the
  load, as do invalid `subject`, `actor`, `permissions` and `attenuation`
  values. ([#478](https://github.com/praxis-proxy/policy/pull/478))
- **An elicitation retry must come from the approver the request selects.** When
  `from` depends on data the caller chooses, an approval from one account's
  approver cleared a call for another account. A retry now resolves `from` again
  and denies with `elicitation.approver_mismatch`, whatever `on_error` says,
  when the approver differs, is missing, or does not resolve. A `from` that does
  not resolve also denies a first call with that code, so `on_error: continue`
  no longer skips the approval. The runtime passes the resolved approver to
  elicitation plugins in the payload's `from`.
  ([#482](https://github.com/praxis-proxy/policy/pull/482))
- **`on_error: continue` no longer skips approval for a caller-supplied id.** An
  invented, spent, expired or out-of-scope `X-Policy-Elicitation-Id` now always
  denies with `elicitation.unknown_id`, `elicitation.binding_mismatch`,
  `elicitation.expired`, `elicitation.invalid` or
  `elicitation.scope_not_satisfied`, and under the default `on_error: deny`
  these codes replace the step's rule source. On a check or validate, `continue`
  applies only to a channel that cannot be reached.
  ([#482](https://github.com/praxis-proxy/policy/pull/482))
- **CEL and OPA bound their evaluations.** A CEL comprehension or Rego join over
  a client-supplied array had no budget, and kept its blocking thread past the
  step timeout, so repeated requests could fill the blocking pool. CEL stops at
  `max_iterations` (default 100000), OPA at `max_evaluation_ms` (default 250),
  and each decision point runs at most `max_concurrent_evaluations` (default 64)
  at once, denying past a budget with `pdp.evaluation_budget_exceeded` and past
  the cap with `pdp.evaluation_capacity_exceeded` whatever `on_error` says. A
  refusal logs alarm `pdp_evaluation_capacity_exceeded` and an overrun
  `pdp_evaluation_budget_exceeded`, each with its `dialect`, at most once a
  minute per decision point. Raise the limits on the `global.pdp` entry if a
  policy needs more. The regorus `graph` builtins are no longer compiled in, a
  call to a function the build does not provide denies even under `on_error:
  allow`, and `numbers.range` returns at most 100000 elements.
  ([#479](https://github.com/praxis-proxy/policy/pull/479))
- **CEL and OPA no longer cache an error decision.** With a `cache:` block, the
  allow that `on_error: allow` gives on an error was served for `ttl_seconds`,
  so one transient error admitted every later identical request. No decision
  produced by an error is cached now.
  ([#479](https://github.com/praxis-proxy/policy/pull/479))
- **The quota plugin refuses a `mode` or `on_error` that cannot enforce.**
  `quota/limitador` loaded with modes that drop a deny and with `on_error:
  ignore` or `disable`. It now requires `mode: sequential` and `on_error: fail`,
  as `ratelimit/limitador` does, including in a route `plugins:` override. The
  quota's own `config.on_error` (`deny` or `allow`) is unchanged.
  ([#479](https://github.com/praxis-proxy/policy/pull/479))
- **Payload fields that flatten to one attribute key are refused.** `{"payment":
  {"amount": 1000000}, "payment.amount": 5}` wrote both to
  `args.payment.amount`, and the decoy could win. Such a call now denies with
  `args.ambiguous_key`, and such a response with `result.ambiguous_key`.
  ([#480](https://github.com/praxis-proxy/policy/pull/480))
- **A field rule no longer skips a dotted spelling of its field.** `{"user.ssn":
  "123"}` is `result.user.ssn` to predicates, but `result: {user.ssn: redact}`
  found nothing and sent it unredacted. A field rule or `do:` field op whose
  field the payload holds under a dotted name now denies with
  `args.dotted_field_unreachable` or `result.dotted_field_unreachable`.
  ([#480](https://github.com/praxis-proxy/policy/pull/480))
- **A dotted name too deep to nest denies instead of aborting the host.** One
  argument, result or header name with about 100k dots overflowed the stack in
  CEL or OPA input building and aborted the process. A key deeper than
  `MAX_STRUCTURED_DEPTH` (128) now denies the CEL, OPA or `kubernetes-sar` step
  with `pdp.input_too_deep`, whatever `on_error` says.
  ([#480](https://github.com/praxis-proxy/policy/pull/480))
- **A dotted header name no longer hides another header from OPA.** A client
  header `x-bot-score.z` turned `input.http.request_headers["x-bot-score"]` into
  an object and hid the gateway's value. OPA now keeps header names whole, as
  CEL does; Rego that read a dotted header through nested fields must use the
  full name. ([#480](https://github.com/praxis-proxy/policy/pull/480))
- **APL `==` between an integer and a float is exact.** Above 2^53, distinct
  values compared equal after the integer was converted to a float. An integer
  now equals a float only when the float converts back to that exact integer.
  ([#480](https://github.com/praxis-proxy/policy/pull/480))
- **An empty subject id has no session.** A subject with an empty id, such as a
  JWT with `"sub": ""`, made every such caller share one session and budget. It
  now gets no session and no store slot, as an unauthenticated request does.
  ([#487](https://github.com/praxis-proxy/policy/pull/487))
- **Session keys no longer collide.** Keys hashed joined fields to 64 bits, so
  an `agent.session_id` of `agent-007:gateway` named another agent's
  identity-tier bucket, and subject `alice:ops` with session `x` shared one with
  `alice` and `ops:x`. Keys are now unambiguous (see Changed).
  ([#482](https://github.com/praxis-proxy/policy/pull/482))
- **The memory session store is bounded.** `MemorySessionStore` grew without
  bound. It now holds at most 100,000 sessions and 1,000 per subject, set with
  `global.session_store: { kind: memory, max_sessions, max_sessions_per_subject
  }` (each at least 1, the per-subject limit no larger than `max_sessions`,
  unknown keys refused), and an optional sliding `ttl_seconds` expires idle
  sessions. A full store never evicts a live session, which would drop its
  taint: a new session is denied with `session.capacity_exceeded` and alarm
  `session_store_capacity_exceeded`.
  ([#482](https://github.com/praxis-proxy/policy/pull/482))
- **`kind: valkey` refuses `ttl_seconds: 0`.** `EXPIRE` with 0 deleted the key
  on every append, so taint never persisted.
  ([#482](https://github.com/praxis-proxy/policy/pull/482))

### Documentation

- **APL comparison types are documented.** `==` and `!=` are typed, while `<`,
  `<=`, `>` and `>=` coerce numeric strings. The grammar shows how an
  equality-shaped deny rule misses a differently typed argument.
  ([#480](https://github.com/praxis-proxy/policy/pull/480))
- **Session tier 0 is host- or issuer-established.** A host that copies a
  client-chosen value into `agent.session_id` lets that client reset its session
  taint. ([#474](https://github.com/praxis-proxy/policy/pull/474))
- **Model serving demo.** The README demos table lists the model serving
  gateway demo.

### Internal

- Update the JWT test fixtures to rsa 0.10 and rand 0.10
  ([#467](https://github.com/praxis-proxy/policy/pull/467)), and update
  testcontainers for the Valkey tests
  ([#468](https://github.com/praxis-proxy/policy/pull/468)).
- Keep tokio on 1.54 so the whole workspace, tests included, builds on Rust
  1.92. tokio 1.55 moves its `parking_lot` feature to parking_lot 0.13, which
  needs Rust 1.95, and testcontainers turns that feature on.
- Update the PR review tracker workflow
  ([#469](https://github.com/praxis-proxy/policy/pull/469),
  [#475](https://github.com/praxis-proxy/policy/pull/475)) and remove the PR
  description requirement
  ([#473](https://github.com/praxis-proxy/policy/pull/473)).

## [0.9.0] - 2026-12-17

### Added

- **Routed provider credentials.** `assertions.request.credential` binds the
  credential of the provider a router chose, limited to named clusters and
  presented as a bearer token or API key. Routes opt in with `allow:`, and
  `restrict: { allow_credentials: ... }` narrows the set per caller. An allow
  carries `PipelineResult::credential_plan`, which the host passes to
  `PolicyEngine::bind_credential` after routing; the caller's credentials never
  travel with it. `credential_bind:` plugins see names, never keys, and
  `present:` on `secret.<name>` header entries writes a static secret the way
  its provider expects.
  ([#446](https://github.com/praxis-proxy/policy/pull/446))
- **HTTP header route matching.** An `http:` selector takes a `headers:` map of
  exact values or `{ regex: ... }` matchers. More conditions outrank fewer and
  exact outranks regex, after path, scope and method. Invalid names, regexes or
  shapes fail the load; logs name the route by header names, never values.
  ([#454](https://github.com/praxis-proxy/policy/pull/454))
- **Conditional authentication.** An `authentication:` entry can be a
  `when:`/`do:` step or a `first_applicable:` group that runs its first
  matching branch and may declare the slot it `fills:`. `exclusive: true`
  denies `auth.ambiguous_credential` when more than one branch holds. Failures
  deny with `auth.condition_error`, `auth.slot_collision`,
  `auth.slot_unfilled` or `auth.resolver_unavailable`; lists without these
  entries behave as before.
  ([#448](https://github.com/praxis-proxy/policy/pull/448))
- **APL header conditions and CEL `when:`.** Quoted subscripts such as
  `http.request_headers['x-api-key']`, a `starts_with` operator, and
  `http.authorization.scheme` and `.credentials` attributes. A `when:` in
  `authentication:` or `authorization:` may be `{ cel: "<expr>" }`, compiled at
  load by the `cel` decision point; an error, non-boolean, panic or timeout
  denies.
  ([#448](https://github.com/praxis-proxy/policy/pull/448))
- **Decision notes.** `DecisionLog::record_note` records engine choices, such
  as `authentication.branch_selected`, written by the reference audit logger as
  `decision_notes` and by the OCSF sink under `unmapped`.
  ([#448](https://github.com/praxis-proxy/policy/pull/448))
- **Delegation chain from the `act` claim.** `role: user` `identity/jwt` and
  `oauth/introspection` resolvers read an RFC 8693 `act` claim into the
  delegation chain, so `delegation.*` attributes carry real values. A malformed
  `act`, or one on a `client` or `caller_workload` credential, denies with
  `auth.mapping_failed`.
  ([#337](https://github.com/praxis-proxy/policy/pull/337))
- **`delegator/oauth` `scheme_prefix`.** Sets the text written before the
  minted token; defaults to `"Bearer "`, and `""` sends it bare. A prefix with a
  control character fails the load, here and in `delegator/vault`.
  ([#421](https://github.com/praxis-proxy/policy/pull/421))
- **Token rate limiting.** `ratelimit/limitador` counts tokens with
  `unit: tokens` and `missing_usage_charge` on `ratelimit.llm_input` (check
  only) and `ratelimit.llm_output` (charge).
  ([#417](https://github.com/praxis-proxy/policy/pull/417))
- **Rate-limit headers on 429.** `ratelimit/limitador` denials carry draft-03
  `X-RateLimit-Limit`, `-Remaining` and `-Reset` under
  `details["http.headers"]`.
  ([#424](https://github.com/praxis-proxy/policy/pull/424))
- **Shared Redis rate-limit counters.** With the
  `experimental-ratelimit-redis` feature, a host registers its provider with
  `RateLimitFactory::with_redis_provider` and configures `storage: redis` under
  the `check_persistent_ratelimit` capability. Request and token budgets in one
  namespace keep separate counters.
  ([#435](https://github.com/praxis-proxy/policy/pull/435),
  [#457](https://github.com/praxis-proxy/policy/pull/457))
- **Resilient `metadata/http` sources.** OAuth2 client-credentials tokens are
  cached and retired on `401`; caches revalidate with `ETag`, honor
  `Cache-Control: max-age`, and may serve stale for `max_stale_seconds`.
  Per-source concurrency limits, a circuit breaker and single-flight misses
  bound upstream load.
  ([#427](https://github.com/praxis-proxy/policy/pull/427))
- **Shared `metadata/http` response cache.** `cache.store` selects a Valkey
  backend shared across processes, keyed by an operator HMAC secret, with a
  namespace-wide refusal epoch on `401`. `response.projection` selects JSON
  Pointer paths before publish or cache, and the load fails when a policy reads
  an unprojected path. `max_entry_bytes` and `on_oversize` bound entries.
  ([#445](https://github.com/praxis-proxy/policy/pull/445))
- **Outbound callout TLS, tracing and metrics.** Host-owned
  `request.tls_profile` with extra roots and mTLS, bound to its destinations;
  opt-in W3C `traceparent` propagation; `PolicyEngine::set_callout_observer`
  and bounded `CalloutMetrics` with Prometheus output.
  ([#437](https://github.com/praxis-proxy/policy/pull/437))
- **Cached-input and reasoning token counts.** `TokenUsage` and the completion
  slot carry `cached_input` and `reasoning` token counts when the host reports
  them.
  ([#433](https://github.com/praxis-proxy/policy/pull/433))

### Changed

- **Breaking authentication config types.** `RouteIdentityConfig.steps` is a
  `Vec<AuthenticationEntry>` and `RouteIdentityStep` becomes `ResolverStep`;
  use `resolver_steps()` to walk every named resolver. Rate-limit and
  revocation configs are `RouteStepList`. `resolve_identity_plugins_for_route`
  is renamed `identity_resolvers_named_by_route` and is not a dispatch list.
  `Effect` gains `WhenPdp`.
  ([#448](https://github.com/praxis-proxy/policy/pull/448))
- **Breaking: mixed-case header names in APL fail the load.** They never
  matched, since bag header names are lowercase. A header name containing a dot
  is now one key in CEL input.
  ([#448](https://github.com/praxis-proxy/policy/pull/448))
- **Decision points are built by the engine.** `global.pdp` loads without
  `register_apl`, and a bad entry fails the load.
  ([#448](https://github.com/praxis-proxy/policy/pull/448))
- **Breaking: `identity/jwt` requires `mode: sequential`, and
  `oauth/introspection` requires `audiences` or
  `skip_audience_validation: true`.**
  ([#337](https://github.com/praxis-proxy/policy/pull/337))
- **Breaking for `audit/ocsf` consumers.** Records declare OCSF `1.10.0`, and
  signatures move to `attestation_list[0].signatures[0].value`;
  `sign::signature_value` reads either location.
  ([#412](https://github.com/praxis-proxy/policy/pull/412))
- **Breaking HTTP callout errors.** `HttpRequestError` is `#[non_exhaustive]`
  and `Transport { error, attempts }` reports dispatched attempts.
  `HttpTransportError` adds `UnauthorizedIo` and `UnauthorizedResponseTooLarge`.
  ([#427](https://github.com/praxis-proxy/policy/pull/427))
- **Breaking Rust API additions.** Struct literals and exhaustive matches must
  account for routed credential fields and variants
  ([#446](https://github.com/praxis-proxy/policy/pull/446)),
  `RequestExtension::trace_flags`
  ([#437](https://github.com/praxis-proxy/policy/pull/437)),
  `OAuthDelegatorConfig::scheme_prefix`
  ([#421](https://github.com/praxis-proxy/policy/pull/421)), new `TokenUsage`
  fields ([#433](https://github.com/praxis-proxy/policy/pull/433)), and
  `Extensions::check_persistent_ratelimit` with
  `Capability::CheckPersistentRatelimit`
  ([#435](https://github.com/praxis-proxy/policy/pull/435)).
- **Limitador 0.16.0.** Rate-limit conditions run in Limitador's own CEL
  environment, sharing the `cel` crate with the decision point. A missing map
  key makes a condition false, and `panic = "abort"` builds are no longer
  refused.
  ([#434](https://github.com/praxis-proxy/policy/pull/434))
- **Dependency updates.** Limitador 0.15.0
  ([#429](https://github.com/praxis-proxy/policy/pull/429)), CEL 0.16.1
  ([#428](https://github.com/praxis-proxy/policy/pull/428)), serde_json
  1.0.157 ([#430](https://github.com/praxis-proxy/policy/pull/430)), ecdsa
  0.17.1 for the yanked 0.17.0 (RUSTSEC-2026-0675, P-521 only; unused here)
  ([#447](https://github.com/praxis-proxy/policy/pull/447)), and getrandom,
  http, redis, rustls, sha2 and rcgen updates and lockfile refreshes
  ([#464](https://github.com/praxis-proxy/policy/pull/464)).

### Fixed

- **CEL evaluation off the async worker.** The `cel` decision point runs on
  Tokio's blocking pool, so a slow expression no longer stalls its worker and
  timeouts fire on time.
  ([#452](https://github.com/praxis-proxy/policy/pull/452))
- **Duplicate plugin shutdown.** Overlapping `shutdown` calls share one
  teardown, and a cancelled shutdown resumes without replaying hooks that
  already returned.
  ([#453](https://github.com/praxis-proxy/policy/pull/453))
- **Route cache and overlapping loads.** A request racing a reload no longer
  caches plugins from the replaced config, and concurrent loads no longer
  compile APL against each other's decision points or plugins.
  ([#448](https://github.com/praxis-proxy/policy/pull/448))
- **Bounded token fallback.** `missing_usage_charge` above `u32::MAX` fails the
  load, so large fallbacks cannot wrap a counter.
  ([#417](https://github.com/praxis-proxy/policy/pull/417))
- **Inline JWK `kid`.** An `identity/jwt` inline JWK that declares a `kid`
  now verifies tokens naming it.
  ([#422](https://github.com/praxis-proxy/policy/pull/422))
- **API key file reloads.** Reloads publish in order under one lock, off the
  async worker, so a revoked key cannot be restored by a racing reload.
  ([#423](https://github.com/praxis-proxy/policy/pull/423))

### Internal

- Proposals for Budget Admission
  ([#418](https://github.com/praxis-proxy/policy/pull/418)) and the tenant
  boundary model ([#411](https://github.com/praxis-proxy/policy/pull/411)); a
  plan for routed provider credential injection
  ([#415](https://github.com/praxis-proxy/policy/pull/415)).
- Update the maintainers list and the PR review tracker workflow.
- Use the same Valkey image for coverage and integration CI.
  ([#463](https://github.com/praxis-proxy/policy/pull/463))

## [0.8.0] - 2026-12-04

### Added

- **Model-keyed rate limiting.** `ratelimit.llm_input` runs after
  `cmf.llm_input` allows and before the upstream LLM call. Limitador bindings
  can use `llm.model.id` and `llm.input.*`; the hook is valid only on `llm:`
  routes or under `global`.
  ([#405](https://github.com/praxis-proxy/policy/pull/405))
- **OIDC Discovery for `identity/jwt`.**
  `decoding_key: { kind: oidc_discovery }` discovers JWKS and asymmetric
  algorithms from a trusted issuer, validates issuer and URL authority, and
  refreshes on verification with bounded frequency. Explicit algorithms can
  only narrow the provider's list; failed refreshes retain the last good
  configuration. Requires `perform_http`.
  ([#391](https://github.com/praxis-proxy/policy/pull/391))
- **Kubernetes identity and authorization.** `identity/kubernetes-token-review`
  authenticates bearer tokens through TokenReview, checks audiences, and caps
  cached answers at token expiry. The `kubernetes-sar` PDP evaluates resource
  and non-resource SubjectAccessReviews with CEL fields; expression failures
  deny, and API outages follow `on_error` (default `deny`). Both use the host
  HTTP transport and support rotating reviewer tokens.
  ([#361](https://github.com/praxis-proxy/policy/pull/361),
  [#389](https://github.com/praxis-proxy/policy/pull/389))
- **HTTP Basic identity.** `identity/basic` verifies RFC 7617 credentials
  against `.htpasswd` or YAML user directories, with bounded bcrypt, argon2,
  sha256crypt and sha512crypt costs, concurrency, refresh and failure limits.
  This is a non-FIPS feature; FIPS hosts must enforce
  `CryptoCapabilityReport::fips_profile_is_safe()` at startup.
  ([#340](https://github.com/praxis-proxy/policy/pull/340))
- **Delegated Basic verification.** An `http` directory sends separate user-id
  and password JSON fields to a verification service. HTTPS is required unless
  `allow_cleartext` is explicit; redirects are refused. Service credentials
  use declared secrets, and bounded positive/negative caches use credential
  MACs. The positive TTL is the revocation window; service expiry is enforced.
  ([#399](https://github.com/praxis-proxy/policy/pull/399))
- **Revocation checks.** `revocation:` lists select sequential, fail-closed
  `revocation.check` plugins at global, default, group and route scopes. Checks
  run before and after `Pre` pipelines and after `Post` pipelines; every
  resolved identity must be vouched for. `engine_settings.require_revocation`
  rejects uncovered authentication routes at load.
  ([#354](https://github.com/praxis-proxy/policy/pull/354))
- **OAuth introspection identity and revocation.** `oauth/introspection` uses
  RFC 7662 to authenticate opaque bearer tokens or check revocation, sharing
  one cache. TTL defaults to zero and never outlives `exp`; active identity
  answers validate `exp`, `nbf`, issuer and configured audiences. Tokens are
  sent only to their recorded issuer. Combining this resolver with
  `identity/jwt` on one header remains unsupported
  ([#379](https://github.com/praxis-proxy/policy/issues/379)).
  ([#354](https://github.com/praxis-proxy/policy/pull/354))
- **Credential helpers.** `RawInboundToken::with_issuer` records the validating
  issuer without exposing the token in serialization or `Debug`.
  `praxis_policy_core::http::form_urlencode_component` supports RFC 6749 Basic
  credentials.
  ([#354](https://github.com/praxis-proxy/policy/pull/354))
- **HTTP metadata source.** `metadata/http` acquires bounded, atomic JSON facts
  through static-authority GET/POST callouts, with context-aware encoding,
  method-safe retries, strict status/media checks and duplicate detection.
  Granted bearer, custom-header or Basic secrets follow rotation. Optional
  caches partition by principal, tenant and credential; callout audits report
  cache-key exemptions and `AcquiredFacts::with_cache` stamps cache provenance.
  ([#385](https://github.com/praxis-proxy/policy/pull/385),
  [#387](https://github.com/praxis-proxy/policy/pull/387))
- **Named private destinations and rotation observers.**
  `HyperTransport::with_private_destinations` permits explicitly listed private
  hosts, ports and networks; `PrivateDestinations` supports custom transports.
  `SecretRef::observe_rotation` announces changes before publication, while
  `SecretProvider::tracks_rotation` declares whether unchanged bytes guarantee
  unchanged credentials.
  ([#387](https://github.com/praxis-proxy/policy/pull/387))
- **Metadata callout contracts.** `HostServices::remaining_invocation_time` and
  `Extensions::with_invocation_deadline` propagate invocation budgets. Stable
  error codes, `MetadataCalloutAuditEvent` and `CalloutObserver` provide
  bounded, value-free reporting.
  ([#365](https://github.com/praxis-proxy/policy/pull/365))
- **Acquired-metadata projections and assertions.** CEL and OPA receive lossless
  JSON facts; Cedar receives value and provenance records, with empty top-level
  objects present for absence checks. Assertions project validated
  `metadata.<instance>.<path>` values after a reachable `fetch(instance)`.
  Credential targets require explicit opt-in and emit structured
  `DecisionWarning` entries, serialized by JSON and OCSF audit sinks.
  ([#350](https://github.com/praxis-proxy/policy/pull/350))
- **Resource and prompt payload projection.** APL reads and edits resource
  references, fetched resources and rendered prompt content, denying missing
  or ambiguous write-back targets. Fixed-envelope and read-only paths are
  validated at load. Only the first resource part and flat prompt content are
  projected; multi-part and gateway adapter limits remain documented.
  ([#305](https://github.com/praxis-proxy/policy/pull/305))
- **Plugin-facing secret reads.** `InitExtensions::resolve_secret` resolves a
  declared value granted by `read_secret:<name>` during initialization; absent
  grants and undeclared values fail distinctly. `SecretRef::fixed` is public
  under `test-util`.
  ([#384](https://github.com/praxis-proxy/policy/pull/384))

### Changed

- **Breaking Rust API additions.** Exhaustive literals and matches must account
  for `DecodingKeySource::OidcDiscovery`; `EngineSettings::require_revocation`;
  `GlobalConfig::revocation`, `PolicyGroup::revocation`,
  `RouteEntry::revocation`;
  `ConfigScope::{Revocation, RevocationStep}`;
  `RouteResolutionError::RevocationUnavailable`; and `RawInboundToken::issuer`.
  Prefer defaults or constructors where available.
  ([#391](https://github.com/praxis-proxy/policy/pull/391),
  [#354](https://github.com/praxis-proxy/policy/pull/354))
- **Breaking metadata and assertion APIs.** `MetadataFetchOutcome` adds
  `metadata`, `cedar_metadata` and `metadata_provenance`; `HeaderEntry` and
  `ResolvedHeader` add `allow_credential_target`. `SourceRejection` gains
  variants and becomes non-exhaustive. `SourcePath::Metadata` contains a
  validated `MetadataPath`; use `instance()` and `segments()`. Cedar schemas
  must declare `context.metadata` and `context.metadata_provenance`. All
  assertions targeting `Authorization`, `Proxy-Authorization`, `Cookie` or
  `Set-Cookie` now require `allow_credential_target: true`.
  ([#350](https://github.com/praxis-proxy/policy/pull/350))
- **Breaking PDP factory and decision APIs.** `PdpFactory` moves to
  `praxis_policy_apl_runtime` (the facade path stays the same); `build` takes
  `&PdpHostServices`. Install the HTTP transport before loading HTTP-backed
  PDPs. `PolicyEngine::http_transport` exposes it. `PdpDecision` literals must
  set the new `cacheable` field; outage fallback allows are not cached. The
  `cedar`, `cel` and `opa` features now require a selected crypto backend.
  ([#389](https://github.com/praxis-proxy/policy/pull/389))
- **Breaking route capability scoping.** Ordinary `run()` and field-pipeline
  plugin capabilities apply only to the request or response half where they
  run. Opposite-half predicates reading client or workload attributes need
  host baseline grants. Delegation, elicitation and metadata-fetch grants
  remain route-wide. Metadata access is inferred independently per half from
  route expressions and PDP dependencies; custom resolvers can implement
  `PdpResolver::requires_metadata`.
  ([#335](https://github.com/praxis-proxy/policy/pull/335))
- **Breaking OCSF audit construction.** `OcsfAuditConfig` replaces `destination`
  and `exporters` with `output: OutputSelection` and removes `Default`; use
  `OcsfAuditConfig::new`. YAML shape is preserved, but missing, conflicting or
  empty outputs now fail parsing.
  ([#280](https://github.com/praxis-proxy/policy/pull/280))
- **Breaking Basic directory lookup.** `CredentialDirectory::lookup` takes a
  decoded `BasicCredential` instead of a user-id, and the trait gains a
  defaulted `initialize` method.
  ([#399](https://github.com/praxis-proxy/policy/pull/399))
- **Breaking file-secret symlink handling.** With `base_dir` set, absolute
  symlinks are refused even when their target is inside; use relative links,
  as Kubernetes projected Secret volumes do.
  ([#338](https://github.com/praxis-proxy/policy/pull/338))
- **Deadline-aware HTTP retries.** `execute_with_retry` bounds attempts and
  shrinks retry budgets, returning `HttpTransportError::Timeout` on expiry.
  Request-time host services also enforce the invocation deadline.
  ([#365](https://github.com/praxis-proxy/policy/pull/365))
- **Dependency updates.** Upgrade `jsonwebtoken` to 12.0.0, CEL to 0.16.0 and
  Regorus to 0.15.0; update hashbrown to 0.17.2 and Redis to 1.8.3.
  ([#390](https://github.com/praxis-proxy/policy/pull/390),
  [#396](https://github.com/praxis-proxy/policy/pull/396),
  [#395](https://github.com/praxis-proxy/policy/pull/395),
  [#394](https://github.com/praxis-proxy/policy/pull/394))

### Fixed

- **Secret declaration reloads.** `reload_secrets` preserves running policy and
  plugin state; `reload_secrets_with_key` replaces declarations and provenance
  key together. Failed reads or validation preserve active bindings. In-flight
  calls keep one validated key for both audit hashes; refresh reports and
  provider health preserve committed results and outage history.
  ([#291](https://github.com/praxis-proxy/policy/pull/291))
- **Route plugin overrides.** Capability overrides now apply to delegation and
  elicitation. Dropping required identity/rate-limit secret grants fails load;
  override instances shut down with the engine or when retired by a rebuild.
  ([#384](https://github.com/praxis-proxy/policy/pull/384))
- **JWT algorithm checks.** Mixed-family issuer algorithm lists accept valid
  tokens of each family. A token naming a key from another family denies as
  `auth.algorithm_mismatch`; empty HMAC secrets fail configuration.
  ([#391](https://github.com/praxis-proxy/policy/pull/391),
  [#390](https://github.com/praxis-proxy/policy/pull/390))
- **Revocation and identity consistency.** Unavailable or disabled checkers
  deny with status 503. Introspection cache expiry follows absolute wall-clock
  `exp`; failed refreshes are not cached. Replacing an identity drops its old
  raw token unless supplied again with `IdentityPayload::supply_inbound_token`.
  Identity slots now implement `PartialEq` and `Eq`.
  ([#354](https://github.com/praxis-proxy/policy/pull/354))

### Security

- **File-secret containment.** Files open beneath `base_dir` without a later
  path lookup, preventing symlink-swap races on initial and refresh reads.
  Escaping links are refused; relative internal links remain supported.
  Windows confinement remains untested.
  ([#338](https://github.com/praxis-proxy/policy/pull/338))
- **JWT diagnostics.** Malformed JWKS bodies are never logged; key diagnostics
  are bounded and escaped. PPE enforces the 256 KiB body ceiling independently
  of the host transport. JWKS and discovery URL queries are redacted in logs
  and `Debug`.
  ([#391](https://github.com/praxis-proxy/policy/pull/391))
- **Callout and metadata redaction.** `HttpRequest::Debug` exposes only scheme
  and host. CEL metadata diagnostics omit acquired values, provenance and
  normalized source errors from audit records.
  ([#385](https://github.com/praxis-proxy/policy/pull/385),
  [#350](https://github.com/praxis-proxy/policy/pull/350))

### Internal

- Fix standalone PDP differential package verification with a default crypto
  feature that the facade disables for FIPS; replace yanked `pin-project-lite`
  versions with 0.2.19 in both lockfiles.
- Reorganize documentation into Getting started, Guides, Concepts, APL and
  Reference, with landing pages and a gateway integration guide. Add a tested
  Basic-auth recipe covering file and HTTP directories and host obligations.
  ([#362](https://github.com/praxis-proxy/policy/pull/362),
  [#403](https://github.com/praxis-proxy/policy/pull/403))
- Add Basic-auth decoding, directory lookup and password-verification
  benchmarks for known and unknown users, with recorded baselines.
  ([#402](https://github.com/praxis-proxy/policy/pull/402))
- Exercise issuer revocation, introspection outages, timeouts and recovery
  through the reference host; add an opt-in live Keycloak revocation test.
  ([#407](https://github.com/praxis-proxy/policy/pull/407))
- Document a proposal for selecting individual CMF content parts with APL
  `match:` entries. Runtime implementation remains pending.
  ([#201](https://github.com/praxis-proxy/policy/pull/201))
- Update `actions/create-github-app-token` to 3.4.0.
  ([#393](https://github.com/praxis-proxy/policy/pull/393))

## [0.7.0] - 2026-11-20

### Added

- **Typed metadata source dispatch.** `MetadataFetchHook`,
  `MetadataFetchRequest` and `MetadataFetchResult` let callers select one
  configured source and invoke its `metadata.fetch` handler through the normal
  executor, with capability filtering and error handling. The framework owns
  validation, provenance stamping and installation of acquired facts.
  ([#281](https://github.com/praxis-proxy/policy/pull/281))
- **APL metadata fetching.** `fetch(name)` acquires immutable facts in
  `authorization.pre_invocation` and makes them available immediately to later
  predicates and PDPs under `metadata.<name>.*`. Sources are validated at load;
  each source may be fetched once per compiled route, and fetches cannot run in
  `parallel`. `on_error: fail` stops authorization without publishing a record;
  `ignore` publishes a valid source error record and continues. Malformed or
  missing records and framework failures always fail closed.
  `praxis_policy_apl_core::step` adds `FetchStep`, `MetadataFetchOutcome` and
  `MetadataFetchError`. The new `PluginInvoker::fetch_metadata` method defaults
  to rejecting unsupported fetches, preserving existing implementations.
  `AcquiredFacts::validate()` exposes the core record validation rules.
  ([#287](https://github.com/praxis-proxy/policy/pull/287))

### Changed

- **Breaking for Rust callers:** `Effect` adds `Fetch`; downstream exhaustive
  matches must handle the new variant. `RouteDispatchPlan` adds
  `metadata_entries`; exhaustive struct literals must initialize it or use
  `..Default::default()`, and exhaustive destructuring must name the field or
  use `..`. Both types are also reachable through the `praxis_policy` facade's
  crate re-exports. `RoutePluginEntry::pick_entry` takes a new leading
  `requested_family` argument; pass the dispatching hook's `HookTypeDef::NAME`.
  ([#287](https://github.com/praxis-proxy/policy/pull/287))
- **Breaking for metadata sources:** a plugin reached by APL `fetch(name)` must
  use `mode: sequential`; `transform` and other modes cannot return the awaited
  typed record required for publication. Sources must declare `metadata.fetch`
  and use `on_error: fail` or `ignore`.
  ([#287](https://github.com/praxis-proxy/policy/pull/287))

### Fixed

- **APL step dispatch picked hooks across families.** A plugin that registered
  a CMF hook alongside an unphased hook such as `metadata.fetch`,
  `identity.resolve` or `token.delegate` could have a `run()` step dispatched to
  the unphased hook, depending on hash order, and denied with a payload type
  mismatch. Step dispatch now also matches the hook family.
  ([#287](https://github.com/praxis-proxy/policy/pull/287))
- **Experimental rate-limiter dependency maintenance.** Updated Limitador to
  `0.14.1`, removing its Postcard default-feature dependency on unmaintained
  `heapless 0.7.17` and the unused transitive dependencies it pulled in.
  ([#355](https://github.com/praxis-proxy/policy/pull/355))

### Internal

- Documented revocation and transaction-token requirements, including proposed
  enforcement points, signal freshness, credential lineage and phased delivery.
  This is a design document; runtime enforcement is not implemented.
  ([#284](https://github.com/praxis-proxy/policy/pull/284))
- Added supply-chain maintenance exceptions for unmaintained `chrono` and
  `chrono-tz` (RUSTSEC-2026-0543 and RUSTSEC-2026-0555), which remain runtime
  dependencies of the engine and bundled PDPs with no patched release.

## [0.6.0] - 2026-11-06

### Added

- **JWT and DPoP under FIPS.** The `jwt-openssl-fips` feature verifies
  `identity/jwt` tokens and DPoP proofs with system OpenSSL under the FIPS
  provider, while `jsonwebtoken` keeps parsing, JWKS selection and claim
  validation. It requires `fips` and cannot be combined with `jwt`, which
  keeps AWS-LC. RS256 to RS512, PS256 to PS512, ES256 and ES384 are
  supported, with RSA keys of 2048 to 8192 bits and a FIPS 186-5 public
  exponent, and EC keys on P-256 or P-384. Other inline and file keys are
  refused at load, other JWKS entries are skipped on refresh, and other
  client-supplied DPoP proof keys are refused when the proof is verified. The
  DPoP `ath` hash and JWK thumbprint use the shared SHA-256 backend.
  `fips,jwt-openssl-fips` passes `fips_profile_is_safe()`, with or without
  `api-key`. Building a
  resolver checks that the FIPS provider is the OpenSSL default and refuses a
  conflicting `jsonwebtoken` provider, with `policy_crypto_failure`.
- **Backend-selected randomness.** `praxis_policy_core::crypto::random_bytes`
  draws secret material from the OS under `crypto-rustcrypto` and from
  OpenSSL's private DRBG under `fips`, failing unless the FIPS provider is
  the default. The OAuth cache-key secret uses it.
- **Shared crypto failure code.** `CRYPTO_FAILED_CODE` (`policy.crypto_failed`)
  is exported from core and the facade, for plugins that deny on a backend
  failure.
- **FIPS graph classification.** `make check-fips-graph` and
  `make check-crypto-consumer` fail on an unclassified crypto crate and print
  the accepted ones (`uuid`, `getrandom`, `signature`).
- **Raw HTTP query strings reach policy.** Hosts populate `HttpExtension.query`
  separately from the path, and APL, CEL and OPA read it as `http.query`;
  Cedar templates can project it into context. Plugin views require
  `read_query`. Debug output, HTTP serialization and built-in PDP diagnostics
  redact it because a query can carry credentials.
  ([#222](https://github.com/praxis-proxy/policy/issues/222))
- **Audit record exporters.** `praxis_policy_core::audit::export` provides
  `AuditExporter` and stderr, stdout and append-only file exporters. The
  reference `audit/ocsf` sink accepts an `exporters:` list, including a tracing
  exporter, and sends the same serialized record to each destination.
  ([#226](https://github.com/praxis-proxy/policy/pull/226))

- **Selectable crypto backend.** Policy's SHA-256 operations (content
  digests, decision-cache keys, session ids, instruction digests and API-key
  hashing) use `crypto-rustcrypto`, the default, or `fips`, which uses OpenSSL
  with the `fips=yes` property. The FIPS profile is `default-features = false`
  with `fips`; `api-key` and `jwt-openssl-fips` are optional identity
  builtins, and an engine-only `fips` build is supported. Exactly one backend
  must be selected; none or both is a build error.
- **FIPS startup checks.** `crypto_capability_report()` describes the compiled
  backend and the builtins that use other crypto (ordinary JWT, OAuth,
  Vault delegation, Valkey); `fips_profile_is_safe()` is false while any of
  them is enabled, and does not require an API-key builtin.
  `validate_crypto_backend()`, exported from core and the facade without
  requiring API-key, checks shared SHA-256 availability.
  `PolicyEngine::initialize()` calls this check before resolving secrets or
  initializing plugins. Hosts still check the capability report and their
  own crypto requirements.
- **Crypto failure alarm.** A hashing failure on the request path logs
  `alarm = "policy_crypto_failure"` with the operation; shared-backend startup
  failures emit the same alarm with `op = "initialize"`. An APL route that
  cannot hash its attribute bag denies with `policy.crypto_failed`.

- **Pre- and post-identity rate-limit hooks.** `ratelimit.pre_identity` runs
  before the first `identity.resolve` and `ratelimit.post_identity` after the
  last, once per request. A `rate_limits:` list at `global`,
  `global.defaults.<entity>`, `groups.<name>` and `routes[]` selects the
  plugins they run, with the forms and inheritance of `authentication:`. A
  step's `config:` override gets its own instance, built once per loaded
  config. A base limiter listed at two layers runs once per request, and the
  load warns with alarm `rate_limit_listed_twice`. A step's `config:` must be a
  mapping. The engine denies with `ratelimit.unavailable` (503, `http.status`
  in `details`) when a step's limiter is missing, including after the plugin
  is unregistered, and raises alarm `rate_limit_stage_skipped`, naming the
  route, when a host resolves identity without the pre-identity call.
- **Host-supplied client address.** `HttpExtension::set_client_address` sets a
  trusted address, read back with `HttpExtension::client_address` and exposed
  to `read_headers` plugins as `http.client_address`. `ClientAddress`
  normalizes it: the port is stripped, IPv4-mapped IPv6 becomes IPv4, other
  IPv6 becomes its /64 prefix, and an invalid value is dropped. The /64 form
  parses back, so a serialized address round-trips. `Debug` output hides it,
  but serialized `HttpExtension` output, which audit sinks read, includes the
  normalized address.
- **Experimental in-process request rate limiting.** The
  `ratelimit/limitador` plugin, behind the `experimental-ratelimit` feature,
  runs at the one rate-limit hook its `hooks:` declares, from `rate_limits:`.
  It counts requests against embedded Limitador limits and denies with
  `ratelimit.exceeded`, status 429 and client-safe `details`. It requires
  `on_error: fail` and `mode: sequential`, rejects identity bindings before
  identity and pre-identity counters keyed on caller-influenced attributes
  (`http.request_headers.*`, `http.query`, `http.path`, `http.host`,
  `agent.*`, `args.*`, `custom.*`, `llm.input.*`, `meta.properties.*`,
  `provenance.*`, `request.*`), and refuses to load in a `panic = "abort"`
  build. A matching limit whose computed counter key cannot resolve denies
  with `ratelimit.check_failed` (503) before this limiter changes its counters.
  Windows above 9,223,372,036,854 seconds fail at load, before Limitador
  could overflow its microsecond expiry timestamp during a request.
  Counters are per instance and reset on restart or reload. It is excluded
  from `builtins`.
- **Unavailable CIBA approval state returns `-32122`.** A store read or write
  failure denies with `elicitation.store_unavailable` and JSON-RPC `-32122`.
  Check and validate responses include the elicitation id to identify the
  failed flow, including a first visit after dispatch. Store failures halt
  even under `on_error: continue`; a failed write can still require a new elicitation.
  `ELICITATION_UNAVAILABLE_CODE` is exported.
  ([#236](https://github.com/praxis-proxy/policy/issues/236))
- **CIBA approvals can be shared across replicas.** The `elicitation/ciba`
  plugin accepts `store: { kind: memory | valkey }`. A Valkey store can use its
  own connection or reference `global.session_store`, with overrides for
  credentials, key prefix, and timeouts. Poll claims and redemption are atomic
  across replicas; an ambiguous or expired poll claim requires a new elicitation.
  ([#236](https://github.com/praxis-proxy/policy/issues/236))
- **Valkey passwords can come from an environment variable or file.** Both
  stores accept `password: { env: NAME }` or `{ file: PATH }` alongside a
  string. ([#236](https://github.com/praxis-proxy/policy/issues/236))
- `PluginFactory::create_with` receives a scoped `FactoryContext` when its
  factory requests session-store metadata. The context contains only safe
  connection fields. CIBA requests it for a reference and requires its own
  password; full URL endpoints cannot be referenced. Valkey scripts use
  `EVALSHA` with a cache-miss load. `create_with` defaults to `create`.
  ([#236](https://github.com/praxis-proxy/policy/issues/236))

- Added DPoP (RFC 9449) proof verification to `identity/jwt`, configured per
  trusted issuer with `dpop: { mode: off | optional | required }`. A bound token
  must carry a valid proof for the request's method and URL, signed by the key
  in its `cnf.jkt`, and each proof is accepted once. A verified binding is
  visible to policy as `subject.key_binding`, `client.key_binding` or
  `caller_workload.key_binding`. The default replay guard is per instance;
  hosts can share a store through `JwtIdentityFactory::with_replay_guard` or
  `JwtIdentityResolver::with_replay_guard`, and the `valkey` feature supplies
  `ValkeyReplayGuard`. The generic host-managed store service remains tracked
  by #127. When an IdP refuses to exchange a `DPoP`-bound token,
  `delegator/oauth`'s `delegation.idp_rejected` reason says which token was
  bound and what to change, and names it in `details.bound_tokens`.
  ([#204](https://github.com/praxis-proxy/policy/issues/204))
- **`reference/plugins/transcript-scanner`** reads typed prior turns through `read_agent`, including resource blobs decoded as UTF-8 with replacement, and denies with `transcript.detected` on a configured content match. ([#70](https://github.com/praxis-proxy/policy/issues/70))
- **`llm:` routes can read the request.** One gated `Extensions.llm_request` carrier holds the optional parsed body and normalized parts. The body reaches PDPs at `llm.request`; reported parts emit `llm.input.*` bag keys, including a role-aware instruction digest and candidate count. Model and completion facts emit canonical `llm.model.*` and `llm.output.*` keys. Published `llm.model_id`, `llm.provider`, `llm.capabilities`, and `completion.*` remain value-identical aliases. The carrier is never serialized and requires `read_llm_request` for plugins. Hosts constructing `Extensions` or `OwnedExtensions` with exhaustive literals must update them. ([#70](https://github.com/praxis-proxy/policy/issues/70))
- **`docs/content/guides/llm-routes.md`** documents canonical keys, missing-key behavior, host obligations, and a tested worked config. ([#70](https://github.com/praxis-proxy/policy/issues/70))
- Added immutable, framework-owned acquired metadata records under
  `metadata.<instance>.*`. Plugins in the same invocation need `read_metadata`
  to receive the typed slot or its APL projection, and cannot add, replace, or
  remove records; `Extensions::for_child_request` starts a child policy
  invocation without parent records. This is the protected context
  foundation for the external metadata PIP tracked by
  [#184](https://github.com/praxis-proxy/policy/issues/184).
- APL attribute paths accept one leading `$` on a segment after the first,
  so policies read provenance leaves such as `metadata.account.$outcome`.
  Route predicates read `metadata.*` without a host grant: the synthetic APL
  handler holds `read_metadata` intrinsically.

- **Typed credential locations for the `identity/jwt` plugin.** The plugin can
  now extract bearer JWTs from HTTP headers, cookies, or query parameters — one
  location per resolver instance. A new `credential:` config block names a
  `kind` (`header`, `cookie`, or `query_param`) and a `name`. Cookie and
  query-string values are parsed by PPE itself (`ppe-core::http_credential`),
  not by whichever HTTP framework the host runs, so the same request resolves
  the same credential regardless of which proxy sits in front of it. DPoP
  requires a header credential; cookie and query parameter locations are
  refused at load when an issuer enables DPoP.
  The legacy YAML `header:` setting remains supported but logs a deprecation
  warning when the resolver is built. Existing configurations need no change.
  New configurations should use `credential:`; the two settings cannot be
  combined:

  ```yaml
  # Legacy (still supported)
  plugins:
    - name: user-jwt
      kind: identity/jwt
      config:
        header: "Authorization"
        trusted_issuers: [...]

  # Preferred
  plugins:
    - name: user-jwt
      kind: identity/jwt
      config:
        credential:
          kind: header
          name: Authorization
        trusted_issuers: [...]
  ```

  Omitting both settings defaults to the `Authorization` header.

  Runtime deny codes for credential extraction: `auth.missing_credential`
  (no value at the configured location), `auth.empty_credential` (no token
  in the named value), `auth.ambiguous_credential` (duplicate configured name
  or differently cased header keys), and `auth.malformed_credential` (parse
  failure). Malformed JWTs use
  `auth.malformed_credential` at every credential location.

  Query credentials require `read_query` at configuration load for both JWT
  and API-key resolvers. Header and cookie credential names must be valid HTTP
  tokens. A literal query credential name alongside a percent-encoded copy is
  rejected as ambiguous.

  **Security note**: a resolver configured for `credential: { kind: query_param
  }` logs a one-time notice at construction, because a query-parameter token
  routinely appears in infrastructure logs (access logs, CDN logs, browser
  history) outside PPE's control — PPE's own logging never prints the token
  value, in either the old or the new field.
  ([#64](https://github.com/praxis-proxy/policy/issues/64))

### Changed

- **Breaking Rust API: HTTP query support.** `HttpExtension` adds `query`;
  exhaustive struct literals must initialize it or use `..Default::default()`.
  `Capability` adds `ReadQuery`, requiring a new arm in exhaustive matches.
  `read_headers` does not grant access to the raw query; plugins need
  `read_query`. Serialized HTTP state contains a redacted query placeholder,
  so hosts must carry the live query between hooks without a JSON round trip.
- **OAuth needs the FIPS default under `fips`.** The OAuth cache-key secret
  now comes from `random_bytes`, so with `fips` an OAuth delegator fails to
  build unless the FIPS provider is the OpenSSL default. This affects
  `fips,api-key,oauth` builds that use no JWT. OAuth stays reported unsafe
  under FIPS because its cache key is still an HMAC.
- **HMAC and EdDSA JWTs are refused under `jwt-openssl-fips`.** HS256, HS384,
  HS512, EdDSA and `decoding_key: { kind: secret }` fail config load with that
  feature. Ordinary `jwt` keeps these algorithms unchanged.
- **Breaking Rust API: DPoP hashing is fallible.** `jwk_thumbprint` returns
  `Result<String, ThumbprintError>`, separating an unsupported key
  (`Unsupported`) from a backend failure (`Crypto`); `access_token_hash`
  returns `Result<String, CryptoError>`.
- **Breaking Rust API: new `CryptoError` variants.** `NonFipsDefault` and
  `ProviderConflict` under `fips`, and `Random` under `crypto-rustcrypto`.
  The enum is `#[non_exhaustive]`.
- **Breaking Rust API: crypto initialization errors.** `PluginError` adds
  `Crypto { source: CryptoError }`; exhaustive matches need a new arm.
  `PolicyEngine::initialize()` refuses startup when the shared SHA-256
  backend is unavailable, without resolving secrets or starting plugins.
- **Breaking Rust API: hashing is fallible.** `resolve_session` returns
  `Result<Option<(String, SessionSource)>, CryptoError>`, `instruction_digest`
  returns `Result<String, CryptoError>`, and `extract_llm_request`,
  `extract_extensions` and `BagBuilder::with_extensions` return `Result<_,
  CryptoError>`. Propagate the error with `?`, or deny: a hashing failure
  must not fall back to an unhashed value. `CryptoError` is
  `#[non_exhaustive]` and its variants depend on the backend.
  See the [hashing migration](docs/content/reference/crates.md#fallible-hashing).
- **Breaking for builds without default features:** `praxis-policy`,
  `praxis-policy-core`, `-apl-cmf` and `-apl-runtime` with
  `default-features = false` must name `crypto-rustcrypto` or `fips`. For
  example, `--no-default-features --features jwt` now fails; use
  `jwt,crypto-rustcrypto`. `praxis-policy-builtins` now defaults to
  `crypto-rustcrypto`, so `features = ["jwt"]` still builds.
- **Composing a FIPS build:** Cargo features only add, so a dependency that
  leaves Policy's defaults on selects `crypto-rustcrypto` and the FIPS build
  fails with both backends. Every Policy dependency in a FIPS graph, plugin
  crates included, must disable defaults. A plugin crate forwards its own
  backend features to core, as the reference plugins do.
- The FIPS profile rejects configurations that enable keyed content
  provenance, which requires HMAC. Plain SHA-256 provenance remains available
  by explicitly selecting `content_provenance_key: unkeyed`, which lets anyone
  holding a record test guesses at the payload.
- A rate-limit check that fails because the request cannot be hashed denies
  the request, and the throttled failure log reads "rate limit check failed"
  instead of naming Limitador.
- A `run(name)` step whose plugin has no hook for the request's context
  fails with a `PluginError::Dispatch` message that now names the remedy:
  move the step, or use a plugin with a hook for that context.
- **Breaking: new `ConfigScope` variants.** `ConfigScope::RateLimits` and
  `ConfigScope::RateLimitsStep` cover the `rate_limits:` block and its steps.
  An exhaustive match on `ConfigScope` outside this crate needs the two arms,
  and `ConfigScope::ALL` grows from 11 to 13 entries.
- **Breaking:** `HttpExtension` adds `client_address`, and `GlobalConfig`,
  `PolicyGroup` and `RouteEntry` add `rate_limits`. Hosts using exhaustive
  struct literals must initialize them or use `..Default::default()`.
- **Breaking:** `PluginContextTable` adds a private field, so it can no longer
  be built with a struct literal outside this crate, even with
  `..Default::default()`. Use `PluginContextTable::new()` or `Default`, then
  set `global_state` and `local_states`.

- **Breaking Rust API for embedders:** `RawInboundToken.source_header: String`
  becomes `RawInboundToken.source: Credential`; its constructor now takes a
  `Credential` instead of a header name. `JwtIdentityResolverConfig.header`
  changes from `String` to `Option<String>`, and struct literals must set the
  new `credential: Option<Credential>` field. Use `header: None` with
  `credential: Some(Credential::Header { name })` for new Rust callers. The
  YAML `header:` setting remains supported with a deprecation warning.

- **Breaking Rust API for API-key embedders:**
  `identity_api_key::Extraction` is no longer exported, and
  `CredentialLocation::extract` and `CredentialLocation::presented` are
  removed. Use `CredentialLocation::raw(&headers, raw_query_string)` or
  `CredentialLocation::raw_from_ext(&headers, &ext)`; success is `Ok(String)`
  and failures use `ExtractionError`. Move successful key bytes into
  `PresentedKey::new(raw.into_bytes())` before a directory lookup.

- **Breaking serialized shapes for embedders:** `RawInboundToken` now emits
  `{"source":{"kind":"header","name":"Authorization"}}` instead of
  `{"source_header":"Authorization"}`. Migrate persisted or wire JSON that
  reads the old shape. `IdentityPayload.headers` is now `#[serde(skip)]`, so
  headers no longer appear in serialized payloads or survive a round trip.
  Out-of-process hosts needing headers must read them from the request.
  `RawInboundToken`'s `Debug` still redacts the token; `IdentityPayload`'s
  `Debug` now redacts header values as well.

- **Breaking for the reference audit plugins:** `audit/logger` requires
  `destination:` and `audit/ocsf` requires `destination:` or `exporters:`.
  Neither falls back to stderr any more: an entry that names no output fails
  the load with the options listed, so an incomplete audit configuration no
  longer looks like a working one. `stderr` is still available and has to be
  named. ([#237](https://github.com/praxis-proxy/policy/issues/237))
- **Breaking: CIBA config rejects unknown fields.** A misspelled key such as
  `stroe` now fails at load and names the field.
  ([#236](https://github.com/praxis-proxy/policy/issues/236))
- **Breaking: CIBA config requires `store`.** An `elicitation/ciba` plugin
  without a `store:` block now fails at load instead of keeping approvals in
  process memory. Add `store: { kind: memory }` to keep the previous behaviour,
  or configure `kind: valkey` to share approvals across replicas.
  ([#236](https://github.com/praxis-proxy/policy/issues/236))
- **Breaking Rust API changes.** `CorrelationStore` is async and fallible, and
  implementers must provide `claim_poll`, `release_poll`, `complete_poll`, and
  `abandon_poll`;
  `ValkeyConfig.password` is a `PasswordSource`, and `CibaConfig` has a `store`
  field. Construct `StoreError` with `StoreError::new`;
  `ValkeyCorrelationStore::from_settings` returns `SettingsError`.
  Build `ValkeyConfig` with `from_value` so its password is resolved and
  validated once before pool construction; direct struct literals are no
  longer available.
  `FactoryContext`, `StoreConfig`, `PasswordSource`, and `SettingsError` are
  `#[non_exhaustive]`. Trait implementations, config struct literals, and
  exhaustive matches may need updates.
  ([#236](https://github.com/praxis-proxy/policy/issues/236))

- **DPoP proofs are idempotent within a request.** `identity/jwt` records each
  accepted proof in the request's `PluginContextTable`, so resolving identity
  again with the table the host threads through the request, for example at
  the HTTP gate and then at the tool, reuses the proof instead of denying it
  as `auth.dpop_replay`. Every other proof check still runs. A route
  `config:` override instance reuses the record when it shares the base
  instance's replay guard. A new table is a new request and still hits the
  replay guard. `DpopVerifier::verify_in` exposes the same check. A resolver
  with DPoP turned on in a mode other than `sequential` or `transform` is
  refused at load, because those modes do not keep the record.
- **Breaking:** `SubjectExtension`, `ClientExtension`, and `WorkloadIdentity`
  add `key_binding`. Hosts using exhaustive struct literals must initialize it
  or use `..Default::default()`. `TrustedIssuerConfig` adds `dpop`; exhaustive
  literals must set it, for example to `DpopConfig::default()`.
- **Breaking: `ConversationContext.history` is `Vec<Message>`, was `Vec<serde_json::Value>`.** Each entry is a CMF message, the same type as the current turn's payload. A host that sent free-form summary objects must now send turns in CMF message shape; anything else fails to deserialize rather than being carried unread. History is still not flattened into the attribute bag; policy reaches it through a plugin. ([#70](https://github.com/praxis-proxy/policy/issues/70))
- **Breaking:** `Extensions` and `OwnedExtensions` add `metadata`; exhaustive
  struct literals must initialize it (or use `..Default::default()`).
  `Capability` adds `ReadMetadata` and `SlotName` adds `Metadata`, so
  exhaustive matches need a new arm. `Extensions.metadata` is never
  serialized. The new metadata enums are `#[non_exhaustive]`.

### Fixed

- `&` and `|` no longer abort when one operand cannot be ordered and
  another already settles the expression. A true `|` operand or a false `&`
  operand decides the same way in either order, so some phases that denied
  on an unparseable value now evaluate normally. An unorderable result is
  still fail-closed when no operand settles.
  ([#69](https://github.com/praxis-proxy/policy/issues/69))
- Enabled audit sinks without policy hooks load under `dispatch: policy`;
  they receive verdicts without a `run(name)` step and are exempt from the
  plugin reachability error. Disabled sinks remain subject to that check.
  ([#210](https://github.com/praxis-proxy/policy/pull/210))
- Crypto and rate-limit alarm throttling uses a monotonic clock, so a backward
  wall-clock adjustment cannot silence failure logs. Forged JWT and DPoP
  signatures deny without raising a crypto-backend alarm; verification setup
  and hashing failures still raise the throttled alarm.

## [0.5.0] - 2026-10-13

### Added

- Added the opt-in `delegator/vault` builtin to retrieve downstream credentials
  from Vault KV v2 for a user, client, or workload. Place authorization before
  delegation in a route. ([#168](https://github.com/praxis-proxy/policy/pull/168))
- Added integration, resilience, and security test suites that exercise policy
  decisions through the reference host, including dependency failures,
  concurrency, credential leaks, and environment-gated live services.
  ([#180](https://github.com/praxis-proxy/policy/pull/180))
- Added `secret.<name>`, an assertion source for a static upstream credential.
  A target sitting behind a shared API key had no path short of a token
  delegator, which is per-request exchange machinery that a static credential
  does not need. A request entry can now read a value declared under
  `secrets.values`, and the engine renders the header: no plugin and no PDP
  holds the bytes, and the value reaches the asserted header and nothing else.
  The path names a declared secret and never a provider or a raw reference,
  which is what keeps the addressable set finite and readable from the
  document instead of being whatever a provider's credentials can reach. An
  unknown name is a config error naming what is declared, and so is a response
  entry naming a secret, since a response asserts toward the client and the
  credential is the upstream's.
  The read is synchronous from the value resolved at startup, so nothing
  fetches on the request path, and it goes through the store at the point of
  use, so a rotation reaches the wire on the next request after a refresh. The
  effective-policy artifact prints the name and never the value, and says that
  no plugin capability reads the slot rather than naming one.
  ([#93](https://github.com/praxis-proxy/policy/issues/93),
  [#174](https://github.com/praxis-proxy/policy/pull/174))
- MCP `annotations` now reach policy as `mcp.tool.annotations.<name>` and the
  same under `mcp.resource` and `mcp.prompt`, flattened through the JSON walker
  that already carries `custom.*`, `framework.metadata.*` and `claim.*`. This
  is where `readOnlyHint` and `destructiveHint` live, so a rule can refuse a
  destructive tool. They had been withheld for being free-form JSON, which does
  not distinguish them from the four maps already on the bag. The tool and
  output schemas and the prompt's argument list stay off, now with the reason
  recorded: they describe the shape of a call rather than a fact about this
  one, and the argument values already reach policy as `args.*`.
  ([#78](https://github.com/praxis-proxy/policy/issues/78))
- `caller_workload.attested_at` and `this_workload.attested_at` now reach
  policy, rendered as RFC3339 with second precision and a literal `Z`. The
  fixed width makes the string sort the way the instant does, which CEL and
  Rego can use. **APL cannot**: its order comparison is numeric and fails
  closed on an operand that will not coerce to a finite `f64`, so
  `attested_at < "..."` denies every request there rather than testing
  freshness. `caller_workload.attested_at_epoch` and
  `this_workload.attested_at_epoch` carry the same instant as Unix seconds for
  that reason, which APL orders on its exact integer path, so an event-pinned
  floor such as `attested_at_epoch < 1790812800: deny` is writable: "reject
  anything attested before the CA rotation" never goes stale. A rolling window
  still is not writable, because APL compares an attribute against a literal
  with no arithmetic and no `now()`; that is tracked separately. Both keys
  truncate one value to seconds, so they cannot describe different instants,
  and truncation is toward the past so a freshness rule errs toward stale.
  Tests through the evaluator pin both what APL can and cannot do here. These
  are the only instants the engine formats; `request.timestamp` and
  `completion.created_at` are host-supplied strings with no format guarantee.
  ([#78](https://github.com/praxis-proxy/policy/issues/78))
- Added `reference/plugins/ocsf-audit`, an audit sink that renders every
  decision the engine finalizes as an OCSF API Activity event (class 6003,
  the `ai_operation` and `security_control` profiles), with the per-plugin
  steps, span, taint, content digests and stream stamps under `unmapped`.
  With `chain: true` each record carries an attestation whose fingerprint
  binds it to its predecessor, and a signing key adds a DSSE signature over
  the same bytes, so a verifier checks a record offline from the emitted JSON
  and the public key alone, with no access to the engine. It consumes the
  audit seam like any sink and never changes a verdict. The record format is
  specified separately as AID-EMIT-1, pinned from the crate, and the three
  `SAMPLE-OUTPUT*.md` files next to it are that specification's conformance
  vectors, reproduced byte for byte by the crate's examples. It joins
  `pii-scanner` and `audit-logger` as a reference plugin: built, linted and
  tested here, `publish = false`, outside the builtins umbrella, and a host
  registers it under `audit/ocsf`. Decisions only for now; effect records
  keep the trait's ignoring default.
  ([#12](https://github.com/praxis-proxy/policy/issues/12))

### Changed

- **Breaking for secret health alarms:** `secrets_last_success(provider)` now
  retains the last successful refresh time after a failure instead of returning
  `None`. Hosts that used `None` to detect an outage should check
  `secrets_health(provider)` for `failing` and use the retained timestamp to
  measure staleness. ([#191](https://github.com/praxis-proxy/policy/pull/191))
- **Breaking for `env` secret provider config:** settings the provider does not
  use now cause a config error instead of being ignored. Remove those settings
  from the `env` provider declaration.
  ([#191](https://github.com/praxis-proxy/policy/pull/191))
- **Breaking for secret config reloads:** after secret resolution, a reload that
  changes the `secrets:` block is refused; restart the engine to apply new
  provider or value declarations. Reloads with unchanged secret declarations
  remain supported. ([#191](https://github.com/praxis-proxy/policy/pull/191))
- **Breaking for hosts using `CelResolver::with_functions`:** registration
  callbacks now return `Result<(), cel::DeclarationError>`, and
  `with_functions` returns `Result<Self, BuildError>`. CEL 0.15 rejects a
  custom function whose name conflicts with a standard-library overload;
  the resolver reports this at construction. A later registration failure
  denies even with `on_error: allow`. Hosts that need such an overload must
  migrate it to a CEL `Env` overload.
- **Behavior change for CEL policy authors:** CEL 0.15 counts Unicode code
  points rather than UTF-8 bytes in string `size()`, so a `size(text) <= N`
  condition can admit more bytes of non-ASCII text. `exists()` now returns
  `true` when one element matches even if evaluating another element errors,
  so some requests previously denied on that error may now allow.
  ([#185](https://github.com/praxis-proxy/policy/pull/185))
- **Breaking:** `HttpExtension` adds `secret_headers`; exhaustive struct
  literals must initialize it (or use `..Default::default()`). Hosts must
  preserve this provenance when carrying HTTP state between hooks. `Debug`
  and generic serialization redact marked request headers; forwarding uses
  the canonical in-memory header map.
- **Breaking for Rust callers of `praxis_policy_core::assertions`:** the secret
  source widened four signatures and the `SourcePath` enum. This also affects
  callers using `praxis-policy`, which re-exports `praxis_policy_core`, including
  `assertions`.
  - `SourcePath::capability` returns `Option<Capability>` instead of
    `Capability`. A secret answers `None`, because no plugin-facing read of a
    declared secret exists for a capability to gate, and naming one would tell
    an operator that some grant reaches the value.
  - `SourcePath::resolve` and `assertions::render` each take the resolved
    `SecretStore` as a further argument, where `None` is a host that resolved
    none. `AssertionsConfig::validate` takes the document's `SecretsConfig`,
    which is what makes an undeclared name a load error.
  - `SourcePath` gains a `Secret(String)` variant and is now
    `#[non_exhaustive]`, so an out-of-crate `match` on it needs a `_` arm.
    Marking it in the same release that already changes the enum means the next
    source added is not a breaking change.
  ([#93](https://github.com/praxis-proxy/policy/issues/93))
- **Behavior change for hosts parsing JSON through the engine:** floats now
  parse to the double their digits name. `serde_json` is built with
  `float_roundtrip`, where the default parser can land one ULP away. That
  corrected value can change a policy result at an exact numeric boundary,
  although the comparison operators themselves are unchanged. It also changes
  re-serialization: a verifier that re-parsed an emitted audit record and
  recomputed its RFC 8785 fingerprint could otherwise report an untouched
  record as tampered.
  ([#171](https://github.com/praxis-proxy/policy/pull/171))

### Removed

- **Breaking for Rust callers of `praxis_policy_apl_cmf::constants`:** removed
  `CAP_READ_META`, `CAP_READ_REQUEST`, `CAP_READ_LLM`, `CAP_READ_MCP`,
  `CAP_READ_COMPLETION`, `CAP_READ_PROVENANCE`, `CAP_READ_FRAMEWORK` and
  `CAP_READ_CUSTOM`, along with their `capability_namespaces` entries. None is
  a `Capability` in `praxis-policy-core`: these are the eight slots core leaves
  unrestricted, so no capability gates them and there is nothing to name.
  Declaring one in a plugin's `capabilities:` granted nothing, and
  `known_read_capabilities` offered it to a config validator as recognised.
  `capability_namespaces` still answers with no prefixes for these names, now
  through its unknown-capability path. A test deserializes every remaining
  `CAP_*` through core's own serde impl, so a rename in core fails here instead
  of drifting.
  ([#78](https://github.com/praxis-proxy/policy/issues/78))
- **Breaking for Rust callers of `praxis_policy_apl_cmf::constants`:** removed
  `BAG_META_PREFIX`, `BAG_REQUEST_PREFIX`, `BAG_LLM_PREFIX`, `BAG_MCP_PREFIX`,
  `BAG_COMPLETION_PREFIX`, `BAG_PROVENANCE_PREFIX` and
  `BAG_FRAMEWORK_PREFIX`. Their only consumer was the capability table, which
  no longer names them because those slots are unrestricted, and they cannot
  serve the drift prevention the module header promised: every key in those
  namespaces is a fixed string, so a prefix constant would guard only the first
  segment of `mcp.tool.name`. The bag keys themselves are unchanged and remain
  readable from any policy; only the Rust constants are gone.
  `BAG_CUSTOM_PREFIX` stays and is now used by its extractor, which composes
  `custom.<name>` and so wants the prefix.
  ([#78](https://github.com/praxis-proxy/policy/issues/78))

### Fixed

- Rejected JWTs with unsupported critical headers. OAuth token exchange now
  validates the issued token type, granted scopes, and JWT audience and subject
  by default. Empty scope requests accept IdP defaults, and
  `allowed_extra_scopes` permits named defaults alongside requested scopes.
  ([#188](https://github.com/praxis-proxy/policy/pull/188))
- Bound CIBA approvals to the selected policy route, tool, and authenticated
  requester, with atomic single-use redemption within a plugin instance.
  Backchannel and poll failures no longer expose OP response bodies that may
  contain client credentials.
  ([#188](https://github.com/praxis-proxy/policy/pull/188))
- Made non-scalar numeric policy comparisons fail closed. Structured JSON
  redaction now matches keys without case sensitivity, supports recursive
  paths, and preserves keys containing dots; recursive traversal is bounded.
  ([#188](https://github.com/praxis-proxy/policy/pull/188))
- Secret assertion headers are redacted in plugin and audit views across
  subsequent hooks, config reloads, and header case normalization. Provenance
  travels with the HTTP extension. Plugin header writes preserve the original
  credential while allowing unrelated header changes.
  ([#93](https://github.com/praxis-proxy/policy/issues/93))
- `capability_namespaces` no longer claims that `read_request`,
  `read_provenance`, `read_completion`, `read_llm`, `read_framework`,
  `read_mcp`, `read_meta` and `read_custom` unlock bag namespaces. Those eight
  slots are `AccessPolicy::Unrestricted` in `filter_extensions`, so every
  plugin receives them whatever it declared, and the table was telling an
  operator that withholding a capability would withhold the data. All eight now
  report no prefixes, and the page says which slots capabilities actually
  withhold. A test filters a fully populated `Extensions` through
  `filter_extensions` and asserts the gating each key declares, so the
  description is checked against the behaviour rather than against another
  hand-maintained list.
  ([#78](https://github.com/praxis-proxy/policy/issues/78))
- `read_teams` now unlocks the flattened `team.*` prefix alongside
  `subject.teams`. The bridge has always written `team.<name>` for each team,
  the way `read_roles` and `read_permissions` cover their own flattened
  aliases, but `capability_namespaces` named only the set. An operator reading
  the table to answer what a plugin can see was told less than the plugin
  actually receives.
  ([#78](https://github.com/praxis-proxy/policy/issues/78))

### Documentation

- Defined requirements for audit serialization, delivery, and offline
  verification. ([#173](https://github.com/praxis-proxy/policy/pull/173))
- The per-slot key tables in `docs/content/concepts/cmf-extensions.md` are now checked
  against the bridge rather than maintained by hand.
  `crates/ppe-apl-cmf/tests/key_catalog/` declares every key the bridge emits
  with its type, its slot and the capability that gates it, and asserts that
  flattening a fully populated `Extensions` emits exactly those keys, that the
  tables list exactly those keys under the right slot, and that
  `capability_namespaces` agrees. The page also now records that `auth_method`
  and `security.classification` are the two keys no capability gates, since
  `filter_extensions` includes them whatever a plugin declared.
  ([#78](https://github.com/praxis-proxy/policy/issues/78),
  [#175](https://github.com/praxis-proxy/policy/pull/175))
- Recorded why `client.teams` is set-only where `subject.teams` also carries
  the flattened `team.<name>` boolean. The flattened form cannot hold a dotted
  name, so it is lossy wherever one occurs while the set always holds every
  member; the five collections that carry it predate the sets and the list is
  closed. Both namespaces already have the complete form, so what `subject.*`
  has in addition is sugar rather than a capability `client.*` lacks. A test
  pins it, because the two loops beside it in `extract_client` do flatten and
  completing the pattern is the obvious wrong edit.
  ([#78](https://github.com/praxis-proxy/policy/issues/78))

### Tests

- Covered authorization on glob and wildcard entity routes, including route
  specificity. ([#122](https://github.com/praxis-proxy/policy/pull/122))

## [0.4.1] - 2026-10-05

### Added

- **Optional bounded PDP decision cache.** A `cache:` block on a `global.pdp[]` entry stores Allow and Deny for a positive TTL and a positive entry cap. Omission leaves evaluation unchanged. Keys are a digest of dialect, call arguments, the full attribute bag, and structured request input, so request data is not retained. Dispatch errors are never stored, expired entries are never returned, FIFO eviction stays inside the cap, and a PPE configuration generation change drops the map. External PDP policy can still go stale until the TTL expires; `docs/pdp-decision-cache.md` states that. ([#67](https://github.com/praxis-proxy/policy/issues/67))
- PDPs can evaluate host-supplied LLM request JSON and native tool arguments.
  ([#144](https://github.com/praxis-proxy/policy/pull/144))
- Added verdict audit sinks, durable effect logs, and keyed content provenance.
  ([#84](https://github.com/praxis-proxy/policy/pull/84))

### Changed

- **Breaking:** OPA and CEL now use native JSON for `tool:` route `args`;
  `RoutePayload` struct literals require `structured`.
  See [migration guidance](docs/content/apl/pdp.md#migrating-args-policies).
  ([#144](https://github.com/praxis-proxy/policy/pull/144))
- **Breaking:** cloned extensions drop HTTP transport, and effects are limited
  to `sequential` and `transform` modes.
  ([#84](https://github.com/praxis-proxy/policy/pull/84))
- Missing required LLM requests and overly deep structured input now deny.
  ([#144](https://github.com/praxis-proxy/policy/pull/144))
- PDP-generated errors hide input values; Cedar schemas require
  `structured_context: true` for structured input.
  ([#144](https://github.com/praxis-proxy/policy/pull/144))
- The reference audit logger uses sink mode when `hooks:` is absent.
  ([#84](https://github.com/praxis-proxy/policy/pull/84))
- Serial and transform plugin panics are contained and report `plugin_panic`.
  ([#84](https://github.com/praxis-proxy/policy/pull/84))

### Documentation

- Documented Kuadrant/PPE attribute mapping and policy parity.
  ([#131](https://github.com/praxis-proxy/policy/pull/131))

## [0.4.0] - 2026-09-29

### Added

- Added a `secrets:` configuration with named providers and values, fail-fast
  startup resolution, and host-driven refresh. The built-in `file` and `env`
  providers support local and Kubernetes-mounted credentials.
  ([#97](https://github.com/praxis-proxy/policy/pull/97))
- Added a Vault KV v2 secret provider behind the `secrets-vault` feature. It
  reads through the host `HttpTransport`, supports Kubernetes and AppRole auth,
  renews tokens lazily, and reauthenticates once after a `403`.
  ([#103](https://github.com/praxis-proxy/policy/pull/103))
- Added an opt-in `quota` policy plugin backed by Limitador. It checks a
  per-principal token budget before an LLM call and reports usage afterward.
  ([#116](https://github.com/praxis-proxy/policy/pull/116))
- Added the `ibmverify` JWT claim mapper preset for tenant-provisioned scalar or
  array collection claims. ([#134](https://github.com/praxis-proxy/policy/pull/134))
- Added the `identity/api-key` resolver with hash-indexed file and HTTP
  directories, shared identity mapping, and bounded lookup caching. The facade
  exposes it through the `api-key` feature. Its backend is configured with
  `provider:`; the identity and delegation guide documents both backends and
  denial behavior. ([#125](https://github.com/praxis-proxy/policy/pull/125),
  [#135](https://github.com/praxis-proxy/policy/pull/135),
  [#136](https://github.com/praxis-proxy/policy/pull/136))
- Documented how to add and test provider-specific JWT claim mapper presets.
  ([#128](https://github.com/praxis-proxy/policy/pull/128))

### Changed

- Consolidated the nine bundled extensions into one published crate,
  `praxis-policy-builtins`, each behind its own Cargo feature. The facade's
  features, `install_builtins`, its re-exports, and every policy `kind` string
  are unchanged, so hosts reaching these through `praxis-policy` need no change.
  A dependency naming one of the retired crates directly should be **replaced**
  by `praxis-policy-builtins` with the matching feature: keeping both links two
  copies of the same implementation registering the same `kind`, and the registry
  is last-write-wins. Versions up to 0.3.1 of the old crates stay on crates.io;
  later releases publish only the consolidated crate. See
  [Crates](docs/content/reference/crates.md) for the mapping.
  ([#140](https://github.com/praxis-proxy/policy/pull/140))
- Config-load errors from the JWT, OAuth and CIBA extensions now name the
  plugin kind (`identity/jwt`, `delegator/oauth`, `elicitation/ciba`) instead of
  the crate they used to live in. Operators matching on that text in logs or
  alerts need to update the pattern.
  ([#140](https://github.com/praxis-proxy/policy/pull/140))

- Moved the configurable identity claim mapper from
  `praxis-policy-plugin-identity-jwt` to `praxis_policy_core::identity::mapping`.
  **Breaking for Rust callers using the JWT plugin's module paths**
  (`claim_map_config`, `claim_path`, `configured_mapper`, or
  `claim_map::{ClaimMap, ClaimMapper}`): import those items from core instead.
  `ConfiguredClaimMap::new` now requires a `MappingProfile` with the reserved
  names and attestor for the verified credential; JWT callers can use
  `praxis_policy_builtins::plugins::identity_jwt::claim_map::JWT_MAPPING_PROFILE`.
  The JWT module's re-exports and the operator's `claim_map:` config remain
  available. ([#119](https://github.com/praxis-proxy/policy/pull/119))
- Exposed `execute_with_retry` so a `SecretProvider` using the host transport
  can use the same retry policy as plugins.
  ([#103](https://github.com/praxis-proxy/policy/pull/103))
- Replaced deprecated `serde_yaml` with the maintained `yaml_serde` fork and
  updated `regorus` from 0.11.0 to 0.12.0.
  ([#121](https://github.com/praxis-proxy/policy/pull/121),
  [#114](https://github.com/praxis-proxy/policy/pull/114))

### Fixed

- Prevented dotted subject and client membership names from creating ambiguous
  flattened policy aliases. ([#126](https://github.com/praxis-proxy/policy/pull/126))
- Sized Vault login JSON buffers before serialization so large credentials do
  not leave bytes behind in a reallocated buffer. Added an optional live Vault
  KV v2 integration test. ([#141](https://github.com/praxis-proxy/policy/pull/141))

### Internal

- Updated the Criterion benchmark dependency from 0.7.0 to 0.8.2.
  ([#113](https://github.com/praxis-proxy/policy/pull/113))

## [0.3.1] - 2026-09-22

### Changed

- Lowered the MSRV to 1.92 to match Red Hat's rust-toolset, which the FIPS
  build compiles against.
- Upgraded the `cel` and `redis` dependencies.

## [0.3.0] - 2026-09-18

### Added

- Added comprehensive PPE documentation and tested examples. ([#82](https://github.com/praxis-proxy/policy/pull/82))
- Documented the CMF extension bag contract and expanded cross-PDP conformance
  tests. ([#59](https://github.com/praxis-proxy/policy/pull/59))
- Added a catalog of fail-closed safety invariants with fault-injection tests.
  ([#71](https://github.com/praxis-proxy/policy/pull/71))
- Added Criterion benchmarks for hook dispatch, full decisions, throughput,
  PDP evaluation, and session memory. ([#35](https://github.com/praxis-proxy/policy/pull/35))

### Changed

- Updated `base64`, CEL, Redis, deadpool-redis, UUID, and related dependencies.
  ([#111](https://github.com/praxis-proxy/policy/pull/111))

### Removed

- Removed the unused public `BAG_WORKLOAD_PREFIX` constant. ([#59](https://github.com/praxis-proxy/policy/pull/59))

### Fixed

- Contained serial, transform, audit, and PDP panics through `on_error`; cancelled
  requests now abort spawned work and preserve prior plugin state. ([#71](https://github.com/praxis-proxy/policy/pull/71))
- Made the `ppe-core` self-test dependency path-only so release packaging can
  resolve it. ([#71](https://github.com/praxis-proxy/policy/pull/71))
- Corrected `read_labels` and `read_workload` capability namespaces to match the
  keys emitted by the CMF bridge. ([#59](https://github.com/praxis-proxy/policy/pull/59))

### Security

- Redacted inline PEM keys and HMAC secrets from identity configuration debug
  output. ([#86](https://github.com/praxis-proxy/policy/pull/86))
- Updated `rustls` to 0.23.45 for RUSTSEC-2026-0285. ([#86](https://github.com/praxis-proxy/policy/pull/86))

### Internal

- Raised line coverage above 96% and made the LCOV artifact match the gated run.
  ([#86](https://github.com/praxis-proxy/policy/pull/86))
- Added multithreaded engine stress tests, a Loom memory-ordering model, and a
  nightly ThreadSanitizer job. ([#60](https://github.com/praxis-proxy/policy/pull/60))
- **Line coverage floor raised to 96%.** `COVERAGE_FLOOR` in the `Makefile` is the gate. Parser error-return sites, `load_config_yaml` visitor refusals (`visit_route` / `visit_complete`), and the Valkey empty-append path are now tested. About 25 unreachable defensive guards still cap the number below 100. ([#14](https://github.com/praxis-proxy/policy/issues/14))
- **The coverage artifact now measures the gated run.** The coverage job built `lcov.info` from a second, narrower run (default features, ignored tests skipped), so the uploaded report understated the number the floor asserted. `make coverage-lcov` measures once and derives both the floor check and the report from that data. ([#86](https://github.com/praxis-proxy/policy/pull/86))
- **Line coverage raised to 96.5%, and a secret leak closed on the way.** `DecodingKeySource`'s derived `Debug` printed inline PEM keys and HMAC secrets verbatim, and `TrustedIssuer`'s hand-written `Debug` forwarded that field while its comment claimed the key was elided, so any host logging its plugin list disclosed the signing secret. It now redacts the material and keeps the locator (path, JWKS URL). Tests cover the redaction on all five hand-written `Debug` impls, the non-blocking and timeout arms of every executor phase, `AplRouteHandler`'s wiring guards, and the Valkey endpoint error paths. ([#86](https://github.com/praxis-proxy/policy/pull/86))
- **`step_to_effect` no longer carries an unreachable branch.** A rule inside a `do:` list can only be conditional: `parse_predicate` never yields `Always`, and the spellings that build an unconditional rule are consumed upstream. The dead effect-count and no-effect arms are gone, replaced by an explicit refusal. ([#86](https://github.com/praxis-proxy/policy/pull/86))
- **A test that no longer tested its premise.** `a_rejected_load_drops_its_plugins_outside_the_writer_lock` was rejected by config validation before any factory ran, so the `Drop`-re-entrancy deadlock it guards was never exercised. It now loads under `dispatch: hooks` and asserts the instantiation count. ([#86](https://github.com/praxis-proxy/policy/pull/86))
- **`make coverage` cleans stale instrumented binaries first.** llvm-cov merges the mappings of every binary it finds, so one left by a run with a different feature set (or a cached `target/` in CI) was counted twice, inflating both the line count and the miss count. ([#86](https://github.com/praxis-proxy/policy/pull/86))
- **`rustls` bumped to 0.23.45** for [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285): TLS 1.3 handshake messages packed after a key-changing message in the same record were accepted at the wrong encryption level. It reaches the shipped graph through `redis` and `deadpool-redis`, so this is a dependency bump rather than an advisory ignore. Lockfile only, one package, still MSRV 1.96. ([#86](https://github.com/praxis-proxy/policy/pull/86))

## [0.2.0] - 2026-09-03

> **Upgrading from 0.1.0?** Configurations require changes: this release removes
> ten keys, changes the default dispatch mode, and tightens APL lexical rules.
> `docs/content/guides/upgrade-apl.md` lists the required rewrites with
> before-and-after examples.
>
> `docs/content/apl/apl-grammar.md` is the normative APL grammar, replacing the parser's inline grammar comments.

### Added

- **`assertions:` controls headers at trust boundaries.** Available alongside `authentication:` at global, default, bundle, and route scope, request assertions map engine-derived values such as `subject.id` and `claim.<name>` to upstream headers; response assertions strip or replace upstream headers. Target headers are removed before rendering, preventing a missing value from preserving client-supplied data under a trusted name.

  More-specific `headers:` entries replace matching targets, `strip:` entries accumulate, and `replace_inherited: true` resets inherited rules. Tokens and peer-supplied headers cannot be sources, while fixed protocol floors protect required request and response headers. Invalid or conflicting entries fail configuration loading with their location. Assertions run after the applicable policy phase and are unsigned, so recipients must trust the network path. See `docs/content/reference/assertions.md`. ([#28](https://github.com/praxis-proxy/policy/issues/28))

- **`docs/content/apl/apl-grammar.md` is now the normative APL grammar.** It documents the EBNF, lexical rules, precedence, valid syntax by position, steps, field pipelines, and invalid forms. Conformance tests keep the parser and document aligned with accepted and rejected cases.

- **`response:`, the custom denial block, documented at last.** It shipped in 0.1.0 undocumented. A `response:` block on a route, a bundle, a `global.defaults.<entity>:` entry, or `global:` supplies the status and body a denial renders, and the most-specific layer wins on collision. `None` leaves the host's default denial behavior. Its resolution rule changed in this release too, which the Changed section covers.

- **Differential tests across Cedar, CEL, and OPA.** `ppe-pdp-diff` gives all three PDPs the same `AttributeBag` and equivalent policy intent, requiring agreement across their shared bool, int, string, and non-empty string-set subset. Documented semantic differences are allowlisted; any new disagreement, or a builtin PDP without a harness driver, fails the test suite. ([#25](https://github.com/praxis-proxy/policy/issues/25))

- **Delegated tokens can be cached until they expire.** The optional `cache:` block defaults to bounded-cardinality `this_workload` and `client` subjects; `user` and `caller_workload` require explicit opt-in through `cache.subjects`. Concurrent misses for one key share an exchange, failures are not cached, and `cache.ttl_ceiling_seconds` limits exposure to IdP-side revocation. ([#30](https://github.com/praxis-proxy/policy/issues/30))

- **A route that delegates an unvalidated credential is reported at config load.** A `delegate` step whose subject exchanges the caller's own token relies on identity resolution having checked it, but `identity:` is per-route and optional, so a route can reach the delegator with a token this process has not validated. Loading the config now warns under `alarm = "delegation_without_identity_resolution"`, naming the route and the delegate plugins on it. `subject: this_workload` is excluded, since it carries no inbound credential. ([#30](https://github.com/praxis-proxy/policy/issues/30))

- **`http.response` adds the return half of the L7 path.** A global `result:` or `post_invocation:` block now installs a post-phase handler for response-header and extension filtering; response bodies are not yet modeled. Hosts must explicitly fire the hook. Before doing so, review global post steps: previously inert HTTP steps become active, and `result.*` is absent for entity-less requests.

- **`http.status` exposes the response status to post-phase policy.** Hosts set the optional `u16` value on response invocation; it enters the attribute bag as an integer and uses the existing `read_headers` capability. The key is absent on requests, so status rules belong under `post_invocation:`. Unset values are omitted from serialized output. ([#40](https://github.com/praxis-proxy/policy/issues/40))

- **`http:` routes generic HTTP requests.** Bare paths and lists match exactly; maps support exact `path` or segment-boundary `path_prefix`, optionally narrowed by `method`. Exact paths outrank prefixes, longer prefixes outrank shorter ones, and narrower method sets win ties. Exact paths compare byte-for-byte, so `/admin` and `/admin/` are distinct. Unmatched requests use global policy, and a configuration without a catch-all is reported at load.

  HTTP routes require the default `dispatch: policy`. A policy body replaces the route's structural plugin chain, so listed plugins run only when policy steps name them. Route authentication also requires the host to provide the request line at the identity hook; otherwise global authentication applies and the engine warns. ([#40](https://github.com/praxis-proxy/policy/issues/40))

- **One declaration per hook, holding both its name and its routing metadata.** `define_hooks!` emits a hook's `pub const` and its `hooks::metadata` row together, so a name without a row is unrepresentable rather than something to test for. A host declaring its own hooks can use it too, then register the resulting slice at startup. `crates/ppe-core/examples/plugin_demo.rs` shows the pattern.

- **PPE performs no outbound HTTP of its own.** A host installs an `HttpTransport` and plugins borrow it, so a process embedding PPE keeps one connection pool, one TLS trust store, and one egress path instead of two. `identity-jwt`, `delegator-oauth`, and `elicitation-ciba` all go through it; `reqwest` is gone from the workspace entirely. A proxy injects its own client via `PolicyEngine::set_http_transport`; anyone embedding PPE standalone can call `install_default_http_transport` for a bundled hyper implementation behind the non-default `http-hyper` feature. ([#20](https://github.com/praxis-proxy/policy/issues/20))

- **`perform_http` capability.** Gates outbound HTTP, and gates the *action* rather than a slot — the first capability that authorizes reaching outside the process. Withholding it stops the call rather than degrading it, because a plugin that quietly skipped its `IdP` call would fail open. **Breaking for existing config**: a plugin using `jwks_url`, an OAuth delegator, or a CIBA approver must now declare it or the engine refuses to start, naming the plugin and the capability to add.

- **Response bodies are bounded.** Every outbound call now carries a size ceiling — 256 KiB for a JWKS document, 64 KiB for a token response — so a compromised or broken endpoint cannot stream until the process dies. `reqwest` applied no limit on any of these paths, so this closes a gap rather than tightening a bound.

- **HTTP/2, where the peer supports it.** The bundled transport advertises ALPN `h2, http/1.1` and falls back to HTTP/1.1, which the previous `reqwest` configuration never enabled. A deployment minting a token per request carries those concurrently over one connection instead of one connection each.

- **Retries are keyed to whether a repeat is safe.** `RetryPolicy` distinguishes an operation that can be repeated from one that cannot, and `HttpTransportError::may_have_reached_peer` answers the question a caller actually needs. A JWKS `GET` retries freely; a token exchange and a CIBA dispatch retry only failures that provably never reached the peer, because a timeout cannot tell "never arrived" from "the reply was lost" and repeating either would mint a second credential or ask a human twice.

- **`delegation.egress_denied` / `elicitation.egress_denied`.** New deny codes for the case where the host refuses a call before it leaves the process — an egress policy, an SSRF guard, an open circuit. Kept distinct from `idp_unreachable` on purpose: "we declined to try" and "we tried and failed" send an operator to different places, and collapsing them turns a blocked destination into a phantom network problem. The bundled hyper transport produces the refusal for destinations in the shared address table.

- **A shared table of addresses an outbound call must not reach.** `praxis_policy_core::http_addr` covers loopback, RFC 1918, link-local (the cloud-metadata range), CGNAT `100.64/10`, the IPv6 equivalents, and the embedded-IPv4 forms including NAT64. The table only; `praxis-policy-core` opens no sockets, so a transport enforces it where it dials. Sharing it stops three transports each writing a range list that drifts, and these are exactly the ranges that look finished while missing an entry.

- **`FakeTransport` for tests.** A scripted transport in `praxis-policy-core::http_testing`, which makes the paths a mock server cannot reach — a timeout, a connect failure, a rotation between two fetches — assertable without sleeping.

- **Claim mapping is configuration.** The JWT identity plugin's `claim_mapper` names any of four shipped presets (`standard`, `keycloak`, `auth0`, `cognito`), and a new `claim_map` field takes a map written inline, so an `IdP` that nests roles under `realm_access.roles` or namespaces them behind a URL no longer needs a patched crate. A field lists candidate paths tried in order, with options for shape, splitting, and whether a miss refuses the token, and `merge: union` takes every candidate that resolves, each value once, in first-seen order. Paths use dots for nesting, with `\.` for a literal dot. An existing config is unaffected: naming no mapper resolves to `standard`, which the tests hold to the previous Rust mapper. ([#31](https://github.com/praxis-proxy/policy/pull/31))

- **A policy can gate on which `IdP` minted a token.** `claims: {include: [iss]}` returns a claim to the policy-visible bag, registered claims included, so `claim.iss` becomes readable. Registered claims were always dropped, so a deployment trusting several issuers could not gate on which one signed the token. `claims.exclude` drops a claim the other way, and both work with a preset or an inline map. Both lists take top-level claim names, since the bag is keyed by name: a dotted entry is refused at load rather than matching nothing, and a claim whose own name holds a dot is written with `\.`. A `role: caller_workload` resolver carries no claims bag, and says so at load rather than ignoring the setting quietly. ([#31](https://github.com/praxis-proxy/policy/pull/31))

- **Each shipped preset records what it omits.** Auth0 and Keycloak put their roles claim where no preset can name it, so those need a hand-written `claim_map`. Presets leave a field empty rather than filling it with the wrong concept, because Keycloak's `groups` holds realm roles and Cognito's `cognito:roles` holds IAM role ARNs. Each preset's description says what it covers and what is opt-in at the provider. ([#31](https://github.com/praxis-proxy/policy/pull/31))

- **Roles and permissions are readable as whole sets.** `subject.roles`, `subject.permissions`, `client.roles`, and `client.permissions` join `subject.teams` as `StringSet` bag keys, so a policy can write `"hr" in subject.roles` rather than enumerating `role.<name>` booleans. The flattened boolean keys are unchanged. ([#7](https://github.com/praxis-proxy/policy/pull/7))

### Changed

- **`require(P)` is now a predicate meaning `!P`.** It accepts general predicates, including comparisons, negation, and composition with `&` or `|`. Existing accepted forms retain their semantics: `require(a)`, `require(a, b)`, and `require(a | b)` still normalize to the same trees.

  Commas bind lower than `&` and `|`, so previously rejected mixtures such as `require(a, b | c)` now parse as `!(a & (b | c))`; review any such configuration before upgrading. A top-level `require(...)` rule may only `deny`, while `require` nested inside a larger predicate remains ordinary negation.

- **A field operation in rule position is rejected.** `result.ssn | redact` where a rule belongs used to compile as a disjunction of two truthy attributes and take the default deny, so a chain one position too high enforced something its author never asked for. It now fails the load, naming the position and pointing at `args:` and `result:`. This is a property of the rule shape too, so it holds in all three spellings. A legal disjunction of two attribute paths (`result.x | result.y`) is untouched: what marks a field operation is a field head with a stage beside it, not a `|`.

- **`run(name)` is the only form that invokes a plugin.** `plugin(name)` was a second spelling for it in both step and stage position, so a reader had to know both and a document could use either. It is refused in both positions now, naming `run(name)`. The word survives as a noun: `plugin:` as a keyword argument inside `delegate(...)`, and the `delegate:` map form, both still parse.

- **An empty stage in a pipe chain is rejected.** A leading, trailing or doubled `|` left a position with no stage in it, and those positions were skipped, so a chain compiled shorter than its author wrote it. `parse_pipeline("")` still answers with an empty pipeline, because a caller hands it a field value that may be absent and absent is not malformed; what is refused is naming a stage and then leaving a position beside it empty.

  The `validate(name)` refusal now names `run(...)` rather than the removed spelling among its alternatives.

- **One rule for a quoted literal, and escapes that unescape.** Quoted text was read in ten places with three different escape rules and two different answers for an unterminated quote. The lexer processed no escapes at all, so there was no way to write a quote inside a literal delimited by that quote; the delegate-argument splitter let a backslash protect the next character; the pipe finder skipped two bytes after one. Two splitters treated an unterminated quote as an error and two silently swallowed the rest of the line, which is how a rule could lose its action with no diagnostic. Every site now reads a literal the same way.

  The escape set is exactly `\\`, `\'`, and `\"`. **Breaking for policy text that carries a backslash**, and this is the one change in the release that can break text which looks correct: a backslash used to pass through untouched, so a regex character class worked by accident. Write `regex("\\d+")` where you wrote `regex("\d+")`; the single form now fails the load naming the unrecognized escape rather than being reinterpreted. `\n` and `\t` are deliberately not escapes: a deny reason rides in a violation field a host renders, so a multi-line reason there is a display problem rather than a capability.

  Two things that were quietly wrong are now right. A closing paren inside a literal is content, so `deny("blocked (see policy)")` loads where it used to be refused as a malformed call. And a lone quote in a field stage is an unterminated literal, where `regex(")` used to compile to a pattern matching one quote character. A stage argument may still carry no quotes at all, so `enum(low, medium, high)` and `regex(^[A-Z]+$)` are unaffected.

- **An attribute path is a production, so a path that names nothing fails the load.** `a..b`, `a.`, `.a`, `data.t[]`, `data.t[a:b]`, and `data.t["a]"]` all lexed clean and then resolved to an absent attribute, which made a predicate silently false and a `require` silently deny: a policy that never matched and never said why. Each is now rejected naming the production it broke. A quoted key inside a subscript was the quiet one, since `data.t["a"]` looked up the four characters `"a"` including the quotes and so never matched anything; write `data.t[subject.tenant]` with the inner path unquoted.

  The rule splitter counts brackets now, which its two siblings already did. A colon inside a subscript used to be the only depth-zero colon on a bare-predicate line, so the rule split into a predicate and a nonsense action and the error named neither brackets nor quotes.

- **`not` is reserved, and a doubled boolean operator names the single form.** `not authenticated` used to read as an attribute called `not` followed by a stray token, so the error mentioned neither `not` nor `!`. It now names `!`. The `not in` phrase is unaffected, and it is the one place the word is legal; a path beginning `not.` is rejected too, which used to slip through because the keyword table compared the whole path. `a && b` and `a || b` name `&` and `|` instead of dumping a token. Spacing around an operator is not significant and never was, despite a comment in the lexer claiming a caller enforced it.

- **A number has one shape, and a position is a character offset.** Digits are required on both sides of the dot, so `1.` is rejected; `.5` was already rejected while `-.5` parsed as a float, and both now name the number. An exponent is rejected by name rather than producing a trailing-token error that never mentioned it. `007` is still the integer 7, deliberately: reading it as octal would alter a value silently.

  Lexer positions count characters rather than bytes, and name the real character. A non-ASCII identifier was reported at a byte index, and the character was rendered by casting a single byte to `char`, so the message named a character that was not in the input at all.

- **`engine_settings.dispatch:` defaults to `policy`.** It defaulted to `hooks`, where every declared plugin fires at every hook its own `hooks:` names. The document a policy engine is written in is the `routes:` / `groups:` / `global:` half, and defaulting to the other one meant the common config was the one whose policy did nothing until an operator found the key naming the mode. A config carrying `routes:`, `groups:`, or `global:` now needs no `engine_settings:` block at all.

  **Breaking for existing config**, and the widest break in this release. A config that declared plugins and relied on the old default fired all of them; under `policy` a plugin runs only where a step names it. `dispatch: hooks` restores the old behavior exactly and is the one-line upgrade for a config that wants it. Two checks make the difference visible rather than silent, below.

- **A declared plugin no policy reaches fails the load, by name.** Under `dispatch: policy` a plugin runs only from a step that names it, so a plugin nothing names is inert and every request it was meant to govern is ungoverned. The load now fails, naming each unreached plugin. The reference set is wider than a `run(name)` step: an `authentication:` list at any scope, a `delegate` call, and an elicitation verb's handler each reach a plugin, and a step under `global.authorization:` reaches one for every route it stacks onto. The check is per plugin rather than per config, so a config naming one of three still reports the other two. A host that registers no orchestrator gets a narrower version from the engine itself: policy mode, plugins declared, and no `routes:`, `groups:`, or `global:` block to name them from.

- **A plugin reached on fewer hooks than it declares is reported at load.** A plugin declaring three hooks and named by a step on one runs on that one, where hook dispatch ran it on three. Narrowing is often what an operator meant, so it warns rather than failing, under `alarm = "plugin_narrowed_by_policy"`, naming the plugin and every hook left uncovered. Add a step on the uncovered hooks, or narrow the plugin's own `hooks:` to match what the policy asks for.

- **A request the engine cannot identify is denied rather than dispatched against absent context.** A request carrying no `meta.entity_type` / `meta.entity_name` resolves no route, and it used to fall through to every entry registered on the hook. In the mode whose premise is that a policy decides, that both ran plugins against context which was not there and let a caller skip every rule by omitting metadata. It is now denied with the violation code `unidentified_request` and a 400-class proto code, distinct from a policy's own deny because no rule was reached. **The guard is the configuration, not the mode**: a config declaring no policy at all passes the request exactly as before, so a deployment that has not written policy yet sees no new denials. An HTTP request is unaffected either way, since it names its entity type and resolves the global annotation.

- **The compiled IR stops speaking a vocabulary no config may use.** `Phase::Policy` and `Phase::PostPolicy` are `Phase::PreInvocation` and `Phase::PostInvocation`; `CompiledRoute.policy` and `.post_policy` are `.pre_invocation` and `.post_invocation`. The three config structs whose Rust field was `identity` behind `#[serde(rename = "authentication")]` now name the field `authentication`, matching the key a document writes. `CompiledRoute.args` and `.result` were already right and did not move.

  The old spellings were the config keys this release removes, so the IR was the last place naming a form a document is now rejected for writing. **Breaking** for Rust callers reading those fields or matching those variants. `Phase` and `CompiledRoute` both derive `Serialize`, so the **serialized keys change too**: a phase serializes as `pre_invocation` / `post_invocation` rather than `policy` / `post_policy`, and a serialized `CompiledRoute` names the two step lists the same way. A consumer reading either shape off the wire has to move with it. The `authentication` rename is Rust-only, since the serde key was already `authentication`.

- **A plugin only an unreachable layer names fails the reachability check.** The per-plugin check tallied a layer's references as soon as the layer compiled, which treated every compiled layer as executable. A group installs no handler and matches no request on its own, and an entity default only stacks onto routes of its type, so a plugin named in a group nothing joins, or in a default for an entity type no route declares, has no dispatch path and reported as reachable anyway. The tally now comes from the effective route, at the point a handler installs, so it counts the layers a route actually inherits.

  `global:` keeps its exception, and it is the only one: it installs the entity-less HTTP catch-all, which governs every request that resolves no route, so a config with no `routes:` at all still reaches its plugins.

  **Breaking for existing config**: a document that declares a group or an entity default no route reaches now fails the load naming the plugin, where it used to load with that policy dead. Join the group from a route, or drop it.

- **A route joining a group through `groups:` inherits that group's `authorization:`.** `groups: hr` and `meta: { tags: [hr] }` are documented as resolving identically, and they did not. Identity resolution read both spellings; the orchestrator that layers a bundle's policy read `meta.tags` alone, so a `groups:` membership inherited the group's `authentication:` and none of its `authorization:`.

  With the activation lists gone, authorization layering is most of what a group is for, so this was a fail-open rather than a metadata asymmetry: no layer contributed anything to the route, so no handler installed and the route was governed by nothing at all. Both chains now read one ordered stream of membership names, `meta.tags` in declaration order then `groups:`, which is also what makes `replace_inherited:` well defined at bundle scope. A name written in both spellings is one membership, so the group's steps run once.

  **Breaking for existing config**: a route joining a group through `groups:` begins enforcing that group's `authorization:`. If you were relying on the old asymmetry, that route will start denying what the group denies. Move the route out of the group, or move the policy off the group, whichever you meant.

- **A policy term with no visitor to compile it fails the load.** `authorization:`, `args:`, `result:`, `response:`, and the `global:` wiring keys are accepted at every section that can carry them, and their bodies live only in the raw document: the typed config model has no field for any of them, because the APL runtime's config visitor is what reads them. With no visitor registered the load committed the typed config and returned success having dropped every one, so a route declaring `authorization: [run(audit)]`, or an unconditional `deny`, loaded clean, installed no handler, and enforced nothing at all. The load now names the section, the keys, and the two ways out: register the visitor (`praxis_policy_apl_runtime::register_apl`), or write `dispatch: hooks`.

  The reachability backstop did not cover this and could not. It passes as soon as a document declares any route, group, default, or global authentication block, which the document in question does.

  The check runs before the typed config is installed, so a rejected document never becomes the live snapshot. It reads the key model rather than a written list, so a policy term added later cannot slip past it. `parse_config` is untouched: it parses and validates a document without loading it, and a host may well parse one for an engine that does have a visitor.

- **The two dispatch modes reject each other's keys by name.** Each used to ignore the other's silently, which is how a config asked for one mode's behavior and got the other's. Under `engine_settings.dispatch: hooks`, `routes:`, `groups:`, `global:`, and `global.defaults:` are load errors: hook dispatch resolves none of them, so a route written there matched nothing and reported nothing. Under `dispatch: policy`, a per-plugin `conditions:` is a load error: a policy decides dispatch, so the condition was never consulted. The error names the key and the mode that rejects it.

  A per-plugin `priority:` is a load error there too, for the same reason. It orders the entries one hook holds, and policy dispatch never runs more than one at a time: effects run in the order the document writes them, a `run(name)` step invokes the single plugin it names, and the runtime hands the executor a one-entry slice. Identity resolution is declaration order and reads no priority either. The key was accepted and inert, which is the ambiguity this release set out to remove. Order the steps under `authorization:` instead, or write `dispatch: hooks` to order by priority.

  Both checks read the document, so only a *declared* key is refused. The typed `PolicyConfig` boundary refuses the activation lists, `conditions:`, and the hook-mode scopes, but not `priority:`: the field is defaulted, so a host that set the default cannot be told apart from one that set nothing.

  **Breaking for existing config**: the mode is checked against the effective value, written or defaulted. A config declaring `routes:`, `groups:`, or `global:` needs nothing written, since `policy` is the default. One that declares plugins with their own `conditions:` or `priority:`, or relies on every declared plugin firing at the hooks it names, must write `dispatch: hooks`.

- **A tag bundle's `authentication.replace_inherited: true` is honored.** It now removes global authentication and earlier bundles from each affected route; later bundles and route-level authentication still append. Bundle order is `meta.tags` followed by `groups:`, each in declaration order. **Breaking for existing config**: routes inheriting this flag may authenticate with fewer steps. The `authentication_replaced_above_the_route` alarm identifies each route, the replacing section, and the removed steps.

- **`attribute_files:`, `pdp:`, and `session_store:` are `global:` keys, and nowhere else.** `attribute_files:` was read only as `global.apl.attribute_files`, so it moves with the wrapper: write it as `global.attribute_files:`. `pdp:` and `session_store:` were accepted on a route, under `global.defaults.<entity>:`, and on a bundle, where the compiler dropped them and the load warned; they now fail the load naming the key. A PDP, the session store, and the static attribute tree are process-global, so the three engine blocks agree on their own scope for the first time. The diagnostic paths follow: an error that said `global.apl.attribute_files` now says `global.attribute_files`.

- **A key nothing reads now fails the load at every scope, not only on a route.** `GlobalConfig` and `PolicyGroup` drop an unknown field, so a misspelled `authorizaton:` under `global:`, `global.defaults.<entity>:`, or a bundle used to load clean and enforce nothing. Each of those scopes now reports every unrecognized key it carries, naming the section, the same way a route already did. A visitor's `extra_route_keys` are honored at those scopes too, so an out-of-tree orchestrator's own block stays loadable wherever it is written.

- **A `response:` block resolves by one rule.** It was read from the section and, failing that, from inside `apl:`, with the section winning — the inverse of the precedence the wrapper itself had. With no wrapper there is one source: the section. A `response:` nested inside anything is an unknown key.

- **`HookFamily::for_entity` reports an unmapped entity type instead of defaulting to CMF.** It returned `HookFamily` and treated every entity type other than `http` as the CMF family, so a route on an entity type nobody had mapped yet would install a handler that reports the CMF family and hands its plugins a chat message no host filled. The `else` also hid the omission from the compiler: the closed matches elsewhere in the crate flagged a new family, this function did not. It now returns `Option<HookFamily>` over the same entity types `hook_pair_for_entity` maps, and the visitor's install path logs and skips an unmapped one, which is what it already does for an entity type with no hook pair. **Breaking** for a caller that used the returned family directly; the fix is to handle `None` rather than assume CMF.

- **`HookFamily` is `#[non_exhaustive]` and `hook_type_name` is public.** The enum was public and exhaustive, so a third payload family would have been a breaking change for every downstream `match` on it, and its only interesting method was private, so a host could hold one and not ask it anything. `#[non_exhaustive]` is itself **breaking** for a downstream exhaustive `match`, which is the argument for doing it while the enum has two variants rather than at the moment a third one lands.

- **Generic HTTP has its own `http.request` and `http.response` hook family.** `HttpHook` and `HttpPayload` replace the misleading CMF message payload; handlers read exchange data from `HttpExtension`. **Breaking for existing config**: rename `cmf.http_request` and `cmf.http_response`. Rust callers likewise replace `HOOK_CMF_HTTP_REQUEST` / `HOOK_CMF_HTTP_RESPONSE` with `praxis_policy_core::http_hook::{HOOK_HTTP_REQUEST, HOOK_HTTP_RESPONSE}`. ([#40](https://github.com/praxis-proxy/policy/issues/40))

- **Plugins on HTTP routes receive `HttpPayload`.** **Breaking for hosts firing HTTP hooks**: use `invoke_named::<HttpHook>("http.request", HttpPayload, ...)`, and implement `HookHandler<HttpHook>` for HTTP plugins. MCP and A2A routes continue to use `CmfHook` and `MessagePayload`; handlers distinguish HTTP responses by the presence of `http.status`. ([#40](https://github.com/praxis-proxy/policy/issues/40))

- **Registration refuses handlers with incompatible hook payloads.** Hook metadata now records its payload family, and registration fails atomically when a handler reports a different family. Family-less and `HookMetadata::permissive()` rows remain open to any handler; route annotations are unchanged. **Breaking for Rust callers**: `HookMetadata` gains a third field, and `define_hooks!` rows accept an optional `family:` hook type. ([#40](https://github.com/praxis-proxy/policy/issues/40))

- **An `args:` or `result:` block on an `http:` route is refused at load.** A field stage addresses a path inside a message, and a generic HTTP request carries none, so such a stage would read nothing and rewrite nothing. The load now fails naming the declaration and the block, and points at `pre_invocation:` / `post_invocation:` with the `http.*` attributes instead. It covers both scopes that reach HTTP routes and nothing else: a route's own policy block and `global.defaults.http`. A `global:` block carrying `args:` still loads, because those stages are meaningful for the entity routes the global layer also stacks onto. ([#40](https://github.com/praxis-proxy/policy/issues/40))

- **Declared hook names are validated at config load.** Unknown or inert `hooks:` entries now fail with the plugin name and, when useful, the nearest registered hook. **Breaking for existing config** containing such names. Hosts must register custom hook metadata before loading any configuration that references it; the registry is process-wide and shared by all `PolicyEngine` instances.

- **Both route resolvers take the route already matched.** `resolve_plugins_for_entity` and `resolve_identity_plugins_for_route` receive the matched route instead of matching a second time, and the identity resolver no longer takes an entity type, because a matched route carries the one it matched under. The engine used to match once for the annotation lookup and again inside each resolver on every cache miss; matching once is also what lets the name a request resolved to be the only key the annotation table and the route cache ever see, so a request path never becomes a cache key. The layering each resolver does (global, entity-type default, group and tag bundles, then the route) is unchanged. **Breaking** for Rust callers, of which there were none outside this repository's engine; no configuration resolves differently. ([#40](https://github.com/praxis-proxy/policy/issues/40))

- **`annotate_route` reports whether it replaced a handler.** The annotation table was a plain insert, so a second handler at the same `(entity_type, entity_name, scope, hook_name)` dropped the first with nothing recording that either existed. It now returns whether it replaced one, and the APL visitor warns naming the coordinates. The later handler still wins, since a host may replace deliberately. **Breaking** for a Rust caller that binds the return type; ignoring the value compiles unchanged. ([#40](https://github.com/praxis-proxy/policy/issues/40))

- **Path normalization and route-resolution errors are public.** `normalize_match_path` removes query, fragment, and path parameters; collapses duplicate slashes; and resolves literal or encoded dot segments without decoding separators. Route matching and policy still use the host-supplied path; normalization only validates readability. With any `http:` route configured, unreadable paths are denied with `unreadable_request_path` and status 400. ([#40](https://github.com/praxis-proxy/policy/issues/40))

- **A route key nothing reads fails at load, naming the key and the route.** `RouteEntry` ignores unknown fields, so a misspelled selector left a route matching nothing and a stale key sat there looking effective. A raw-YAML scan now refuses a route key nothing consumes, and `ConfigVisitor` gained a method reporting the extra route keys its visitor reads, so an orchestrator's own block stays loadable. `deny_unknown_fields` cannot do this job: a route mapping legitimately carries `apl:`, `response:`, and the flat APL terms the visitor accepts alongside the keys the typed struct models. **Breaking** where a route carries a key nothing consumes, which was inert before and is a typo either way. A host whose visitor reads route keys of its own must load through `load_config_yaml`: `parse_config` and `load_config(path)` register no visitor, so they scan with the built-in list alone. ([#40](https://github.com/praxis-proxy/policy/issues/40))

- **Config validation runs on every load path.** `PolicyEngine::load_config` and `from_config` take a pre-built `PolicyConfig` and ran neither `validate_config` nor the top-level `groups:` merge, so a host building its config in Rust got no duplicate-plugin-name check, no route-shape check, and no group resolution — routes silently lost the plugins and `authentication:` their group was meant to supply. Both now normalize and validate the way the YAML paths do. **Breaking**: a programmatic config with a duplicate plugin name, a malformed route, an unknown hook name, or a route naming a plugin absent from `plugins:` now fails where it previously loaded with the offending piece inert. That last case reaches a host that registers handlers with `register_handler` instead of declaring them under `plugins:` and then names them in a route.

- **`hooks::metadata::lookup` returns `Option<HookMetadata>`.** It used to substitute a wildcard for a name the registry did not hold, so an absent hook and a deliberately unphased one both read as `Unphased` and a caller reading phase could not tell a missing entry from a real one. `HookMetadata::unknown()` is renamed `permissive()` to match: the wildcard is now a default a caller opts into, not the shape of a failed lookup. **Breaking** for Rust callers; `lookup(name).unwrap_or_else(HookMetadata::permissive)` restores the old behavior exactly.

- **`Plugin::initialize_with` is what the engine calls.** It receives the host services the plugin's capabilities allow, and its default forwards to `initialize`, so a plugin needing nothing from the host is untouched. Override exactly one: the default body of `initialize_with` is what calls `initialize`, so overriding it replaces that call.

- **`identity-jwt` refreshes JWKS on demand instead of on a timer**, and `min_refresh_interval_secs` (default 30) is a new knob bounding how often one issuer may re-fetch. `refresh_secs` keeps its meaning as the staleness bound. See the fix below for why the timer went.

- **Unknown keys in the JWT plugin's config are rejected.** The resolver config and each `trusted_issuers` entry default every field, so a misspelling took effect silently, and a misspelled `audiences` turned audience checking off. **Breaking** for a config carrying a key the plugin does not read. ([#31](https://github.com/praxis-proxy/policy/pull/31))

- **A SPIFFE ID with no trust domain is refused.** `spiffe:///ns/default/sa/agent` carries the scheme but no authority, so it named no trust boundary and the mapper still filed it as a workload identity whose trust domain was the empty string. It now declines, the same as any other non-SPIFFE subject, and a valid candidate behind it still resolves. **Breaking** for a deployment minting such a token, which was never a valid SPIFFE ID. ([#31](https://github.com/praxis-proxy/policy/pull/31))

- **A workload's trust domain is no longer mappable.** It is the authority of the SPIFFE ID, so it is derived from the identity rather than read from a claim. ([#31](https://github.com/praxis-proxy/policy/pull/31))

- **Unused items fail the build.** `dead_code` is denied workspace-wide, so a function with no caller is a compile error rather than something coverage work has to find by hand. Public host-facing API with no in-tree caller stays, marked with a reason naming who calls it from outside. ([#13](https://github.com/praxis-proxy/policy/issues/13))

### Security

- **A panicking `parallel:` branch is a Deny.** Dropping it let a sibling Allow stand in for a gate that never finished, the same fail-open shape as pairing a Deny with Aborted. The Deny reason says fail-closed and names the panic. ([#16](https://github.com/praxis-proxy/policy/issues/16))

- **The bundled hyper transport enforces the shared address table.** Loopback, RFC 1918, link-local (including cloud metadata), and CGNAT are refused at the address that would be dialled, including IP literals that never hit DNS and hostnames that resolve only to those addresses. The refusal is `HttpTransportError::Rejected` (not a connect failure), so a token-endpoint hostname on `10.x` reports `delegation.egress_denied` rather than `idp_unreachable` and is not retried. `with_allow_private_destinations` is the hatch for a local `IdP`. ([#16](https://github.com/praxis-proxy/policy/issues/16))

- **Leg-2 token-exchange denials no longer forward `error_description` or the raw body.** Leg 1 already dropped those because an `IdP` may echo the submitted credential; leg 2 submits the caller's bearer as `subject_token` and had the same leak. The violation now carries the OAuth `error` code or the HTTP status. ([#16](https://github.com/praxis-proxy/policy/issues/16))

- **An omitted JWT `audiences` list is refused at load.** An empty list used to disable `aud` checking, so a token minted for another app was accepted if the signature and issuer matched. A configured list also requires the token to carry an `aud` claim; omitting the claim used to pass. The hatch is `skip_audience_validation: true`, which still accepts any `aud` or none. **Breaking** for a config that listed no audiences. ([#16](https://github.com/praxis-proxy/policy/issues/16))

- **`!=` on a missing attribute is true.** `subject.role != "admin": deny` did not fire when `role` was absent, because every missing comparison returned false, including `NotEq` — so it did not match `!(subject.role == "admin")` and an unauthenticated request fell through to Allow. ([#16](https://github.com/praxis-proxy/policy/issues/16))

- **A non-numeric or non-finite amount fails an order comparison closed.** `"NaN"`, `"Infinity"`, and `"lots"` made `args.amount > 10000: deny` Allow, because a failed comparison was `false` and skipped the rule. IEEE is the same trap for `NaN` and `-inf`; `inf > 10000` is true, so classifying non-finite as non-numeric also stopped `"Infinity"` from matching. The phase now Denies, and `!` cannot invert that into Allow. Mixed int/float order on an integer whose magnitude exceeds 2^53 is the same Deny — including a string-encoded amount — because coercing through `f64` would collapse distinct values and skip a max-amount rule. ([#16](https://github.com/praxis-proxy/policy/issues/16))

- **A handler result that cannot be read is an execution error.** Downcast failure used to be treated as Allow in both the serial and concurrent executors, so a deny the framework could not decode was dropped. `on_error: fail` now halts. ([#16](https://github.com/praxis-proxy/policy/issues/16))

### Removed

- **`compile_config` and its incompatible `routes:` map shape.** `ConfigYaml`, `CompiledConfig`, and private `compile_route` are also removed; production already uses the list-based route shape and `compile_policy_block_value`. **Breaking for Rust callers**: tests can use `test_util::compile_test_policy` behind `praxis-policy-apl-core`'s `test-util` feature. Empty policy blocks now compile to empty routes, detectable through `declared_phases().is_empty()`. Coverage now includes all features.

- **Policy-mode plugin activation lists.** Route, bundle, entity-default, and reserved `all` bundle `plugins:` lists are now load errors under `dispatch: policy`; invoke plugins with `run(name)` instead. Empty lists are also rejected. Plugin override mappings and top-level declarations remain valid.

  **Breaking for existing config.** What replaces chain-wide activation is a `run(name)` step under `global.authorization`, which stacks onto every entity route, so a config using the `all` bundle migrates like this:

  ```yaml
  # Before
  groups:
    all:
      plugins: [audit-log]

  # After
  global:
    authorization:
      pre_invocation:
        - "run(audit-log)"
  ```

  Bundle and route lists move into their own `authorization:` blocks. Use `dispatch: hooks` when a plugin must fire at a hook no APL block annotates.

- **The `http:` route inertness report.** A load reported that `http:` routes existed while `engine_settings.dispatch` was `hooks`. `routes:` is a load error in that mode now, so a config carrying an `http:` route is in policy mode by construction and the report had no reachable input. The report beside it, that a set of `http:` routes declares no catch-all, stays.

- **A route's `when:`.** The expression was never evaluated, although its specificity bonus could make that route win a tie. **Breaking for existing config**: move the condition to a `when:` / `do:` authorization step. Formerly tied routes now resolve by declaration order, so review any pair that relied on the removed bonus.

- **`plugin_dirs:`, `engine_settings.parallel_execution_within_band`, `engine_settings.fail_on_plugin_error`, and authentication-step `on_error:`.** These parsed but inert keys now fail at load. Replace them respectively with `register_factory()` plus a `plugins:` declaration, plugin-level `mode: concurrent`, plugin-level `on_error: fail`, and the referenced plugin's `on_error:` setting. Engine settings and map-form authentication steps now reject unknown keys.

  **Breaking for embedders**: `PolicyConfig::plugin_dirs`, `EngineSettings::parallel_execution_within_band`, `EngineSettings::fail_on_plugin_error`, `RouteEntry::when`, `ResolvedPlugin::when`, `RouteIdentityStep::on_error`, and `RouteIdentityStep::extra` are all removed from `praxis-policy-core`.

- **`policy:`, `post_policy:`, `identity:`, and `global.policies:`.** **Breaking for existing config**: use `authorization.pre_invocation`, `authorization.post_invocation`, `authentication:`, and top-level `groups:` respectively. Removed keys now fail as unknown with their replacement, and `groups:` is the only bundle declaration location.

  **Breaking for embedders**: the rename tables and the errors that existed only to report these keys are gone with them. `config::RENAMED_APL_KEYS` and `config::renamed_apl_key_message` are removed from `praxis-policy-core`, and `ParseError::RenamedField` is removed from `praxis-policy-apl-core`; a removed key now arrives as the same unknown-key error every other bad key gets. `GlobalConfig::policies` is renamed to `GlobalConfig::bundles` and is no longer a serde field, since top-level `groups:` is what fills it.

- **Every top-level key the document model does not name.** `engine_settings:`, `global:`, `groups:`, `routes:`, and `plugins:` are the whole set, and anything else fails the load. This closes the last silent drop: a config still writing `plugin_settings:` lost every engine setting including `dispatch:`, so it ran in the default mode rather than the one it declared. The targeted rejection that shipped with the rename is now the general rule, and it still names `engine_settings` and the `dispatch: policy` spelling that replaced `routing_enabled: true`.

- **The route shape's catch-all in the policy compiler.** A route handed to the standalone compile entry point accepted any key and stashed the ones it did not model, so a flat `pre_invocation:` compiled a route with no policy in it. The shape now denies unknown fields: `authorization:`, `args:`, `result:`, and `plugins:` are the whole body, and anything else fails to compile. The config-load path already refused these through its key tables; this closes the same gap for a caller that compiles a document directly.

- **Flat `pre_invocation:` / `post_invocation:` keys.** **Breaking for existing config**: nest phase lists under `authorization:` at every scope, for example `authorization: { pre_invocation: [...] }`. Empty authorization blocks are rejected. `args:` and `result:` remain directly on the section. This changes the 0.1.0 policy-document compatibility guarantee; plugin kinds, route and plugin names, hook names, and violation codes remain stable.

- **`args:` and `result:` under `global:`.** A field pipeline names one field of the payload a route carries, and `global:` covers every entity route at once rather than reaching a payload of its own. The two blocks are no longer keys there and each fails the load naming itself. This is a **removed capability, not a tightening**: it was the only spelling for one field pipeline covering every entity route, and there is no replacement that keeps that reach. Write the pipeline on each `global.defaults.<entity>:` block that has a payload for it to address, or on the routes themselves. Both blocks are unchanged at every other scope.

- **The `apl:` wrapper.** A section's policy terms were accepted twice, nested under `apl:` or written directly on the section, and the two spellings needed two precedence rules that pointed opposite ways: the wrapper won outright for the policy terms, while the section won for `response:`. The wrapper is gone at every scope — `global:`, `global.defaults.<entity>:`, `groups.<name>:`, and a `routes[]` entry — and a config still writing one fails the load naming the key rather than dropping the policy inside it. **Breaking for existing config**: lift each `apl:` block's contents onto the section that carried it. `apl: { authorization: {...} }` becomes `authorization: {...}`, `apl: { pdp: [...] }` under `global:` becomes `pdp: [...]`, and `global.apl.attribute_files` becomes `global.attribute_files`.

- **The unused `hooks::types::hook_names` and `hooks::types::cmf_hook_names` modules.** **Breaking for Rust callers**: import CMF names from `praxis_policy_core::cmf::constants`, alongside `identity::HOOK_IDENTITY_RESOLVE`, `delegation::HOOK_TOKEN_DELEGATE`, and `elicitation::HOOK_ELICIT`. Their operator-facing string values remain stable.

- **`AplRouteHandler::with_pdp_router` is gone.** Install a `PdpRouter` through `with_pdp`, which is what the visitor already does. ([#13](https://github.com/praxis-proxy/policy/issues/13))

### Fixed

- **Delegators and elicitation handlers are no longer reported as narrowed when their family-specific hooks are reached.** `delegate(...)` is credited to `token.delegate`, and elicitation verbs to `elicit`. Unreached hooks declared by those plugins are still reported.

- **The bundled hyper transport selects `ring` explicitly.** It no longer depends on rustls's process default, which is ambiguous when a host includes both `ring` and `aws-lc-rs`. It neither reads nor installs that default, and TLS setup errors now return `HttpTransportError::Connect` instead of panicking.

- **Glob routes under `tool:`, `resource:`, `prompt:`, and `llm:` now evaluate their policy bodies.** Annotation lookup now resolves a request name to the configured pattern. Exact selectors still outrank globs, including when the exact route has no policy body.

- **A bundle joined through both `meta.tags` and `groups:` no longer runs its `authentication:` steps twice.** Bundle membership is now deduplicated before authentication and assertion layers are resolved, keeping their inheritance order consistent.

- **A `delegate(...)` or elicitation step above route scope no longer fails reachability checks.** Global, entity-default, and group layers now count delegation and elicitation references the same way route layers do. No previously valid configuration is affected.

- **`global.defaults.<entity>.authentication:` is now applied.** It layers between global authentication and tag bundles, and its `replace_inherited: true` behavior matches bundle scope. **Breaking for existing config**: a document already carrying this previously inert block now runs its authentication steps.

- **An `authorization:` block whose phases are all empty is refused.** A block naming neither phase was already a load error, since it authorizes nothing and the has-APL gate would then drop the route as if it carried no policy. `pre_invocation: []` reached that same end state by another spelling and loaded clean. Layers append, so an empty list overrides nothing and cannot be a way to opt out of an inherited phase. A phase written empty beside one that carries steps still loads and means what it says. **Breaking for existing config**: a section whose only authorization content is an empty list stops loading; delete the block.

- **Normalizing a request path with a query or fragment no longer allocates unnecessarily.** Paths that require rewriting still allocate. Normalized output is unchanged except that a trailing slash before a query is now preserved.

- **Resolving an HTTP route name no longer clones the selector's path list.** Only the matched path is rendered; route names and behavior are unchanged.

- **The unreachable-authentication check stops walking the route table on every request.** The warn-once latch was only set when the scan found something to report, so the ordinary configuration, where no `http:` route declares `authentication:`, rescanned the route table on every identity-hook invocation that carried no readable path. Which routes can lose their list depends only on the configuration, so the answer is now computed once when a config lands and the request path reads it. A reload recomputes it, so the warning keeps naming the routes the current configuration declares. No configuration or behavior changes.

- **A stale `policy:` on a route reports the rename, and a route's bad keys are reported together.** The route-key scan runs before any visitor and did not know the pre-rename names, so a route carrying `policy:` failed with an unknown-key error listing every key a route accepts rather than the message naming `authorization.pre_invocation`. The rename check now runs first, off the same table the APL visitor reads. The scan also collects every unrecognized key on a route and names them in one error, so three typos take one load to find rather than three. A stale key still fails the load, which is what keeps a dropped authorization block from failing open.

- **HTTP route matching uses the host-supplied path.** Matching no longer normalizes before selection, keeping PPE aligned with the gateway and preventing dot segments from selecting a different policy. **Exact matches are now byte-for-byte**, so `/admin` and `/admin/` require separate routes; prefix matching is unchanged. Path normalization remains a fail-closed readability check.

- **Two routes narrowed by the same method in different case are refused at load.** Method matching ignores ASCII case, but the rendered route identity did not, so `method: GET` and `method: get` on one path passed the duplicate check and both matched every request, with the first declared silently winning. The identity now uppercases the method set before sorting it, so the two spellings are one name and the load fails naming both routes. A config carrying both stops loading, and a lowercase `method:` renders its name uppercase.

- **A route narrowed by `method:` now outranks the same path left open.** The narrowing gated the match without scoring, so two routes on one path resolved by declaration order: a broad `path_prefix: /api` written above `{path_prefix: /api, method: DELETE}` took the `DELETE` request, and swapping the two lines changed which policy ran. A present `method:` now adds to the score, below the per-character prefix weight so it breaks a tie within one path rather than reordering two paths, and below the scope bonus so a scoped route keeps winning its own scope. A configuration that pairs a broad route with a method-narrowed one moves those methods to the narrower policy.

- **A declared `http:` path that is not absolute is refused at load.** Matching reads the request path as given, so a selector whose path does not start with `/` can never match, and seven shapes of it loaded as dead routes with no signal at all. A bare path, a list element, `path:`, and `path_prefix:` are all checked now, and the error names the route and the path it read. A config declaring one stops loading; write the path with its leading slash.

- **A route can no longer claim the reserved catch-all name.** A route declaring `http: "*"` rendered `*` as its name, which is the name the entity-less catch-all policy is annotated under, so the route matched no request while its policy body governed every request that resolved no route, and it displaced the global `response:` block on the way. A route whose rendered names include the reserved name is now refused at load. The check reads the names the route contributes, so it covers every selector shape rather than the one spelling, and it runs whether or not routing is enabled, because the engine consults the annotation table either way.

- **An `http.method:` value that is not a method token is refused at load.** Methods are compared literally and there is no glob dialect, so `method: 'GET*'` matched nothing, and neither did a typo carrying a space or a slash. A value must now be an RFC 9110 token, with `*` excluded because it reads as a glob, and the error names the route and the value. An extension verb such as `PROPFIND` or `M-SEARCH` is unaffected.

- **Narrower `method:` sets now win on the same path.** For example, `method: GET` outranks `method: [GET, POST]` for GET requests instead of tying by declaration order. Scope and prefix-length precedence remain unchanged.

- **A body-less `http:` route no longer silences the response half.** A route whose effective layers declare only pre-phase steps installed a post handler that ran nothing, and that empty handler short-circuited the response-side plugin chain, so a configuration gained a catch-all `http:` route and lost whatever governed the way out. Each half now installs on the route path only when the route declares steps for it, which is the rule the global catch-all already applies.

- **An entity route's post-half plugins begin running.** The same missing guard covered `tool:`, `llm:`, `prompt:`, and `resource:` routes: a route listing `plugins:` alongside a policy body that declares only pre-phase steps installed an empty post handler that suppressed those plugins, so a plugin the operator wrote onto the route never ran on the post half. It runs now, so a plugin that denies there begins denying a call that previously passed. Check what the post-half plugins on such a route do before upgrading.

- **Concurrent registration no longer loses plugins.** Runtime writers now serialize copy-on-write publication while reads remain lock-free. Factory creation and dropped host objects run outside registry and writer locks, avoiding callback deadlocks; registrations made by a factory during creation are retained. ([#23](https://github.com/praxis-proxy/policy/issues/23))

- **HTTP and elicitation hooks now have complete routing metadata.** `http.request` is limited to pre-phase HTTP dispatch instead of accidentally matching every entity type and phase; `http.response` and `elicit` also report their correct metadata. Deployments relying on permissive reach must register the intended hooks or explicitly install `HookMetadata::permissive()`.

- **`MessageView::is_pre` and `is_post` now use registered hook metadata.** They no longer infer phase from the hook name, which misclassified names such as `cmf.llm_input`, `http.request`, and `express_lane`. Unregistered hooks report neither phase.

- **Subject claims keep their JSON shape.** `SubjectExtension.claims` holds `serde_json::Value` and flattens into the attribute bag through `payload::walk`, so Keycloak's nested `realm_access.roles` is a `StringSet` a policy can test instead of one opaque string. Client claims always worked this way. **Breaking** for Rust callers reading `claims`; `SubjectExtension::claim_str` covers the scalar lookups. Scalar policies such as `claim.tenant == 'acme'` are unaffected, but a structured claim now sets only the flattened children beneath `claim.<name>`, not the key itself, and a claim whose value is `{}` or `null` sets no key at all where it previously landed as stringified text. ([#9](https://github.com/praxis-proxy/policy/pull/9))

- **A scalar array reaches the bag as a `StringSet` instead of no key.** `payload::walk` emitted nothing for `[]` or for any array holding a number or bool, so a user with no realm roles had no `claim.realm_access.roles`, and a provider minting `"group_ids": [1, 2]` had none of those either — a missing key is a CEL error that fail-closed handling denies. Numbers and bools now render as strings, so `claim.group_ids contains "1"`, matching how a float claim is carried through Cedar. An array holding a nested array or object still sets no key. Applies to `args.*`, `result.*`, `data.*` and `client.claim.*` too. ([#9](https://github.com/praxis-proxy/policy/pull/9))

- **A float claim no longer denies every request through a Cedar step.** Cedar has no floating-point type, and a claim arrives in whatever shape the `IdP` minted, so a float claim is carried as its string form rather than rejected. Operator-authored `resource.attributes` still rejects one and names the key. ([#9](https://github.com/praxis-proxy/policy/pull/9))

- **JWKS rotation no longer depends on a background runtime.** A host that dropped the runtime used during initialization also cancelled the refresh task, preventing recovery from key rotation or a failed boot fetch until restart. Refresh now occurs on relevant verification failures, single-flighted per issuer and rate-limited by `min_refresh_interval_secs`; the first request needing a new key can recover. ([#29](https://github.com/praxis-proxy/policy/issues/29))

- **An empty set no longer reads as a missing attribute.** Every `StringSet` the CMF bridge emits is now present-but-empty instead of omitted. Under CEL a missing key is an evaluation error that fail-closed handling turns into a denial, so `"x" in subject.roles` denied every subject that had no roles — a routine state, since a plugin without `read_roles` is handed an empty set. Does not cover an absent extension slot, where the namespace is missing entirely. ([#7](https://github.com/praxis-proxy/policy/pull/7))

## [0.1.0] - 2026-08-14

First release. The engine was extracted from another project rather than written here, so this entry records what moved, what changed on the way, and what the public surface now is.

### Added

- **The policy engine, ported from [`contextforge-org/cpex`](https://github.com/contextforge-org/cpex) with history intact.** Extracted with `git-filter-repo` at source commit `aed0f15`, 192 files across 37 filtered commits, so `git log` and `git blame` reach back before this repository existed. The Rego decision point came in a second pass from `fa222c4`. [`docs/dev/port-provenance.md`](docs/dev/port-provenance.md) records both anchors, which is what any later comparison between the two trees needs.

- **`praxis-policy`, a host facade.** One dependency instead of a dozen. It re-exports the runtime (`PolicyEngine`, `AplOptions`, `register_apl`) and owns registration of the bundled extensions, each behind its own feature. `default` is empty, so the bare dependency is the engine alone with nothing extra compiled in; `builtins` turns on the whole set, or name a subset (`jwt`, `oauth`, `elicitation-ciba`, `cedar`, `cel`, `opa`, `valkey`).

- **Three decision points, selectable per route.** Cedar policy sets (`cedar:`), inline CEL expressions (`cel:`), and embedded OPA/Rego via regorus (`opa:`). One binary serves all three; a route picks one with a step.

- **Bundled extensions:** multi-source JWT identity, RFC 8693 OAuth token delegation, out-of-band human approval over OIDC CIBA, and a Valkey-backed session store for taint that survives a restart.

- **Sensitive headers never reach a decision point.** `Authorization`, `Cookie` and `X-API-Key` are stripped from the projection a PDP receives, matched case-insensitively because headers arrive in whatever case the client sent. For a remote PDP that projection crosses the network, so this is the difference between consulting a policy service and handing it a bearer token.

- **A documented path for plugins the engine does not bundle.** Implement `PluginFactory` against `praxis_policy_core::prelude` and register it with `PolicyEngine::register_factory` under the `kind:` your policy names. An unrecognised `kind` fails at load, so a missing registration is a startup error naming the kind rather than a plugin that silently never runs. The prelude's doc example is compiled, not `ignore`d, so it cannot drift from what a plugin actually needs.

### Changed

- **Renamed to the Praxis Policy Engine throughout,** crates, types and docs. Deliberately unchanged: the policy document format, the `kind:` strings an operator writes, and the violation codes a client sees. Those are the surface a deployment depends on, and `crates/ppe-core/tests/wire_compatibility.rs` pins them against a document authored before the rename.

- **Edition 2024 and resolver 3,** with the MSRV pinned to the same toolchain the formatter and coverage run on, so there is one Rust version to reason about.

- **Six core crates instead of eight.** `praxis-policy-sdk` became `praxis_policy_core::prelude`: every name in it was already re-exported from core, so the separate crate offered a curated namespace and no dependency saving, which a module provides without a second crate to version. `praxis-policy-builtins` folded into the facade, because the feature list, the factory re-exports and the registration table all describe one set and can disagree when split across two crates.

- **The PII scanner and audit logger are no longer published or bundled.** They live under `reference/plugins/` as worked examples a host registers itself. The scanner is regex matching with no Luhn check, and the logger writes to stderr; neither is something a policy engine should ship as supported, and both are what a deployment will want to replace. **This is breaking** for anyone who had `features = ["pii"]` or `["audit"]`, or who named `PiiScannerFactory` / `AuditLoggerFactory`: register the factory instead.

### Fixed

- **A float in a Cedar attribute source denied every request through that step.** Cedar's value model has no floating-point type, so `attributes: { score: 1.5 }` failed entity construction with a message that named neither the attribute nor the reason. It now reports which key holds the float and what to supply instead. The same walker covers the operator-authored resource block.

- **A quoted argument containing a lone quote aborted the policy parser** instead of being read as a literal.

- **Branch outcomes are keyed rather than positional,** so a concurrent effect's result can no longer be attributed to the wrong branch.

### Security

- **`nbf` is now enforced on inbound JWTs.** `validate_nbf` is off by default in jsonwebtoken, unlike `validate_exp`, and nothing turned it on. The module documented `auth.token_not_yet_valid` as a stable code and mapped `ImmatureSignature` to it, but that error could never be produced, so a token whose own issuer said it was not valid until later was accepted the moment it was minted. Enforced under the same leeway that already covers `exp`, so ordinary clock skew is still tolerated. A deployment whose IdP deliberately mints a future `nbf` will start seeing that code.

- **An issuer accepting no signature algorithms now rejects every token from it,** rather than treating the empty list as "any algorithm is acceptable" and handing algorithm choice to whoever minted the token.

### Internal

- **Line coverage at 95%,** gated in CI by `COVERAGE_FLOOR` so it cannot silently regress. The `nbf` gap and the Cedar float defect both surfaced while writing those tests, which is the argument for the exercise.

- **191 lint rules configured across rustc, clippy and rustdoc,** every one at an explicit level. Anything that could silently change an enforcement decision is denied; [`docs/dev/lints.md`](docs/dev/lints.md) explains each group that is not.

[Unreleased]: https://github.com/praxis-proxy/policy/compare/v0.10.0...HEAD
[0.10.0]: https://github.com/praxis-proxy/policy/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/praxis-proxy/policy/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/praxis-proxy/policy/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/praxis-proxy/policy/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/praxis-proxy/policy/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/praxis-proxy/policy/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/praxis-proxy/policy/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/praxis-proxy/policy/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/praxis-proxy/policy/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/praxis-proxy/policy/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/praxis-proxy/policy/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/praxis-proxy/policy/releases/tag/v0.1.0
