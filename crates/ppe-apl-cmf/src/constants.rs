// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// String constants used across praxis-policy-apl-cmf — capability names praxis-policy-core
// recognizes for `filter_extensions`, plus the bag-attribute
// prefixes APL extractors write under. Centralizing both makes the
// capability → bag namespace mapping in `capability_namespaces` a
// straight reference rather than a soup of inline strings, and
// gives operators / docs / tools one canonical place to read them
// from.
//
// # Source-of-truth invariants
//
// * Every `CAP_*` name is a capability praxis-policy-core recognises, which
//   `every_capability_name_is_one_core_recognises` holds by deserializing each
//   through core's own serde impl. core is authoritative: a rename there fails
//   that test rather than drifting. There is deliberately no constant for a
//   slot core leaves `Unrestricted`, because no capability gates one and
//   naming it would offer a config validator a name that grants nothing.
// * A `BAG_*` prefix exists where a key is composed with a variable, as
//   `format!("{BAG_ROLE_PREFIX}{role}")`. A key that is a fixed string is
//   written as a literal in its extractor, deliberately: a prefix constant
//   would guard only the first segment of `mcp.tool.name`, which nobody
//   mistypes, while costing an allocation and a layer of indirection.
//   Drift between a written key and the declared vocabulary is caught by
//   `tests/key_catalog/`, which asserts the emitted key set against the
//   catalog, the capability gating and the documented tables.

/// Capability permitting a plugin to read subject identity.
pub const CAP_READ_SUBJECT: &str = "read_subject";
/// Capability permitting a plugin to read role membership.
pub const CAP_READ_ROLES: &str = "read_roles";
/// Capability permitting a plugin to read permissions.
pub const CAP_READ_PERMISSIONS: &str = "read_permissions";
/// Capability permitting a plugin to read team membership.
pub const CAP_READ_TEAMS: &str = "read_teams";
/// Capability permitting a plugin to read raw token claims.
pub const CAP_READ_CLAIMS: &str = "read_claims";

/// Capability permitting a plugin to read session security labels.
pub const CAP_READ_LABELS: &str = "read_labels";
/// Capability permitting a plugin to read the OAuth client.
pub const CAP_READ_CLIENT: &str = "read_client";
/// Capability permitting a plugin to read workload identity.
pub const CAP_READ_WORKLOAD: &str = "read_workload";

/// Capability permitting a plugin to read the raw inbound token.
pub const CAP_READ_INBOUND_CREDENTIALS: &str = "read_inbound_credentials";
/// Capability permitting a plugin to read minted delegated tokens.
pub const CAP_READ_DELEGATED_TOKENS: &str = "read_delegated_tokens";

/// Capability permitting a plugin to read the delegation chain.
pub const CAP_READ_DELEGATION: &str = "read_delegation";
/// Capability permitting a plugin to read agent session and lineage.
pub const CAP_READ_AGENT: &str = "read_agent";
/// Capability permitting a plugin to read HTTP headers.
pub const CAP_READ_HEADERS: &str = "read_headers";
/// Capability permitting a plugin to read the raw HTTP query.
pub const CAP_READ_QUERY: &str = "read_query";
/// Capability permitting a plugin to read the host-parsed LLM request document.
pub const CAP_READ_LLM_REQUEST: &str = "read_llm_request";
/// Capability permitting a plugin to read externally acquired metadata.
pub const CAP_READ_METADATA: &str = "read_metadata";

/// Capability permitting a plugin to append to session security labels.
pub const CAP_APPEND_LABELS: &str = "append_labels";
/// Capability permitting a plugin to append to the delegation chain.
pub const CAP_APPEND_DELEGATION: &str = "append_delegation";
/// Capability permitting a plugin to write HTTP headers.
pub const CAP_WRITE_HEADERS: &str = "write_headers";

// Bag-attribute prefixes (and exact-match keys) — must match what
// the praxis-policy-apl-cmf extractor modules write.
//
// Prefixes ending in `.` match any key starting with them
// (e.g. `BAG_ROLE_PREFIX` matches atomic aliases `role.hr`, `role.admin`).
// Prefixes WITHOUT a trailing `.` match the exact bag key
// (e.g. `BAG_AUTHENTICATED` matches only `authenticated`).
/// Bag key `subject.id`.
pub const BAG_SUBJECT_ID: &str = "subject.id";
/// Bag key `session.source`: the resolved session's tier, or `none`.
pub const BAG_SESSION_SOURCE: &str = "session.source";
/// Bag key `subject.type`.
pub const BAG_SUBJECT_TYPE: &str = "subject.type";
/// Bag key `subject.key_binding`: how possession of the bound key was proved.
pub const BAG_SUBJECT_KEY_BINDING: &str = "subject.key_binding";
/// Bag key `subject.key_binding_thumbprint`: [RFC 7638] thumbprint of that key.
///
/// [RFC 7638]: https://datatracker.ietf.org/doc/html/rfc7638
pub const BAG_SUBJECT_KEY_BINDING_THUMBPRINT: &str = "subject.key_binding_thumbprint";
/// Bag key `subject.teams`.
pub const BAG_SUBJECT_TEAMS: &str = "subject.teams";
/// Bag key `subject.roles` — the full role set, with undotted members mirrored
/// as flattened `role.<name>` keys, for `in`/`contains` membership tests (e.g.
/// OPA `"hr" in input.subject.roles`).
pub const BAG_SUBJECT_ROLES: &str = "subject.roles";
/// Bag key `subject.permissions` — the full permission set, with undotted
/// members mirrored as flattened `perm.<name>` keys.
pub const BAG_SUBJECT_PERMISSIONS: &str = "subject.permissions";
/// Bag key `authenticated`.
pub const BAG_AUTHENTICATED: &str = "authenticated";
/// Key prefix for atomic role aliases, as in `role.<name>`.
pub const BAG_ROLE_PREFIX: &str = "role.";
/// Key prefix for atomic permission aliases, as in `perm.<name>`.
pub const BAG_PERM_PREFIX: &str = "perm.";
/// Key prefix for atomic team aliases, as in `team.<name>`.
pub const BAG_TEAM_PREFIX: &str = "team.";
/// Key prefix for claim, as in `claim.<name>`.
pub const BAG_CLAIM_PREFIX: &str = "claim.";

// Payload (args / result).
//
// These are the dotted-prefix forms used when praxis-policy-apl-cmf::payload flattens
// the request's args object and the upstream's result object into the
// bag. APL predicates / Cedar `${args.X}` substitutions / OPA `input.X`
// paths all resolve through these.
/// Key prefix for args, as in `args.<name>`.
pub const BAG_ARGS_PREFIX: &str = "args.";
/// Key prefix for result, as in `result.<name>`.
pub const BAG_RESULT_PREFIX: &str = "result.";

/// Key prefix for the OAuth client, as in `client.<name>`.
pub const BAG_CLIENT_PREFIX: &str = "client.";
/// Bag key `client.roles` — the client's full role set, mirroring the
/// flattened atomic `client.role.<name>` keys as one `StringSet`. Symmetric
/// with [`BAG_SUBJECT_ROLES`] so the same membership idiom works on
/// either principal.
pub const BAG_CLIENT_ROLES: &str = "client.roles";
/// Bag key `client.permissions` — the client's full permission set,
/// mirroring the flattened atomic `client.perm.<name>` keys as one `StringSet`.
pub const BAG_CLIENT_PERMISSIONS: &str = "client.permissions";
/// Key prefix for caller workload, as in `caller_workload.<name>`.
pub const BAG_CALLER_WORKLOAD_PREFIX: &str = "caller_workload.";
/// Key prefix for this host's workload, as in `this_workload.<name>`.
pub const BAG_THIS_WORKLOAD_PREFIX: &str = "this_workload.";
/// Bag key `security.labels`.
pub const BAG_SECURITY_LABELS: &str = "security.labels";

/// Key prefix for the delegation chain, as in `delegation.<name>`.
pub const BAG_DELEGATION_PREFIX: &str = "delegation.";
/// Bag key `delegated`.
pub const BAG_DELEGATED: &str = "delegated";

/// Key prefix for agent session and lineage, as in `agent.<name>`.
pub const BAG_AGENT_PREFIX: &str = "agent.";
/// Key prefix for acquired metadata, as in `metadata.<instance>.<name>`.
pub const BAG_METADATA_PREFIX: &str = "metadata.";
/// Key prefix for http request headers, as in `http.request_headers.<name>`.
pub const BAG_HTTP_REQUEST_HEADERS_PREFIX: &str = "http.request_headers.";
/// Key prefix for http response headers, as in `http.response_headers.<name>`.
pub const BAG_HTTP_RESPONSE_HEADERS_PREFIX: &str = "http.response_headers.";
// HTTP request line — exact keys. The query requires `read_query`;
// the other fields ride the same `read_headers` capability as headers.
/// Bag key `http.method`.
pub const BAG_HTTP_METHOD: &str = "http.method";
/// Bag key `http.path`.
pub const BAG_HTTP_PATH: &str = "http.path";
/// Bag key `http.query`, the request query string without the leading `?`.
pub const BAG_HTTP_QUERY: &str = "http.query";
/// Bag key `http.host`.
pub const BAG_HTTP_HOST: &str = "http.host";
/// Bag key `http.scheme`.
pub const BAG_HTTP_SCHEME: &str = "http.scheme";
/// Bag key `http.client_address`, the host-supplied trusted client address.
pub const BAG_HTTP_CLIENT_ADDRESS: &str = "http.client_address";
/// Bag key `http.status`, the response status, set on the response half only.
pub const BAG_HTTP_STATUS: &str = "http.status";
/// Key prefix for the parsed `Authorization` request header, as in
/// `http.authorization.scheme`.
pub const BAG_HTTP_AUTHORIZATION_PREFIX: &str = "http.authorization.";
/// Bag key `http.authorization.scheme`, the auth scheme lowercased.
pub const BAG_HTTP_AUTHORIZATION_SCHEME: &str = "http.authorization.scheme";
/// Bag key `http.authorization.credentials`, what follows the scheme.
pub const BAG_HTTP_AUTHORIZATION_CREDENTIALS: &str = "http.authorization.credentials";
// Normalized request keys require `read_llm_request`. The raw body is a
// separate structured PDP value at `llm.request`, never an attribute-bag key.
/// Bag key `llm.input.offered_tools`.
pub const BAG_LLM_OFFERED_TOOLS: &str = "llm.input.offered_tools";
/// Bag key `llm.input.stop_sequences`.
pub const BAG_LLM_STOP_SEQUENCES: &str = "llm.input.stop_sequences";
/// Bag key `llm.input.tool_choice`.
pub const BAG_LLM_TOOL_CHOICE: &str = "llm.input.tool_choice";
/// Bag key `llm.input.forced_tool`.
pub const BAG_LLM_FORCED_TOOL: &str = "llm.input.forced_tool";
/// Bag key `llm.input.max_tokens` (the effective normalized cap).
pub const BAG_LLM_MAX_TOKENS: &str = "llm.input.max_tokens";
/// Bag key `llm.input.candidate_count`.
pub const BAG_LLM_CANDIDATE_COUNT: &str = "llm.input.candidate_count";
/// Bag key `llm.input.temperature`.
pub const BAG_LLM_TEMPERATURE: &str = "llm.input.temperature";
/// Bag key `llm.input.top_p`.
pub const BAG_LLM_TOP_P: &str = "llm.input.top_p";
/// Bag key `llm.input.stream`.
pub const BAG_LLM_STREAM: &str = "llm.input.stream";
/// Bag key `llm.model.id`.
pub const BAG_LLM_MODEL_ID: &str = "llm.model.id";
/// Bag key `llm.input.instructions_digest`.
pub const BAG_LLM_INSTRUCTIONS_DIGEST: &str = "llm.input.instructions_digest";
// Violation `details` keys carrying a transpiled `denyWith` (custom HTTP
// denial response). Shared between the producer (praxis-policy-apl-runtime route handler)
// and any consumer (host renderer / tests) so the stringly-typed contract
// stays coupled to one definition. These name a violation's `details` map, not
// the attribute bag, which is why `DETAIL_HTTP_STATUS` and `BAG_HTTP_STATUS`
// can share a spelling without colliding.
/// Violation `details` key `http.status`.
pub const DETAIL_HTTP_STATUS: &str = "http.status";
/// Violation `details` key `http.body`.
pub const DETAIL_HTTP_BODY: &str = "http.body";
/// Violation `details` key `http.headers`.
pub const DETAIL_HTTP_HEADERS: &str = "http.headers";
/// Key prefix for host-supplied custom values, as in `custom.<name>`.
pub const BAG_CUSTOM_PREFIX: &str = "custom.";
