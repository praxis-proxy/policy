// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Mutability tiers and capability definitions.
//
// Each extension slot has a mutability tier that controls how plugins
// can interact with it. Capabilities gate per-plugin access.

use serde::{Deserialize, Serialize};

/// Mutability tier for an extension slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutabilityTier {
    /// Cannot be modified after creation.
    Immutable,
    /// Can only grow (add-only sets, append-only chains).
    Monotonic,
    /// Can be freely modified by plugins with write capability.
    Mutable,
}

/// Declared permission that controls extension access.
///
/// # Why no `Write*` for identity slots
///
/// The `IdentityResolve` and `TokenDelegate` hook families return result
/// payloads that the framework consumes to mutate `Extensions`. Plugins
/// never write to `security.subject` / `security.client` /
/// `security.*_workload` / `raw_credentials.*` directly — those slots
/// are owned by the framework on behalf of return-based handlers. The
/// matching write capabilities are therefore absent from this enum
/// until a use case appears for plugin-driven mutation of these slots
/// outside the resolve/delegate hooks.
///
/// # Why no secret read here
///
/// A plugin reads a declared secret under `read_secret:<name>`, one grant per
/// value, through [`InitExtensions::resolve_secret`]. That grant names a value,
/// so it is not a variant of this fieldless enum, and there is deliberately no
/// variant granting every secret at once.
///
/// [`InitExtensions::resolve_secret`]: crate::host::InitExtensions::resolve_secret
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Read the authenticated subject identity (`security.subject`).
    /// Unlocks the slot but not its sub-fields — roles / teams /
    /// claims / permissions each have their own cap below.
    ReadSubject,
    /// Read subject roles (`security.subject.roles`).
    ReadRoles,
    /// Read subject team memberships (`security.subject.teams`).
    ReadTeams,
    /// Read subject claims (`security.subject.claims`).
    ReadClaims,
    /// Read subject permissions (`security.subject.permissions`).
    ReadPermissions,

    /// Read the OAuth client / gateway-access identity
    /// (`security.client`). Distinct from the user identity
    /// (`subject`) — a single user can connect through different
    /// clients (first-party browser, third-party agent) and policies
    /// sometimes want to gate on the client.
    ReadClient,

    /// Read either workload-identity slot — both
    /// `security.caller_workload` (the inbound attested peer) and
    /// `security.this_workload` (our own outbound identity). One
    /// capability covers both: a plugin either has access to
    /// attested-workload identity or it doesn't. Distinct from
    /// `read_agent` which governs session / conversation context,
    /// **NOT** identity.
    ReadWorkload,

    /// Read the agent execution context (`AgentExtension`).
    /// **NOT a credential** — this carries session / conversation /
    /// lineage state, not identity. Identity reads use
    /// `read_subject` / `read_client` / `read_workload`.
    ReadAgent,

    /// Read the LLM request: the host-parsed body (`Extensions.llm_request`)
    /// and the host's normalized reading of it (`Extensions.llm_request`).
    /// Both carry prompt text. The body is never flattened into the attribute
    /// bag; the typed parts flatten only tool names, sampling parameters, and a
    /// digest of the system prompt.
    ReadLlmRequest,

    /// Read immutable externally acquired policy facts
    /// (`Extensions.metadata`).
    ReadMetadata,

    /// Read HTTP headers.
    ReadHeaders,
    /// Read the raw HTTP query, which may contain credentials.
    ReadQuery,
    /// Write (modify) HTTP headers.
    WriteHeaders,

    /// Read security labels.
    ReadLabels,
    /// Append security labels (monotonic add-only).
    AppendLabels,

    /// Read the delegation chain.
    ReadDelegation,
    /// Append to the delegation chain (monotonic).
    AppendDelegation,

    /// Read raw inbound tokens
    /// (`raw_credentials.inbound_tokens`) — the bearer-token
    /// strings captured at the wire layer before validation.
    /// Narrowly scoped: only `IdentityResolve` handlers, forwarding
    /// plugins, and a small set of audit plugins should declare it.
    ///
    /// Token fields are `#[serde(skip)]`, so this capability never
    /// yields token *bytes* over a generic serialized `Extensions` —
    /// an out-of-process plugin reading the slot sees metadata with
    /// empty token strings. It can still gate delivery of plaintext
    /// out-of-process on a host's purpose-built side channel: see
    /// `RawCredentialsExtension`'s module docs and
    /// the Python host bridge's `credential` DTO.
    ReadInboundCredentials,
    /// Read minted outbound delegated tokens
    /// (`raw_credentials.delegated_tokens`) — the credentials a
    /// `TokenDelegate` handler produced for an upstream call. Held by
    /// forwarding / proxy plugins that re-attach them on the outbound
    /// request. Same serialization and out-of-process rules as
    /// `read_inbound_credentials`; the two are independently scoped and
    /// neither unlocks the other.
    ReadDelegatedTokens,

    /// Perform outbound HTTP through the host's transport
    /// (`HostServices::http_transport`).
    ///
    /// Gates an *action*, not a slot, so it is the first capability here
    /// that authorizes reaching outside the process rather than reading
    /// or writing request state. Held by the plugins that must talk to
    /// an `IdP`: a JWKS fetch, a token exchange, a CIBA backchannel.
    ///
    /// Withholding it does not merely hide data — it stops the call. A
    /// plugin without it gets `ServiceError::NotPermitted` naming this
    /// capability, rather than a silent degraded path, because a plugin
    /// that quietly skipped its `IdP` call would fail open.
    ///
    /// The grant is all-or-nothing over destinations. Which hosts a
    /// plugin may reach is the embedding host's egress policy to
    /// enforce inside its `HttpTransport`; this capability only decides
    /// whether the plugin may ask at all.
    PerformHttp,
    /// Check persistent rate-limit counters through the configured host provider.
    CheckPersistentRatelimit,
}

/// Access policy for an extension slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessPolicy {
    /// All plugins can access.
    Unrestricted,
    /// Only plugins with the declared capability can access.
    CapabilityGated,
}

/// Policy for a single extension slot.
///
/// Declares the mutability tier, access policy, and required
/// capabilities for reading and writing.
#[derive(Debug, Clone)]
pub struct SlotPolicy {
    /// How the slot can be modified.
    pub tier: MutabilityTier,
    /// Whether access requires a capability.
    pub access: AccessPolicy,
    /// Capability required for reading (if capability-gated).
    pub read_cap: Option<Capability>,
    /// Capability required for writing (if capability-gated).
    pub write_cap: Option<Capability>,
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;

    #[test]
    fn test_tier_serde() {
        let tier = MutabilityTier::Monotonic;
        let json = serde_json::to_string(&tier).unwrap();
        assert_eq!(json, "\"monotonic\"");
    }

    #[test]
    fn test_capability_serde() {
        let cap = Capability::AppendLabels;
        let json = serde_json::to_string(&cap).unwrap();
        assert_eq!(json, "\"append_labels\"");
    }

    #[test]
    fn test_read_llm_request_serde() {
        let json = serde_json::to_string(&Capability::ReadLlmRequest).unwrap();
        assert_eq!(json, "\"read_llm_request\"");
    }

    #[test]
    fn read_metadata_serde_name_is_stable() {
        let json = serde_json::to_string(&Capability::ReadMetadata).unwrap();
        assert_eq!(json, "\"read_metadata\"");
    }

    #[test]
    fn metadata_has_no_write_capability() {
        serde_json::from_str::<Capability>("\"write_metadata\"")
            .expect_err("metadata must not gain a general write capability");
    }
}
