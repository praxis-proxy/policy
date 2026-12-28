// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Extension filtering — capability-gated visibility.
//
// Builds a Extensions from Extensions + declared capabilities.
// Secure by default: slots not explicitly included are None.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::container::Extensions;
use super::http::HttpExtension;
use super::security::{SecurityExtension, SubjectExtension};
use super::tiers::{AccessPolicy, Capability, MutabilityTier, SlotPolicy};

/// Extension slot identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SlotName {
    /// The request environment slot.
    Request,
    /// The agent session and lineage slot.
    Agent,
    /// The HTTP headers slot.
    Http,
    /// The host metadata slot.
    Meta,
    /// Externally acquired policy facts.
    Metadata,
    /// The delegation chain slot.
    Delegation,
    /// The host-supplied custom slot.
    Custom,
    /// The tool and resource metadata slot.
    Mcp,
    /// The completion metadata slot.
    Completion,
    /// The message origin slot.
    Provenance,
    /// The model identity slot.
    Llm,
    /// The parsed body and normalized parts of one LLM request.
    LlmRequest,
    /// The framework context slot.
    Framework,
    // Security sub-slots
    /// Session security labels.
    SecurityLabels,
    /// The subject identity.
    SecuritySubject,
    /// The subject's roles.
    SecuritySubjectRoles,
    /// The subject's teams.
    SecuritySubjectTeams,
    /// The subject's raw token claims.
    SecuritySubjectClaims,
    /// The subject's permissions.
    SecuritySubjectPermissions,
    /// The OAuth client identity.
    SecurityClient,
    /// The attested identity of the calling workload.
    SecurityCallerWorkload,
    /// This gateway's own attested identity.
    SecurityThisWorkload,
    /// Per-object security profiles.
    SecurityObjects,
    /// Data handling policy.
    SecurityData,
    // Raw credentials sub-slots (Layer 3 — capability-gated). Token
    // fields are `#[serde(skip)]`, so a filtered view that survives to
    // an out-of-process plugin over the generic `extensions` channel
    // carries metadata with empty token strings. Plaintext reaches a
    // worker only over a host's purpose-built side channel, under the
    // conditions documented on `RawCredentialsExtension`.
    /// The raw inbound token. Capability-gated.
    RawCredentialsInbound,
    /// Minted delegated tokens. Capability-gated.
    RawCredentialsDelegated,
}

/// Get the policy for a given slot.
pub fn slot_policy(slot: SlotName) -> SlotPolicy {
    match slot {
        // Unrestricted immutable — always visible
        SlotName::Request => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::Unrestricted,
            read_cap: None,
            write_cap: None,
        },
        SlotName::Provenance => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::Unrestricted,
            read_cap: None,
            write_cap: None,
        },
        SlotName::Completion => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::Unrestricted,
            read_cap: None,
            write_cap: None,
        },
        SlotName::Llm => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::Unrestricted,
            read_cap: None,
            write_cap: None,
        },
        SlotName::Framework => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::Unrestricted,
            read_cap: None,
            write_cap: None,
        },
        SlotName::Mcp => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::Unrestricted,
            read_cap: None,
            write_cap: None,
        },
        SlotName::Meta => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::Unrestricted,
            read_cap: None,
            write_cap: None,
        },
        SlotName::Custom => SlotPolicy {
            tier: MutabilityTier::Mutable,
            access: AccessPolicy::Unrestricted,
            read_cap: None,
            write_cap: None,
        },
        // Capability-gated
        SlotName::Agent => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadAgent),
            write_cap: None,
        },
        SlotName::LlmRequest => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadLlmRequest),
            write_cap: None,
        },
        SlotName::Metadata => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadMetadata),
            write_cap: None,
        },
        SlotName::Http => SlotPolicy {
            tier: MutabilityTier::Mutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadHeaders),
            write_cap: Some(Capability::WriteHeaders),
        },
        SlotName::Delegation => SlotPolicy {
            tier: MutabilityTier::Monotonic,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadDelegation),
            write_cap: Some(Capability::AppendDelegation),
        },
        // Security sub-slots
        SlotName::SecurityLabels => SlotPolicy {
            tier: MutabilityTier::Monotonic,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadLabels),
            write_cap: Some(Capability::AppendLabels),
        },
        SlotName::SecuritySubject => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadSubject),
            write_cap: None,
        },
        SlotName::SecuritySubjectRoles => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadRoles),
            write_cap: None,
        },
        SlotName::SecuritySubjectTeams => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadTeams),
            write_cap: None,
        },
        SlotName::SecuritySubjectClaims => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadClaims),
            write_cap: None,
        },
        SlotName::SecuritySubjectPermissions => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadPermissions),
            write_cap: None,
        },
        SlotName::SecurityObjects => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::Unrestricted,
            read_cap: None,
            write_cap: None,
        },
        SlotName::SecurityData => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::Unrestricted,
            read_cap: None,
            write_cap: None,
        },
        // Identity slots populated by IdentityResolve handlers. Read
        // gated; write is None because the framework — not plugins —
        // mutates these slots in response to handler-returned
        // `IdentityResult` payloads (see `Capability` docstring).
        SlotName::SecurityClient => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadClient),
            write_cap: None,
        },
        SlotName::SecurityCallerWorkload => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadWorkload),
            write_cap: None,
        },
        SlotName::SecurityThisWorkload => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadWorkload),
            write_cap: None,
        },
        // Layer-3 raw credentials. Granular gating so a forwarding
        // plugin that only needs delegated tokens never sees inbound
        // bearer material, and an identity-resolver that only needs
        // inbound tokens never sees the cached delegated set.
        SlotName::RawCredentialsInbound => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadInboundCredentials),
            write_cap: None,
        },
        SlotName::RawCredentialsDelegated => SlotPolicy {
            tier: MutabilityTier::Immutable,
            access: AccessPolicy::CapabilityGated,
            read_cap: Some(Capability::ReadDelegatedTokens),
            write_cap: None,
        },
    }
}

/// Check if a set of capabilities grants read access to a slot.
fn has_read_access(policy: &SlotPolicy, capabilities: &HashSet<String>) -> bool {
    if policy.access == AccessPolicy::Unrestricted {
        return true;
    }
    if let Some(read_cap) = &policy.read_cap {
        let cap_str = serde_json::to_string(read_cap)
            .unwrap_or_default()
            .trim_matches('"')
            .to_owned();
        if capabilities.contains(&cap_str) {
            return true;
        }
    }
    // Check if any subject sub-field cap implies read_subject
    if policy.read_cap == Some(Capability::ReadSubject) {
        return has_any_subject_capability(capabilities);
    }
    // A header write needs the headers to rewrite, so write_headers implies
    // read_headers.
    if policy.read_cap == Some(Capability::ReadHeaders) {
        return capabilities.contains(&cap_str(Capability::WriteHeaders));
    }
    false
}

/// Check if capabilities include any subject-related capability.
fn has_any_subject_capability(capabilities: &HashSet<String>) -> bool {
    let subject_caps = [
        Capability::ReadSubject,
        Capability::ReadRoles,
        Capability::ReadTeams,
        Capability::ReadClaims,
        Capability::ReadPermissions,
    ];
    for cap in &subject_caps {
        let cap_str = serde_json::to_string(cap)
            .unwrap_or_default()
            .trim_matches('"')
            .to_owned();
        if capabilities.contains(&cap_str) {
            return true;
        }
    }
    false
}

/// Helper: convert Capability to its string representation.
fn cap_str(cap: Capability) -> String {
    serde_json::to_string(&cap)
        .unwrap_or_default()
        .trim_matches('"')
        .to_owned()
}

/// Build a Extensions containing only slots the plugin can access.
///
/// Starts from an empty Extensions and clones in only the
/// slots the plugin has read access to. Slots not explicitly included
/// are `None`. Secure by default — if a new slot is added to
/// Extensions but not registered here, it remains hidden.
///
/// For the security extension, filtering is granular: unrestricted
/// sub-fields (objects, data, classification) are always included,
/// while labels and subject sub-fields are gated by capabilities.
pub fn filter_extensions(extensions: &Extensions, capabilities: &HashSet<String>) -> Extensions {
    // Build the unrestricted-immutable fields up front; capability-gated
    // slots stay default and are filled in below.
    let mut filtered = Extensions {
        request: extensions.request.clone(),
        provenance: extensions.provenance.clone(),
        completion: extensions.completion.clone(),
        llm: extensions.llm.clone(),
        framework: extensions.framework.clone(),
        mcp: extensions.mcp.clone(),
        meta: extensions.meta.clone(),
        custom: extensions.custom.clone(),
        http_transport: extensions.http_transport.detached(),
        check_persistent_ratelimit: capabilities
            .contains(&cap_str(Capability::CheckPersistentRatelimit)),
        // Pass through like `custom` (ungated in v1): the APL engine
        // writes this output slot, and passing it through keeps a later
        // plugin's `merge_owned` from clobbering it back to `None`.
        // Capability-gating the write is future work.
        candidate_constraint: extensions.candidate_constraint.clone(),
        // Visible for the same reason: a hidden slot would come back empty
        // and read as a removal.
        credential_constraint: extensions.credential_constraint.clone(),
        ..Default::default()
    };

    // Capability-gated: the host's HTTP transport.
    //
    // Not a slot — it gates an action, so it has no `SlotPolicy` and no
    // read/write split. A plugin either may reach outside the process or
    // may not.
    //
    // The withheld case is carried rather than dropped: a plugin denied
    // the transport gets `ServiceError::NotPermitted` naming
    // `perform_http`, instead of the "no host installed one" message
    // that would send an operator to the wrong place. That distinction
    // is the whole reason this is a `ServiceSlot` and not an `Option`.
    if extensions.http_transport.is_available() {
        filtered.http_transport = if capabilities.contains(&cap_str(Capability::PerformHttp)) {
            extensions.http_transport.rebuilt()
        } else {
            extensions.http_transport.withheld_rebuilt()
        };
    }

    // Capability-gated: delegation
    if extensions.delegation.is_some() {
        let policy = slot_policy(SlotName::Delegation);
        if has_read_access(&policy, capabilities) {
            filtered.delegation = extensions.delegation.clone();
        }
    }

    // Capability-gated: agent
    if extensions.agent.is_some() {
        let policy = slot_policy(SlotName::Agent);
        if has_read_access(&policy, capabilities) {
            filtered.agent = extensions.agent.clone();
        }
    }

    // Capability-gated: one carrier holds both readings of the request.
    if extensions.llm_request.is_some() {
        let policy = slot_policy(SlotName::LlmRequest);
        if has_read_access(&policy, capabilities) {
            filtered.llm_request = extensions.llm_request.clone();
        }
    }

    // Capability-gated: externally acquired metadata
    if extensions.metadata.is_some() {
        let policy = slot_policy(SlotName::Metadata);
        if has_read_access(&policy, capabilities) {
            filtered.metadata = extensions.metadata.clone();
        }
    }

    // Capability-gated: HTTP headers and the raw query have independent grants.
    if let Some(http) = &extensions.http {
        let policy = slot_policy(SlotName::Http);
        let read_headers = has_read_access(&policy, capabilities);
        let read_query = capabilities.contains(&cap_str(Capability::ReadQuery));
        if read_headers
            && http.secret_headers.markers.is_empty()
            && (read_query || http.query.is_none())
        {
            filtered.http = Some(Arc::clone(http));
        } else if read_headers {
            filtered.http = Some(Arc::new(HttpExtension {
                request_headers: http.redacted_request_headers().into_owned(),
                client_address: http.client_address.clone(),
                secret_headers: http.secret_headers.clone(),
                response_headers: http.response_headers.clone(),
                status: http.status,
                method: http.method.clone(),
                path: http.path.clone(),
                query: read_query.then(|| http.query.clone()).flatten(),
                host: http.host.clone(),
                scheme: http.scheme.clone(),
            }));
        } else if read_query {
            filtered.http = Some(Arc::new(HttpExtension {
                query: http.query.clone(),
                ..Default::default()
            }));
        }
    }

    // Security — granular sub-field filtering
    if let Some(ref security) = extensions.security {
        filtered.security = Some(Arc::new(build_filtered_security(security, capabilities)));
    }

    // Raw credentials — granular sub-map filtering. The slot itself
    // appears in the filtered view iff at least one of the two
    // sub-caps is held; otherwise the whole slot is `None` so the
    // plugin can't even observe that credentials exist. When the
    // slot does appear, only the maps whose caps the plugin holds
    // are populated; the others are empty.
    if let Some(ref raw) = extensions.raw_credentials {
        let inbound_policy = slot_policy(SlotName::RawCredentialsInbound);
        let delegated_policy = slot_policy(SlotName::RawCredentialsDelegated);
        let allow_inbound = has_read_access(&inbound_policy, capabilities);
        let allow_delegated = has_read_access(&delegated_policy, capabilities);
        if allow_inbound || allow_delegated {
            filtered.raw_credentials = Some(Arc::new(build_filtered_raw_credentials(
                raw,
                allow_inbound,
                allow_delegated,
            )));
        }
    }

    filtered
}

/// Build a filtered `RawCredentialsExtension` containing only the
/// sub-maps the plugin can read. `inbound_tokens` and
/// `delegated_tokens` are gated independently — a forwarding plugin
/// that only needs to re-attach minted tokens holds
/// `read_delegated_tokens` and never sees inbound bearer material;
/// an identity-resolver holds `read_inbound_credentials` and never
/// sees the cached outbound set.
///
/// Token *contents* are also stripped at the serde layer
/// (`RawInboundToken.token` / `RawDelegatedToken.token` are
/// `#[serde(skip)]`), so even a serialized snapshot of the filtered
/// extension produces no bearer material. The capability gate is
/// belt-and-suspenders.
fn build_filtered_raw_credentials(
    raw: &super::raw_credentials::RawCredentialsExtension,
    allow_inbound: bool,
    allow_delegated: bool,
) -> super::raw_credentials::RawCredentialsExtension {
    super::raw_credentials::RawCredentialsExtension {
        inbound_tokens: if allow_inbound {
            raw.inbound_tokens.clone()
        } else {
            Default::default()
        },
        delegated_tokens: if allow_delegated {
            raw.delegated_tokens.clone()
        } else {
            Default::default()
        },
        // Carries no credential, so every reader of the slot keeps it.
        delegation_unmet: raw.delegation_unmet,
    }
}

/// Build a filtered `SecurityExtension` containing only accessible fields.
///
/// Unrestricted sub-fields (objects, data, classification) are always
/// included. Labels and subject sub-fields are gated by capabilities.
fn build_filtered_security(
    security: &SecurityExtension,
    capabilities: &HashSet<String>,
) -> SecurityExtension {
    let mut filtered = SecurityExtension {
        // Unrestricted — always included
        objects: security.objects.clone(),
        data: security.data.clone(),
        classification: security.classification.clone(),
        // `auth_method` is metadata about how the request authenticated
        // — useful for audit/branching, never carries credential bytes
        // — so it's kept unrestricted.
        auth_method: security.auth_method.clone(),
        // Default empty / None for capability-gated fields below.
        labels: super::MonotonicSet::new(),
        subject: None,
        client: None,
        caller_workload: None,
        this_workload: None,
        session: None,
    };

    // Labels — capability-gated
    let labels_policy = slot_policy(SlotName::SecurityLabels);
    let read_labels = has_read_access(&labels_policy, capabilities);
    if read_labels {
        filtered.labels = security.labels.clone();
    }

    // The resolved session is audit metadata: an opaque id and its tier,
    // never the store key. Like the subject's key binding it needs no read
    // capability of its own. It travels with subject access, since it names
    // the subject's session, or with labels access, since it is the session
    // those labels accumulate in.
    if read_labels || has_any_subject_capability(capabilities) {
        filtered.session = security.session.clone();
    }

    // Subject — granular capability-gated. The slot appears iff any
    // subject sub-cap is held; individual sub-fields then check
    // their own caps in `build_filtered_subject`.
    if let Some(ref subject) = security.subject
        && has_any_subject_capability(capabilities)
    {
        filtered.subject = Some(build_filtered_subject(subject, capabilities));
    }

    // Client (OAuth application identity) — gated under `read_client`.
    // Note: no granular sub-field gating for client at v0 — operators
    // hold `read_client` to see the slot or nothing. Granular caps
    // can land later if a real use case wants to expose, say,
    // `client.authorized_scopes` without `client.claims`.
    if let Some(ref client) = security.client {
        let client_policy = slot_policy(SlotName::SecurityClient);
        if has_read_access(&client_policy, capabilities) {
            filtered.client = Some(client.clone());
        }
    }

    // Inbound caller's attested workload identity — gated under
    // `read_workload`. Same single cap controls both workload slots.
    if let Some(ref cw) = security.caller_workload {
        let policy = slot_policy(SlotName::SecurityCallerWorkload);
        if has_read_access(&policy, capabilities) {
            filtered.caller_workload = Some(cw.clone());
        }
    }

    // Our own outbound workload identity — also gated under
    // `read_workload`. Plugins not declaring it never
    // see our gateway's SPIFFE-SVID.
    if let Some(ref tw) = security.this_workload {
        let policy = slot_policy(SlotName::SecurityThisWorkload);
        if has_read_access(&policy, capabilities) {
            filtered.this_workload = Some(tw.clone());
        }
    }

    filtered
}

/// Build a filtered `SubjectExtension` containing only accessible fields.
///
/// Always includes id, type, key binding and session id (base subject
/// access). Individual sub-fields are only populated if the plugin holds the
/// capability.
fn build_filtered_subject(
    subject: &SubjectExtension,
    capabilities: &HashSet<String>,
) -> SubjectExtension {
    SubjectExtension {
        // Always included with any subject access. The key binding says how
        // this identity was authenticated and the session id which login it
        // authenticated in, so both travel with the identity rather than
        // behind a sub-capability.
        id: subject.id.clone(),
        subject_type: subject.subject_type,
        key_binding: subject.key_binding.clone(),
        session_id: subject.session_id.clone(),
        // Capability-gated sub-fields
        roles: if capabilities.contains(&cap_str(Capability::ReadRoles)) {
            subject.roles.clone()
        } else {
            HashSet::new()
        },
        permissions: if capabilities.contains(&cap_str(Capability::ReadPermissions)) {
            subject.permissions.clone()
        } else {
            HashSet::new()
        },
        teams: if capabilities.contains(&cap_str(Capability::ReadTeams)) {
            subject.teams.clone()
        } else {
            HashSet::new()
        },
        claims: if capabilities.contains(&cap_str(Capability::ReadClaims)) {
            subject.claims.clone()
        } else {
            HashMap::new()
        },
    }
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
    use std::any::Any;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Mutex;

    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    use super::*;
    use crate::context::PluginContext;
    use crate::error::PluginError;
    use crate::executor::{ErasedResultFields, Executor};
    use crate::extensions::llm::{LlmInstruction, LlmInstructionRole, LlmRequest, LlmRequestParts};
    use crate::extensions::meta::MetaExtension;
    use crate::extensions::{
        AcquiredFacts, Credential, DataPolicy, DelegationMode, KeyBinding,
        MetadataCacheDisposition, ObjectSecurityProfile, RawCredentialsExtension, RawInboundToken,
        ResolvedSession, SessionSource, TokenKind, TokenRole,
    };
    use crate::hooks::payload::PluginPayload;
    use crate::http_hook::HttpPayload;
    use crate::plugin::{Plugin, PluginConfig, PluginMode};
    use crate::registry::{AnyHookHandler, HookEntry, PluginRef};

    // ---- host services: the outbound-HTTP gate -------------------------
    //
    // `perform_http` gates an action, not a slot, so it has no
    // `SlotPolicy` and is filtered by hand. These pin the three states a
    // plugin can observe, and in particular that "withheld" survives
    // filtering as its own thing — collapsing it into "absent" would
    // tell an operator the host forgot to wire a transport when in fact
    // their own config withheld it.

    use crate::host::{HostServices as _, HttpRequestError, HttpTransportSlot, ServiceError};
    use crate::http::{HttpRequest, HttpResponse, HttpTransport, HttpTransportError};
    use async_trait::async_trait;

    #[derive(Debug)]
    struct StubTransport;

    #[async_trait]
    impl HttpTransport for StubTransport {
        async fn execute(&self, _req: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
            Ok(HttpResponse::new(200, bytes::Bytes::new()))
        }
    }

    /// Ask for the transport the only way a plugin can: by using it.
    async fn reachable(ext: &Extensions) -> Result<(), HttpRequestError> {
        ext.http_request(
            crate::http::HttpRequest::get("https://example.test/probe"),
            crate::http_retry::RetryPolicy::none(),
        )
        .await
        .map(|_| ())
    }

    fn extensions_with_transport() -> Extensions {
        Extensions {
            http_transport: HttpTransportSlot::installed(Arc::new(StubTransport)),
            ..Default::default()
        }
    }

    #[test]
    fn persistent_ratelimit_grant_is_scoped_to_the_filtered_view() {
        let caps = ["check_persistent_ratelimit".to_owned()].into();
        let granted = filter_extensions(&Extensions::default(), &caps);
        assert!(granted.check_persistent_ratelimit);
        assert!(!granted.clone().check_persistent_ratelimit);
        assert!(!filter_extensions(&granted, &HashSet::new()).check_persistent_ratelimit);
    }

    #[tokio::test]
    async fn perform_http_grants_the_transport() {
        let ext = extensions_with_transport();
        let caps: HashSet<String> = ["perform_http".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        assert!(
            reachable(&filtered).await.is_ok(),
            "a plugin declaring perform_http must reach the host transport"
        );
    }

    #[tokio::test]
    async fn without_perform_http_the_transport_is_withheld_not_absent() {
        // The distinction is the whole reason this is a ServiceSlot: the
        // fix for "withheld" is one line of plugin config, and the fix
        // for "absent" is in the embedding host. Reporting the wrong one
        // sends an operator to a file they cannot fix this in.
        let ext = extensions_with_transport();
        let caps: HashSet<String> = ["read_headers".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        let err = reachable(&filtered)
            .await
            .expect_err("no perform_http means no transport");
        assert!(
            matches!(
                err,
                HttpRequestError::Unavailable(ServiceError::NotPermitted { .. })
            ),
            "expected NotPermitted, got {err:?}"
        );
        assert!(err.to_string().contains("perform_http"), "{err}");
    }

    #[tokio::test]
    async fn no_installed_transport_reports_the_host_not_the_capability() {
        // Even holding the capability, a plugin cannot conjure a
        // transport the host never installed.
        let ext = Extensions::default();
        let caps: HashSet<String> = ["perform_http".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        let err = reachable(&filtered)
            .await
            .expect_err("nothing was installed");
        assert!(
            matches!(
                err,
                HttpRequestError::Unavailable(ServiceError::NotInstalled { .. })
            ),
            "expected NotInstalled, got {err:?}"
        );
    }

    #[tokio::test]
    async fn a_plugin_with_no_capabilities_gets_no_transport() {
        // Secure by default, matching how every other gated slot behaves
        // when the capability set is empty.
        let ext = extensions_with_transport();
        let filtered = filter_extensions(&ext, &HashSet::new());
        assert!(reachable(&filtered).await.is_err());
    }

    #[tokio::test]
    async fn every_holder_shares_one_transport_instance() {
        // Centralization is the whole reason this seam exists: one pool,
        // one TLS trust store, one circuit breaker for the process. That
        // holds only if the handle is a refcount bump rather than a copy
        // of the transport. Swap `Arc` for anything that duplicates and
        // every plugin quietly gets its own pool.
        let transport: Arc<dyn HttpTransport> = Arc::new(StubTransport);
        let ext = Extensions {
            http_transport: HttpTransportSlot::installed(Arc::clone(&transport)),
            ..Default::default()
        };
        let caps: HashSet<String> = ["perform_http".to_owned()].into();

        // The real chain: the engine seeds the request and the executor
        // filters per plugin.
        let a = filter_extensions(&ext, &caps);
        let b = filter_extensions(&ext, &caps);

        for (name, view) in [("plugin a", &a), ("plugin b", &b)] {
            assert!(
                reachable(view).await.is_ok(),
                "{name} could not reach the transport"
            );
        }

        // Handles outstanding, one object: the original plus the slot on
        // `ext` plus the two filtered views.
        assert_eq!(Arc::strong_count(&transport), 4);
    }

    /// A copy of a plugin's extensions carries no host services.
    ///
    /// The slot records the verdict `filter_extensions` reached at the moment
    /// it was built, so a copy that kept it would answer with that verdict
    /// forever: a plugin could stash its extensions and keep making requests
    /// after an operator revoked `perform_http` on a reload. Every dispatch
    /// entry point re-seeds the transport through `with_host_services` before
    /// the executor runs, so nothing legitimate depends on a copy carrying it.
    #[tokio::test]
    async fn neither_the_transport_nor_a_write_token_survives_a_clone() {
        let mut ext = extensions_with_transport();
        ext.http_write_token = Some(super::super::guarded::WriteToken::new());

        let cloned = ext.clone();

        assert!(
            reachable(&cloned).await.is_err(),
            "a stashed copy must not keep reaching the transport"
        );
        assert!(
            reachable(&ext).await.is_ok(),
            "the extensions the plugin was handed still work"
        );
        assert!(
            cloned.http_write_token.is_none(),
            "a write token must not survive a clone"
        );
    }

    fn make_full_extensions() -> Extensions {
        let mut security = SecurityExtension::default();
        security.add_label("PII");
        security.classification = Some("confidential".into());
        security.subject = Some(SubjectExtension {
            id: Some("alice".into()),
            subject_type: Some(super::super::security::SubjectType::User),
            roles: ["admin".to_owned()].into(),
            permissions: ["read_all".to_owned()].into(),
            teams: ["engineering".to_owned()].into(),
            claims: [("iss".to_owned(), serde_json::json!("example.com"))].into(),
            key_binding: None,
            session_id: Some("kc-login-1".into()),
        });

        let mut http = super::super::HttpExtension::default();
        http.set_header("Authorization", "Bearer token123");

        Extensions {
            request: Some(std::sync::Arc::new(super::super::RequestExtension {
                request_id: Some("req-001".into()),
                ..Default::default()
            })),
            security: Some(Arc::new(security)),
            http: Some(std::sync::Arc::new(http)),
            agent: Some(std::sync::Arc::new(super::super::AgentExtension {
                agent_id: Some("agent-1".into()),
                ..Default::default()
            })),
            delegation: Some(std::sync::Arc::new(super::super::DelegationExtension {
                delegated: true,
                ..Default::default()
            })),
            meta: Some(std::sync::Arc::new(MetaExtension {
                entity_type: Some("tool".into()),
                entity_name: Some("get_compensation".into()),
                ..Default::default()
            })),
            custom: Some(Arc::new(
                [("key".to_owned(), serde_json::json!("value"))].into(),
            )),
            ..Default::default()
        }
    }

    #[test]
    fn test_no_capabilities_sees_unrestricted_only() {
        let ext = make_full_extensions();
        let caps = HashSet::new();
        let filtered = filter_extensions(&ext, &caps);

        // Unrestricted slots visible
        assert!(filtered.request.is_some());
        assert!(filtered.meta.is_some());
        assert!(filtered.custom.is_some());

        // Capability-gated slots hidden
        assert!(filtered.http.is_none());
        assert!(filtered.agent.is_none());
        assert!(filtered.delegation.is_none());

        // Security: objects/data/classification visible, labels/subject hidden
        let sec = filtered.security.as_ref().unwrap();
        assert!(sec.labels.is_empty());
        assert!(sec.subject.is_none());
        assert_eq!(sec.classification, Some("confidential".into()));
    }

    #[test]
    fn test_read_headers_capability() {
        let ext = make_full_extensions();
        let caps: HashSet<String> = ["read_headers".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);

        assert!(filtered.http.is_some());
        assert_eq!(
            filtered.http.unwrap().get_header("Authorization"),
            Some("Bearer token123")
        );
        // Still no agent access
        assert!(filtered.agent.is_none());
    }

    #[test]
    fn write_headers_implies_read_headers() {
        let ext = make_full_extensions();
        let caps: HashSet<String> = ["write_headers".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);

        assert_eq!(
            filtered
                .http
                .as_ref()
                .and_then(|http| http.get_header("Authorization")),
            Some("Bearer token123"),
            "a plugin allowed to rewrite headers sees the headers it rewrites"
        );
        assert!(
            filtered.agent.is_none(),
            "write_headers grants no other slot"
        );
    }

    #[test]
    fn query_credential_requires_read_query() {
        let query = "access_token=secret&service=git-upload-pack";
        let mut http = HttpExtension {
            method: Some("GET".to_owned()),
            path: Some("/repo.git/info/refs".to_owned()),
            query: Some(query.to_owned()),
            ..Default::default()
        };
        http.set_request_header("x-request-id", "123");
        let ext = Extensions {
            http: Some(Arc::new(http)),
            ..Default::default()
        };

        for caps in [
            ["read_headers"].as_slice(),
            ["read_headers", "write_headers"].as_slice(),
            ["read_headers", "read_inbound_credentials"].as_slice(),
        ] {
            let caps: HashSet<String> = caps.iter().map(|cap| (*cap).to_owned()).collect();
            let filtered = filter_extensions(&ext, &caps);
            let plugin_http = filtered.http.as_ref().expect("read_headers grants HTTP");
            assert_eq!(plugin_http.query, None, "query must be hidden for {caps:?}");
            assert_eq!(plugin_http.method.as_deref(), Some("GET"));
            assert_eq!(plugin_http.get_request_header("x-request-id"), Some("123"));
        }

        assert_eq!(
            ext.http.as_ref().and_then(|http| http.query.as_deref()),
            Some(query),
            "filtering does not change the canonical query"
        );

        let query_only: HashSet<String> = ["read_query".to_owned()].into();
        let query_view = filter_extensions(&ext, &query_only);
        let query_http = query_view
            .http
            .as_ref()
            .expect("read_query grants HTTP query");
        assert_eq!(query_http.query.as_deref(), Some(query));
        assert!(query_http.method.is_none());
        assert!(query_http.path.is_none());
        assert!(query_http.request_headers.is_empty());

        let both: HashSet<String> = ["read_headers".to_owned(), "read_query".to_owned()].into();
        let both_view = filter_extensions(&ext, &both);
        let both_http = both_view.http.as_ref().expect("both grants expose HTTP");
        assert_eq!(both_http.query.as_deref(), Some(query));
        assert_eq!(both_http.method.as_deref(), Some("GET"));
        assert_eq!(both_http.get_request_header("x-request-id"), Some("123"));
    }

    #[test]
    fn client_address_requires_read_headers() {
        let mut http = HttpExtension {
            query: Some("q=1".to_owned()),
            ..Default::default()
        };
        http.set_client_address("203.0.113.7");
        let ext = Extensions {
            http: Some(Arc::new(http)),
            ..Default::default()
        };

        let query_only: HashSet<String> = ["read_query".to_owned()].into();
        let query_view = filter_extensions(&ext, &query_only);
        let query_http = query_view.http.as_ref().expect("read_query grants HTTP");
        assert_eq!(
            query_http.client_address(),
            None,
            "read_query alone must not reveal the client address"
        );

        for caps in [
            ["read_headers"].as_slice(),
            ["read_headers", "read_query"].as_slice(),
        ] {
            let caps: HashSet<String> = caps.iter().map(|cap| (*cap).to_owned()).collect();
            let filtered = filter_extensions(&ext, &caps);
            assert_eq!(
                filtered.http.as_ref().and_then(|h| h.client_address()),
                Some("203.0.113.7"),
                "read_headers reveals the client address for {caps:?}"
            );
        }
    }

    #[test]
    fn test_read_agent_capability() {
        let ext = make_full_extensions();
        let caps: HashSet<String> = ["read_agent".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);

        assert!(filtered.agent.is_some());
        assert_eq!(filtered.agent.unwrap().agent_id, Some("agent-1".into()));
        assert!(filtered.http.is_none());
    }

    fn extensions_with_llm_request() -> Extensions {
        Extensions {
            llm_request: Some(LlmRequest::new(serde_json::json!({
                "model": "gpt-4o",
                "tools": [{"type": "function", "name": "search"}],
            }))),
            ..Default::default()
        }
    }

    #[test]
    fn test_read_llm_request_capability_shares_host_arc() {
        let ext = extensions_with_llm_request();
        let caps: HashSet<String> = ["read_llm_request".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);

        assert!(
            filtered
                .llm_request
                .as_ref()
                .unwrap()
                .ptr_eq(ext.llm_request.as_ref().unwrap())
        );
    }

    #[test]
    fn test_llm_request_hidden_without_capability() {
        let ext = extensions_with_llm_request();
        let caps: HashSet<String> = [
            "read_agent",
            "read_headers",
            "read_subject",
            "read_labels",
            "read_delegation",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let filtered = filter_extensions(&ext, &caps);
        assert!(filtered.llm_request.is_none());
        assert!(
            filter_extensions(&ext, &HashSet::new())
                .llm_request
                .is_none()
        );
    }

    fn extensions_with_llm_request_normalized_parts() -> Extensions {
        Extensions {
            llm_request: Some(LlmRequest::from_parts(LlmRequestParts {
                instructions: vec![LlmInstruction {
                    role: LlmInstructionRole::System,
                    text: "You are the HR assistant.".into(),
                }],
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    #[test]
    fn test_read_llm_request_capability_shares_typed_parts() {
        let ext = extensions_with_llm_request_normalized_parts();
        let caps: HashSet<String> = ["read_llm_request".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        assert!(
            filtered
                .llm_request
                .as_ref()
                .unwrap()
                .ptr_eq(ext.llm_request.as_ref().unwrap())
        );
    }

    /// The typed parts carry the verbatim system prompt, so a plugin without
    /// `read_llm_request` must not get them, even with every other read cap.
    #[test]
    fn test_llm_request_normalized_parts_hidden_without_capability() {
        let ext = extensions_with_llm_request_normalized_parts();
        let caps: HashSet<String> = ["read_agent", "read_headers", "read_subject", "read_labels"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(filter_extensions(&ext, &caps).llm_request.is_none());
        assert!(
            filter_extensions(&ext, &HashSet::new())
                .llm_request
                .is_none()
        );
    }

    #[test]
    fn test_read_labels_capability() {
        let ext = make_full_extensions();
        let caps: HashSet<String> = ["read_labels".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);

        let sec = filtered.security.as_ref().unwrap();
        assert!(sec.has_label("PII"));
        // No subject access — just label access
        assert!(sec.subject.is_none());
    }

    #[test]
    fn test_read_subject_sees_id_and_type_only() {
        let ext = make_full_extensions();
        let caps: HashSet<String> = ["read_subject".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);

        let sec = filtered.security.as_ref().unwrap();
        let subject = sec.subject.as_ref().unwrap();
        assert_eq!(subject.id, Some("alice".into()));
        // Sub-fields empty without specific capabilities
        assert!(subject.roles.is_empty());
        assert!(subject.permissions.is_empty());
        assert!(subject.teams.is_empty());
        assert!(subject.claims.is_empty());
    }

    #[test]
    fn the_resolved_session_travels_with_subject_or_labels_access() {
        let mut ext = make_full_extensions();
        let mut sec = (**ext.security.as_ref().unwrap()).clone();
        sec.session = Some(crate::extensions::ResolvedSession {
            audit_id: "a1".to_owned(),
            source: crate::extensions::SessionSource::Credential,
        });
        ext.security = Some(Arc::new(sec));
        let session = |caps: &[&str]| {
            let caps: HashSet<String> = caps.iter().map(|c| (*c).to_owned()).collect();
            filter_extensions(&ext, &caps)
                .security
                .as_ref()
                .and_then(|sec| sec.session.clone())
        };
        assert_eq!(session(&["read_subject"]).unwrap().audit_id, "a1");
        assert_eq!(session(&["read_roles"]).unwrap().audit_id, "a1");
        assert_eq!(session(&["read_labels"]).unwrap().audit_id, "a1");
        assert_eq!(
            session(&["read_agent"]),
            None,
            "no security access, no session"
        );
        assert_eq!(session(&[]), None);
    }

    #[test]
    fn the_session_id_travels_with_subject_access_not_behind_read_claims() {
        let ext = make_full_extensions();
        let caps: HashSet<String> = ["read_subject".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        let subject = filtered
            .security
            .as_ref()
            .and_then(|sec| sec.subject.as_ref())
            .expect("read_subject sees the subject");
        assert_eq!(
            subject.session_id.as_deref(),
            Some("kc-login-1"),
            "the session id is identity metadata, readable with subject access"
        );
        assert!(
            subject.claims.is_empty(),
            "the claims bag still needs read_claims"
        );

        let caps: HashSet<String> = ["read_labels".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        assert!(
            filtered
                .security
                .as_ref()
                .is_none_or(|sec| sec.subject.is_none()),
            "without subject access the session id is withheld with the subject"
        );
    }

    #[test]
    fn test_read_roles_implies_subject_access() {
        let ext = make_full_extensions();
        let caps: HashSet<String> = ["read_roles".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);

        let sec = filtered.security.as_ref().unwrap();
        let subject = sec.subject.as_ref().unwrap();
        // Has subject access (implied by read_roles)
        assert_eq!(subject.id, Some("alice".into()));
        // Has roles
        assert!(subject.roles.contains("admin"));
        // No other sub-fields
        assert!(subject.permissions.is_empty());
        assert!(subject.teams.is_empty());
    }

    #[test]
    fn test_full_capabilities() {
        let ext = make_full_extensions();
        let caps: HashSet<String> = [
            "read_headers",
            "read_agent",
            "read_delegation",
            "read_labels",
            "read_subject",
            "read_roles",
            "read_permissions",
            "read_teams",
            "read_claims",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let filtered = filter_extensions(&ext, &caps);

        // Everything visible
        assert!(filtered.http.is_some());
        assert!(filtered.agent.is_some());
        assert!(filtered.delegation.is_some());

        let sec = filtered.security.as_ref().unwrap();
        assert!(sec.has_label("PII"));
        let subject = sec.subject.as_ref().unwrap();
        assert!(subject.roles.contains("admin"));
        assert!(subject.permissions.contains("read_all"));
        assert!(subject.teams.contains("engineering"));
        assert!(subject.claims.contains_key("iss"));
    }

    #[test]
    fn test_read_delegation_capability() {
        let ext = make_full_extensions();
        let caps: HashSet<String> = ["read_delegation".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);

        assert!(filtered.delegation.is_some());
        assert!(filtered.delegation.unwrap().delegated);
    }

    /// Builds a `SecurityExtension` carrying all four identity principal
    /// slots — subject, client, `caller_workload`, `this_workload`.
    /// Used by the new-slot cap-gating tests.
    fn security_with_all_principals() -> SecurityExtension {
        use crate::extensions::{ClientExtension, ClientTrustLevel, WorkloadIdentity};
        SecurityExtension {
            subject: Some(SubjectExtension {
                id: Some("alice".into()),
                ..Default::default()
            }),
            client: Some(ClientExtension {
                client_id: "agent-app".into(),
                trust_level: ClientTrustLevel::FirstParty,
                authorized_scopes: vec!["read".into()],
                ..Default::default()
            }),
            caller_workload: Some(WorkloadIdentity {
                spiffe_id: Some("spiffe://corp.com/caller".into()),
                trust_domain: Some("corp.com".into()),
                ..Default::default()
            }),
            this_workload: Some(WorkloadIdentity {
                spiffe_id: Some("spiffe://corp.com/gateway".into()),
                trust_domain: Some("corp.com".into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn extensions_with_principals() -> Extensions {
        Extensions {
            security: Some(Arc::new(security_with_all_principals())),
            ..Default::default()
        }
    }

    #[test]
    fn no_caps_hides_client_workload_slots() {
        // Sanity for the new gating: with empty caps, none of the new
        // identity slots should appear post-filter. Subject also stays
        // hidden (existing behavior — left in for breadth).
        let ext = extensions_with_principals();
        let filtered = filter_extensions(&ext, &HashSet::new());
        let sec = filtered.security.as_ref().unwrap();
        assert!(sec.subject.is_none());
        assert!(
            sec.client.is_none(),
            "client must be hidden without read_client"
        );
        assert!(
            sec.caller_workload.is_none(),
            "caller_workload must be hidden without read_workload",
        );
        assert!(
            sec.this_workload.is_none(),
            "this_workload must be hidden without read_workload (changed from always-visible in slice 1)",
        );
    }

    #[test]
    fn read_client_exposes_client_only() {
        let ext = extensions_with_principals();
        let caps: HashSet<String> = ["read_client".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        let sec = filtered.security.as_ref().unwrap();
        assert!(sec.client.is_some());
        assert_eq!(sec.client.as_ref().unwrap().client_id, "agent-app");
        // Granting read_client must not leak workload slots.
        assert!(sec.caller_workload.is_none());
        assert!(sec.this_workload.is_none());
    }

    #[test]
    fn read_workload_exposes_both_workload_slots() {
        // One cap controls both inbound (`caller_workload`) and
        // outbound (`this_workload`) attested-workload slots. Asserting
        // the symmetric behavior is load-bearing for the architectural
        // decision; if we ever split them into separate caps this test
        // will catch the regression.
        let ext = extensions_with_principals();
        let caps: HashSet<String> = ["read_workload".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        let sec = filtered.security.as_ref().unwrap();
        assert!(sec.caller_workload.is_some());
        assert_eq!(
            sec.caller_workload.as_ref().unwrap().spiffe_id.as_deref(),
            Some("spiffe://corp.com/caller"),
        );
        assert!(sec.this_workload.is_some());
        assert_eq!(
            sec.this_workload.as_ref().unwrap().spiffe_id.as_deref(),
            Some("spiffe://corp.com/gateway"),
        );
        // No leak into client.
        assert!(sec.client.is_none());
    }

    fn extensions_with_raw_credentials() -> Extensions {
        use crate::extensions::raw_credentials::{DelegationKey, RawDelegatedToken};
        let mut raw = RawCredentialsExtension::default();
        raw.inbound_tokens.insert(
            TokenRole::User,
            RawInboundToken::new(
                "user-jwt-bytes",
                Credential::Header {
                    name: "X-User-Token".into(),
                },
                TokenKind::Jwt,
            ),
        );
        raw.delegated_tokens.insert(
            DelegationKey {
                subject_id: "alice".into(),
                workload_id: None,
                client_id: None,
                delegator_name: "example-oauth".into(),
                target_name: "example-delegator".into(),
                audience: "https://api.example.com".into(),
                scopes: vec!["read".into()],
                mode: DelegationMode::OnBehalfOfUser,
            },
            RawDelegatedToken::new(
                "delegated-bytes",
                "Authorization",
                "https://api.example.com",
                vec!["read".into()],
                chrono::Utc::now(),
            ),
        );
        Extensions {
            raw_credentials: Some(Arc::new(raw)),
            ..Default::default()
        }
    }

    #[test]
    fn no_raw_credential_caps_hides_slot_entirely() {
        // Belt-and-suspenders security story: without either sub-cap,
        // the plugin can't even observe that credentials exist.
        let ext = extensions_with_raw_credentials();
        let filtered = filter_extensions(&ext, &HashSet::new());
        assert!(filtered.raw_credentials.is_none());
    }

    #[test]
    fn read_inbound_credentials_exposes_inbound_only() {
        let ext = extensions_with_raw_credentials();
        let caps: HashSet<String> = ["read_inbound_credentials".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        let raw = filtered.raw_credentials.as_ref().unwrap();
        // Inbound visible.
        assert_eq!(raw.inbound_tokens.len(), 1);
        // Delegated map present but empty — a plugin holding only
        // inbound cap must never see minted outbound tokens.
        assert!(raw.delegated_tokens.is_empty());
    }

    #[test]
    fn read_delegated_tokens_exposes_delegated_only() {
        let ext = extensions_with_raw_credentials();
        let caps: HashSet<String> = ["read_delegated_tokens".to_owned()].into();
        let filtered = filter_extensions(&ext, &caps);
        let raw = filtered.raw_credentials.as_ref().unwrap();
        assert!(raw.inbound_tokens.is_empty());
        assert_eq!(raw.delegated_tokens.len(), 1);
    }

    #[test]
    fn filtered_raw_credentials_keep_delegation_unmet() {
        let mut ext = extensions_with_raw_credentials();
        let mut raw = (**ext.raw_credentials.as_ref().unwrap()).clone();
        raw.delegation_unmet = true;
        ext.raw_credentials = Some(Arc::new(raw));
        for cap in ["read_inbound_credentials", "read_delegated_tokens"] {
            let caps: HashSet<String> = [cap.to_owned()].into();
            let filtered = filter_extensions(&ext, &caps);
            assert!(filtered.raw_credentials.unwrap().delegation_unmet, "{cap}");
        }
    }

    #[test]
    fn both_raw_credential_caps_exposes_both_maps() {
        let ext = extensions_with_raw_credentials();
        let caps: HashSet<String> = [
            "read_inbound_credentials".to_owned(),
            "read_delegated_tokens".to_owned(),
        ]
        .into();
        let filtered = filter_extensions(&ext, &caps);
        let raw = filtered.raw_credentials.as_ref().unwrap();
        assert_eq!(raw.inbound_tokens.len(), 1);
        assert_eq!(raw.delegated_tokens.len(), 1);
    }

    // ---- the slot policy table --------------------------------------------
    //
    // `slot_policy` is the whole access-control table: for every extension slot
    // it declares the mutability tier, whether a capability is required, and
    // which one. The filter tests above reach it only for the slots they happen
    // to populate, so most rows were never read. A wrong row is a silent
    // confidentiality or integrity hole, so these assert the invariants the
    // table has to satisfy rather than restating each row.

    /// Every slot, so a newly added variant fails to compile here until it is
    /// listed. That is the point: a slot missing from this list is a slot whose
    /// policy nobody checked.
    const ALL_SLOTS: &[SlotName] = &[
        SlotName::Request,
        SlotName::Agent,
        SlotName::Http,
        SlotName::Meta,
        SlotName::Metadata,
        SlotName::Delegation,
        SlotName::Custom,
        SlotName::Mcp,
        SlotName::Completion,
        SlotName::Provenance,
        SlotName::Llm,
        SlotName::LlmRequest,
        SlotName::Framework,
        SlotName::SecurityLabels,
        SlotName::SecuritySubject,
        SlotName::SecuritySubjectRoles,
        SlotName::SecuritySubjectTeams,
        SlotName::SecuritySubjectClaims,
        SlotName::SecuritySubjectPermissions,
        SlotName::SecurityClient,
        SlotName::SecurityCallerWorkload,
        SlotName::SecurityThisWorkload,
        SlotName::SecurityObjects,
        SlotName::SecurityData,
        SlotName::RawCredentialsInbound,
        SlotName::RawCredentialsDelegated,
    ];

    /// A capability-gated slot with no `read_cap` would be unreachable, and an
    /// unrestricted slot carrying one would imply a gate that is not enforced.
    /// Either way the declaration contradicts itself.
    #[test]
    fn every_slot_policy_is_internally_consistent() {
        for &slot in ALL_SLOTS {
            let p = slot_policy(slot);
            match p.access {
                AccessPolicy::CapabilityGated => assert!(
                    p.read_cap.is_some(),
                    "{slot:?} is capability-gated but declares no read_cap, \
                     so nothing could ever read it"
                ),
                AccessPolicy::Unrestricted => assert!(
                    p.read_cap.is_none(),
                    "{slot:?} is unrestricted but declares read_cap {:?}, \
                     which implies a gate that is not enforced",
                    p.read_cap
                ),
            }
        }
    }

    /// An immutable slot must not advertise a write capability: holding the cap
    /// would suggest a write that the tier forbids.
    #[test]
    fn immutable_slots_declare_no_write_capability() {
        for &slot in ALL_SLOTS {
            let p = slot_policy(slot);
            if p.tier == MutabilityTier::Immutable {
                assert!(
                    p.write_cap.is_none(),
                    "{slot:?} is immutable but declares write_cap {:?}",
                    p.write_cap
                );
            }
        }
    }

    /// Every slot carrying identity or credential material must be gated. This is
    /// the confidentiality invariant: a plugin with no capabilities must not see
    /// any of it.
    #[test]
    fn identity_and_credential_slots_are_all_capability_gated() {
        let sensitive = [
            SlotName::SecuritySubject,
            SlotName::SecuritySubjectRoles,
            SlotName::SecuritySubjectTeams,
            SlotName::SecuritySubjectClaims,
            SlotName::SecuritySubjectPermissions,
            SlotName::SecurityClient,
            SlotName::SecurityCallerWorkload,
            SlotName::SecurityThisWorkload,
            SlotName::RawCredentialsInbound,
            SlotName::RawCredentialsDelegated,
        ];
        let none: HashSet<String> = HashSet::new();
        for slot in sensitive {
            let p = slot_policy(slot);
            assert_eq!(
                p.access,
                AccessPolicy::CapabilityGated,
                "{slot:?} carries identity or credential material and must be gated"
            );
            assert!(
                !has_read_access(&p, &none),
                "{slot:?} must be unreadable to a plugin holding no capabilities"
            );
        }
    }

    /// The declared capability is the one that opens the slot, and an unrelated
    /// capability does not. Without the negative half this would pass even if
    /// every slot accepted every capability.
    #[test]
    fn a_slot_opens_only_to_its_own_capability() {
        for &slot in ALL_SLOTS {
            let p = slot_policy(slot);
            let Some(cap) = p.read_cap else { continue };
            let cap_str = serde_json::to_string(&cap)
                .unwrap_or_default()
                .trim_matches('"')
                .to_owned();
            let holding: HashSet<String> = [cap_str.clone()].into();
            assert!(
                has_read_access(&p, &holding),
                "{slot:?} must open to its declared capability {cap_str}"
            );

            // `read_agent` governs session context, never identity, so it is a
            // good unrelated capability to probe with.
            if cap != Capability::ReadAgent {
                let unrelated: HashSet<String> = ["read_agent".to_owned()].into();
                assert!(
                    !has_read_access(&p, &unrelated),
                    "{slot:?} requires {cap_str} but opened to read_agent"
                );
            }
        }
    }

    /// Documented rule: any subject sub-field capability implies access to the
    /// subject slot itself, because a plugin allowed to read roles necessarily
    /// learns that the subject exists.
    #[test]
    fn a_subject_subfield_capability_implies_reading_the_subject_slot() {
        let subject = slot_policy(SlotName::SecuritySubject);
        for sub in [
            "read_roles",
            "read_teams",
            "read_claims",
            "read_permissions",
        ] {
            let caps: HashSet<String> = [sub.to_owned()].into();
            assert!(
                has_read_access(&subject, &caps),
                "{sub} must imply read access to the subject slot"
            );
        }
    }

    /// An unrestricted slot is readable with no capabilities at all. This is the
    /// other half of the gating invariant: over-gating would break plugins that
    /// legitimately need request context.
    #[test]
    fn unrestricted_slots_are_readable_without_capabilities() {
        let none: HashSet<String> = HashSet::new();
        let mut unrestricted = 0;
        for &slot in ALL_SLOTS {
            let p = slot_policy(slot);
            if p.access == AccessPolicy::Unrestricted {
                unrestricted += 1;
                assert!(
                    has_read_access(&p, &none),
                    "{slot:?} is unrestricted but not readable without capabilities"
                );
            }
        }
        assert!(
            unrestricted > 0,
            "the table should have some unrestricted slots; \
             if this fires, the enum list has drifted"
        );
    }

    // ---- the whole view, in every phase --------------------------------

    /// What opens each part of the extensions. No capability means that every
    /// plugin sees it. Kept apart from [`slot_policy`], so that a mistake there
    /// is not repeated here.
    const OPENED_BY: &[(&str, &[&str])] = &[
        ("agent", &["read_agent"]),
        ("candidate_constraint", &[]),
        ("completion", &[]),
        ("credential_constraint", &[]),
        ("custom", &[]),
        ("delegation", &["read_delegation"]),
        ("framework", &[]),
        ("http client address", &["read_headers", "write_headers"]),
        ("http line", &["read_headers", "write_headers"]),
        ("http query", &["read_query"]),
        ("http request headers", &["read_headers", "write_headers"]),
        ("http response headers", &["read_headers", "write_headers"]),
        ("http secret markers", &["read_headers", "write_headers"]),
        (
            "http slot",
            &["read_headers", "write_headers", "read_query"],
        ),
        ("http transport", &["perform_http"]),
        ("llm", &[]),
        ("llm_request", &["read_llm_request"]),
        ("mcp", &[]),
        ("meta", &[]),
        ("metadata", &["read_metadata"]),
        ("provenance", &[]),
        ("raw delegated", &["read_delegated_tokens"]),
        ("raw inbound", &["read_inbound_credentials"]),
        (
            "raw slot",
            &["read_delegated_tokens", "read_inbound_credentials"],
        ),
        ("request", &[]),
        ("security auth method", &[]),
        ("security classification", &[]),
        ("security client", &["read_client"]),
        ("security data", &[]),
        ("security labels", &["read_labels"]),
        ("security objects", &[]),
        (
            "security session",
            &[
                "read_claims",
                "read_labels",
                "read_permissions",
                "read_roles",
                "read_subject",
                "read_teams",
            ],
        ),
        (
            "security subject",
            &[
                "read_claims",
                "read_permissions",
                "read_roles",
                "read_subject",
                "read_teams",
            ],
        ),
        ("security subject claims", &["read_claims"]),
        ("security subject permissions", &["read_permissions"]),
        ("security subject roles", &["read_roles"]),
        ("security subject teams", &["read_teams"]),
        ("security workloads", &["read_workload"]),
    ];

    /// What a capability gives beside a view, and whether only a phase that may
    /// change the request gives it.
    const GIVEN_BY: &[(&str, &str, bool)] = &[
        ("rate limit check", "check_persistent_ratelimit", false),
        ("token for delegation", "append_delegation", true),
        ("token for headers", "write_headers", true),
        ("token for labels", "append_labels", true),
    ];

    /// A secret header, its value, and what a plugin sees of it.
    const SECRETS: [(&str, &str, &str); 2] = [
        ("X-Api-Key", "first-secret", "<hidden first>"),
        ("other-key", "second-secret", "<hidden second>"),
    ];

    type Facts = BTreeMap<&'static str, String>;

    /// Every part of `extensions` that holds something. A new field does not
    /// compile until it is named here.
    fn facts(extensions: &Extensions) -> Facts {
        fn at<T>(slot: Option<&Arc<T>>) -> Option<String> {
            slot.map(|value| format!("{:p}", Arc::as_ptr(value)))
        }
        fn set<'a>(values: impl Iterator<Item = &'a String>) -> Option<String> {
            let sorted: BTreeSet<_> = values.collect();
            (!sorted.is_empty()).then(|| format!("{sorted:?}"))
        }
        fn map<K: std::fmt::Debug, V: std::fmt::Debug>(values: &HashMap<K, V>) -> Option<String> {
            let sorted: BTreeSet<_> = values
                .iter()
                .map(|(key, value)| format!("{key:?}: {value:?}"))
                .collect();
            (!sorted.is_empty()).then(|| format!("{sorted:?}"))
        }

        let Extensions {
            request,
            agent,
            http,
            security,
            candidate_constraint,
            credential_constraint,
            delegation,
            raw_credentials,
            mcp,
            completion,
            provenance,
            llm,
            llm_request,
            framework,
            meta,
            metadata,
            custom,
            http_write_token,
            labels_write_token,
            delegation_write_token,
            http_transport,
            check_persistent_ratelimit,
            effect_log,
        } = extensions;

        let mut found = vec![
            ("agent", at(agent.as_ref())),
            ("candidate_constraint", at(candidate_constraint.as_ref())),
            ("completion", at(completion.as_ref())),
            ("credential_constraint", at(credential_constraint.as_ref())),
            ("custom", at(custom.as_ref())),
            ("delegation", at(delegation.as_ref())),
            (
                "effects",
                format!("{effect_log:?}")
                    .contains("Unrecorded")
                    .then(String::new),
            ),
            ("framework", at(framework.as_ref())),
            (
                "http transport",
                http_transport.is_available().then(String::new),
            ),
            ("llm", at(llm.as_ref())),
            (
                "llm_request",
                llm_request.as_ref().map(|request| {
                    format!(
                        "{:?} {:?}",
                        request.body(),
                        request.parts().map(std::ptr::from_ref)
                    )
                }),
            ),
            ("mcp", at(mcp.as_ref())),
            ("meta", at(meta.as_ref())),
            ("metadata", at(metadata.as_ref())),
            ("provenance", at(provenance.as_ref())),
            (
                "rate limit check",
                check_persistent_ratelimit.then(String::new),
            ),
            ("request", at(request.as_ref())),
            (
                "token for delegation",
                delegation_write_token.as_ref().map(|_| String::new()),
            ),
            (
                "token for headers",
                http_write_token.as_ref().map(|_| String::new()),
            ),
            (
                "token for labels",
                labels_write_token.as_ref().map(|_| String::new()),
            ),
        ];
        if let Some(http) = http {
            let HttpExtension {
                request_headers,
                client_address,
                secret_headers,
                response_headers,
                status,
                method,
                path,
                query,
                host,
                scheme,
            } = &**http;
            found.extend([
                (
                    "http client address",
                    client_address.as_str().map(str::to_owned),
                ),
                (
                    "http line",
                    (status.is_some()
                        || [method, path, host, scheme]
                            .iter()
                            .any(|part| part.is_some()))
                    .then(|| format!("{status:?} {method:?} {path:?} {host:?} {scheme:?}")),
                ),
                ("http query", query.as_ref().map(|q| format!("{q:?}"))),
                ("http request headers", map(request_headers)),
                ("http response headers", map(response_headers)),
                ("http secret markers", map(&secret_headers.markers)),
                ("http slot", Some(String::new())),
            ]);
        }
        if let Some(security) = security {
            let SecurityExtension {
                labels,
                classification,
                subject,
                client,
                caller_workload,
                this_workload,
                auth_method,
                objects,
                data,
                session,
            } = &**security;
            found.extend([
                ("security auth method", auth_method.clone()),
                ("security classification", classification.clone()),
                ("security client", client.as_ref().map(|c| format!("{c:?}"))),
                ("security data", map(data)),
                ("security labels", set(labels.iter())),
                ("security objects", map(objects)),
                (
                    "security session",
                    session.as_ref().map(|s| format!("{s:?}")),
                ),
                (
                    "security workloads",
                    (caller_workload.is_some() || this_workload.is_some())
                        .then(|| format!("{caller_workload:?} {this_workload:?}")),
                ),
            ]);
            if let Some(subject) = subject {
                let SubjectExtension {
                    id,
                    subject_type,
                    roles,
                    permissions,
                    teams,
                    claims,
                    key_binding,
                    session_id,
                } = subject;
                found.extend([
                    (
                        "security subject",
                        Some(format!(
                            "{id:?} {subject_type:?} {key_binding:?} {session_id:?}"
                        )),
                    ),
                    ("security subject claims", map(claims)),
                    ("security subject permissions", set(permissions.iter())),
                    ("security subject roles", set(roles.iter())),
                    ("security subject teams", set(teams.iter())),
                ]);
            }
        }
        if let Some(raw) = raw_credentials {
            let RawCredentialsExtension {
                inbound_tokens,
                delegated_tokens,
                delegation_unmet,
            } = &**raw;
            // Every other form of a token leaves out its value.
            let inbound: BTreeSet<_> = inbound_tokens
                .iter()
                .map(|(role, t)| format!("{role:?} {} {}", serde_json::json!(t), t.token.as_str()))
                .collect();
            let delegated: BTreeSet<_> = delegated_tokens
                .iter()
                .map(|(key, t)| format!("{key:?} {} {}", serde_json::json!(t), t.token.as_str()))
                .collect();
            found.extend([
                (
                    "raw delegated",
                    (!delegated.is_empty()).then(|| format!("{delegated:?}")),
                ),
                (
                    "raw inbound",
                    (!inbound.is_empty()).then(|| format!("{inbound:?}")),
                ),
                ("raw slot", Some(format!("unmet: {delegation_unmet}"))),
            ]);
        }
        found
            .into_iter()
            .filter_map(|(name, value)| Some((name, value?)))
            .collect()
    }

    /// What a plugin must see of an extension that holds `all`.
    fn expected_view(all: &Facts, capabilities: &HashSet<String>, may_write: bool) -> Facts {
        let holds = |cap: &&str| capabilities.contains(*cap);
        let mut view: Facts = OPENED_BY
            .iter()
            .filter(|(_, caps)| caps.is_empty() || caps.iter().any(holds))
            .filter_map(|&(name, _)| Some((name, all.get(name)?.clone())))
            .map(|(name, value)| {
                let hide = |shown: String, (_, secret, marker)| shown.replace(secret, marker);
                (name, SECRETS.into_iter().fold(value, hide))
            })
            .collect();
        view.extend(
            GIVEN_BY
                .iter()
                .filter(|(_, cap, writes)| holds(cap) && (may_write || !writes))
                .map(|&(name, ..)| (name, String::new())),
        );
        // The phase alone decides whether a plugin may act on the outside.
        if may_write {
            view.insert("effects", String::new());
        }
        view
    }

    /// Text of the shapes that names take, so that a filter that treats one
    /// shape in a special way is found.
    fn words() -> impl Strategy<Value = BTreeSet<String>> {
        let word = prop_oneof!["[a-z_]{1,6}", "_{1,2}[a-z]{1,4}", "[A-Za-z0-9:./-]{1,8}"];
        proptest::collection::btree_set(word, 0..5)
    }

    /// A request in which every slot may hold something.
    fn request_with(words: &[BTreeSet<String>], present: u32) -> Extensions {
        let is_present = |slot: u32| present & (1 << slot) != 0;
        fn slot<T>(is_present: bool, value: T) -> Option<Arc<T>> {
            is_present.then(|| Arc::new(value))
        }
        let list = |at: usize| words[at].iter().cloned();
        let map = |at: usize| list(at).map(|word| (word.clone(), word));

        let mut http = HttpExtension {
            request_headers: map(0).collect(),
            response_headers: map(1).collect(),
            status: Some(200),
            method: Some("GET".to_owned()),
            path: Some("/path".to_owned()),
            query: Some("token=1".to_owned()),
            host: Some("host.test".to_owned()),
            scheme: Some("https".to_owned()),
            client_address: Some("192.0.2.1".to_owned()).into(),
            ..Default::default()
        };
        if is_present(0) {
            for (name, secret, marker) in SECRETS {
                http.request_headers
                    .insert(name.to_owned(), secret.to_owned());
                http.secret_headers
                    .markers
                    .insert(name.to_ascii_lowercase(), marker.to_owned());
            }
        }

        let mut security = security_with_all_principals();
        security.auth_method = Some("jwt".to_owned());
        security.classification = Some("internal".to_owned());
        security.data = list(2)
            .map(|word| {
                let policy = DataPolicy {
                    apply_labels: vec![word.clone()],
                    ..Default::default()
                };
                (word, policy)
            })
            .collect();
        security.labels = super::super::MonotonicSet::from_set(list(3).collect());
        security.objects = list(4)
            .map(|word| {
                let profile = ObjectSecurityProfile {
                    managed_by: Some(word.clone()),
                    ..Default::default()
                };
                (word, profile)
            })
            .collect();
        security.session = Some(ResolvedSession {
            audit_id: "session".to_owned(),
            source: SessionSource::Agent,
        });
        security.subject = is_present(1).then(|| SubjectExtension {
            id: Some("alice".to_owned()),
            subject_type: Some(super::super::security::SubjectType::User),
            roles: list(5).collect(),
            permissions: list(6).collect(),
            teams: list(7).collect(),
            claims: list(8).map(|word| (word.clone(), word.into())).collect(),
            key_binding: Some(KeyBinding {
                method: "dpop".to_owned(),
                thumbprint: "thumbprint".to_owned(),
            }),
            session_id: Some("login".to_owned()),
        });

        let mut holder = extensions_with_raw_credentials();
        let raw = Arc::make_mut(holder.raw_credentials.as_mut().unwrap());
        raw.delegation_unmet = is_present(20);
        let (mut key, token) = raw.delegated_tokens.clone().into_iter().next().unwrap();
        key.mode = DelegationMode::AsClient;
        raw.delegated_tokens.insert(key, token);
        raw.inbound_tokens.insert(
            TokenRole::Client,
            RawInboundToken::new(
                "client-token",
                Credential::Cookie {
                    name: "token".into(),
                },
                TokenKind::Opaque,
            ),
        );
        holder
            .install_metadata(
                "facts",
                "test/source",
                AcquiredFacts::success(
                    serde_json::json!(1),
                    chrono::DateTime::UNIX_EPOCH,
                    MetadataCacheDisposition::Disabled,
                ),
            )
            .unwrap();

        Extensions {
            request: slot(is_present(2), Default::default()),
            agent: slot(is_present(3), Default::default()),
            http: slot(is_present(4), http),
            security: slot(is_present(5), security),
            candidate_constraint: slot(is_present(6), Default::default()),
            credential_constraint: slot(is_present(7), Default::default()),
            delegation: slot(is_present(8), Default::default()),
            raw_credentials: holder.raw_credentials.filter(|_| is_present(9)),
            mcp: slot(is_present(10), Default::default()),
            completion: slot(is_present(11), Default::default()),
            provenance: slot(is_present(12), Default::default()),
            llm: slot(is_present(13), Default::default()),
            llm_request: is_present(14).then(|| {
                LlmRequest::new(serde_json::json!({"n": 1})).with_parts(LlmRequestParts::default())
            }),
            framework: slot(is_present(15), Default::default()),
            meta: slot(is_present(16), Default::default()),
            metadata: holder.metadata.filter(|_| is_present(17)),
            custom: slot(is_present(18), map(9).map(|(k, v)| (k, v.into())).collect()),
            http_transport: if is_present(19) {
                HttpTransportSlot::installed(Arc::new(StubTransport))
            } else {
                HttpTransportSlot::default()
            },
            ..Default::default()
        }
    }

    fn capability_names() -> BTreeSet<&'static str> {
        OPENED_BY
            .iter()
            .flat_map(|(_, caps)| caps.iter().copied())
            .chain(GIVEN_BY.iter().map(|&(_, cap, _)| cap))
            .chain(["not_a_capability"])
            .collect()
    }

    /// A plugin that writes down what it is shown, and may change the request.
    struct Observer {
        /// What it is registered with, which alone decides.
        trusted: PluginConfig,
        /// What it says about itself: that it holds every other capability.
        config: PluginConfig,
        changes: bool,
        saw: Mutex<Vec<Facts>>,
    }

    impl Observer {
        fn new(capabilities: HashSet<String>, mode: PluginMode, changes: bool) -> Arc<Self> {
            let config = |capabilities| PluginConfig {
                name: "observer".to_owned(),
                capabilities,
                mode,
                ..Default::default()
            };
            let others = capability_names()
                .into_iter()
                .filter(|cap| !capabilities.contains(*cap))
                .map(str::to_owned)
                .collect();
            Arc::new(Self {
                trusted: config(capabilities),
                config: config(others),
                changes,
                saw: Mutex::default(),
            })
        }

        fn registered(self: &Arc<Self>, by_framework: bool) -> HookEntry {
            let (plugin, config) = (Arc::clone(self), self.trusted.clone());
            let plugin_ref = if by_framework {
                PluginRef::new_framework(plugin, config)
            } else {
                PluginRef::new(plugin, config)
            };
            HookEntry {
                plugin_ref: Arc::new(plugin_ref),
                handler: Arc::<Self>::clone(self),
            }
        }
    }

    impl Plugin for Observer {
        fn config(&self) -> &PluginConfig {
            &self.config
        }
    }

    #[async_trait]
    impl AnyHookHandler for Observer {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn Any + Send + Sync>, Box<PluginError>> {
            self.saw.lock().unwrap().push(facts(extensions));
            let modified_extensions = self.changes.then(|| {
                let mut owned = extensions.cow_copy();
                if let Some(security) = owned.security.as_mut() {
                    security.add_label("added");
                }
                if let (Some(http), Some(token)) = (owned.http.as_mut(), &owned.http_write_token) {
                    let headers = &mut http.write(token).request_headers;
                    headers.insert("added".to_owned(), "yes".to_owned());
                }
                owned.custom = Some([("added".to_owned(), true.into())].into());
                owned
            });
            Ok(Box::new(ErasedResultFields {
                continue_processing: true,
                modified_payload: None,
                modified_extensions,
                violation: None,
                published_session: None,
            }))
        }

        fn hook_type_name(&self) -> &'static str {
            "test_hook"
        }
    }

    /// A plugin that is shown too little returns a view that reads as a
    /// removal, and one that is shown too much learns what policy withheld.
    #[test]
    fn a_plugin_sees_exactly_what_its_capabilities_open() {
        let seen = RefCell::new(BTreeSet::new());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let names = Vec::from_iter(capability_names());
        let count = names.len();
        let modes = [
            PluginMode::Sequential,
            PluginMode::Transform,
            PluginMode::Audit,
            PluginMode::Concurrent,
            PluginMode::FireAndForget,
        ];
        let observer = (
            proptest::sample::subsequence(names, 0..=count),
            proptest::sample::select(modes.to_vec()),
            any::<bool>(),
        );
        let inputs = (
            proptest::collection::vec(words(), 10),
            any::<u32>(),
            proptest::collection::vec(observer, 1..5),
            any::<bool>(),
        );

        TestRunner::new(Config {
            cases: 1024,
            source_file: Some(file!()),
            ..Config::default()
        })
        .run(&inputs, |(words, present, observers, late)| {
            // The first plugin changes the request, so that a later one that is
            // shown the request as it arrived is found. A sequential plugin would
            // run before a first one that transforms.
            let first = if late {
                PluginMode::Transform
            } else {
                PluginMode::Sequential
            };
            let writes = [
                "append_labels",
                "read_headers",
                "read_labels",
                "write_headers",
            ]
            .map(str::to_owned)
            .into();
            let writer = Observer::new(writes, first, true);
            let observers: Vec<_> = observers
                .into_iter()
                .map(|(caps, mode, by_framework)| {
                    let caps = caps.into_iter().map(str::to_owned).collect();
                    let mode = if mode == PluginMode::Sequential {
                        first
                    } else {
                        mode
                    };
                    (Observer::new(caps, mode, false), by_framework)
                })
                .collect();
            let mut entries = vec![writer.registered(false)];
            entries.extend(observers.iter().map(|(plugin, by)| plugin.registered(*by)));

            let result = runtime.block_on(async {
                let (result, tasks) = Executor::default()
                    .execute(
                        &entries,
                        Box::new(HttpPayload),
                        request_with(&words, present),
                        None,
                        &tokio_util::task::TaskTracker::new(),
                    )
                    .await;
                tasks.wait_for_background_tasks().await;
                result
            });

            let last = result.modified_extensions.unwrap();
            prop_assert!(last.custom.as_ref().unwrap().contains_key("added"));
            let all = facts(&last);
            for (plugin, _) in observers {
                let may_write = matches!(
                    plugin.trusted.mode,
                    PluginMode::Sequential | PluginMode::Transform
                );
                let expected = expected_view(&all, &plugin.trusted.capabilities, may_write);
                let saw = std::mem::take(&mut *plugin.saw.lock().unwrap());
                seen.borrow_mut().extend(expected.keys().copied());
                prop_assert_eq!(saw, vec![expected]);
            }
            Ok(())
        })
        .unwrap();

        let every: BTreeSet<_> = OPENED_BY
            .iter()
            .map(|&(name, _)| name)
            .chain(GIVEN_BY.iter().map(|&(name, ..)| name))
            .chain(["effects"])
            .collect();
        assert_eq!(seen.into_inner(), every, "some part was never shown");
    }
}
