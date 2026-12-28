// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What the proofs about [`super::apply`] believe without proving.
//!
//! A specification with no `ensures` promises nothing about the result, so it
//! only assumes that the call returns. Each one that does promise something has
//! a test against the real type in `super::tests`.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::marker::PointeeSized;
use std::sync::Arc;

use chrono::{DateTime, Offset, TimeZone, Utc};
use vstd::prelude::*;
use vstd::std_specs::cmp::PartialEqSpec;
use vstd::std_specs::hash::{hash_map_wf, hash_set_wf};

use super::proofs::*;
use crate::effect::EffectLogSlot;
use crate::extensions::agent::AgentExtension;
use crate::extensions::authorization::AuthorizationDetail;
use crate::extensions::completion::CompletionExtension;
use crate::extensions::container::{Extensions, OwnedExtensions, is_same_hop, is_untouched};
use crate::extensions::delegation::{DelegationExtension, DelegationHop, DelegationStrategy};
use crate::extensions::framework::FrameworkExtension;
use crate::extensions::guarded::{Guarded, WriteToken};
use crate::extensions::http::{ClientAddress, HttpExtension, SecretHeaderProvenance};
use crate::extensions::llm::{LLMExtension, LlmRequest};
use crate::extensions::mcp::MCPExtension;
use crate::extensions::meta::MetaExtension;
use crate::extensions::metadata::MetadataExtension;
use crate::extensions::monotonic::MonotonicSet;
use crate::extensions::provenance::ProvenanceExtension;
use crate::extensions::raw_credentials::{
    DelegationKey, RawCredentialsExtension, RawDelegatedToken, RawInboundToken, TokenRole,
};
use crate::extensions::request::RequestExtension;
use crate::extensions::routing::{CandidateConstraintExtension, CredentialConstraintExtension};
use crate::extensions::security::{
    ClientExtension, DataPolicy, ObjectSecurityProfile, ResolvedSession, SecurityExtension,
    SubjectExtension, SubjectType, WorkloadIdentity,
};
use crate::host::HttpTransportSlot;
use crate::registry::PluginRef;

verus! {

// -----------------------------------------------------------------------------
// Assumptions
// -----------------------------------------------------------------------------

/// Equal strings hash alike, and a clone equals its original.
pub(super) axiom fn string_is_a_lawful_key()
    ensures
        is_lawful_key::<String>(),
;

/// A map files each entry where the hash of its key says. Only a key that changes
/// when it is cloned or used could break this, and a lawful key does not.
pub(super) axiom fn a_map_is_well_formed<K: Eq + Hash, V>(map: &HashMap<K, V>)
    requires
        is_lawful_key::<K>(),
    ensures
        hash_map_wf(map),
;

/// Like [`a_map_is_well_formed`], for a set.
pub(super) axiom fn a_set_is_well_formed<K: Eq + Hash>(set: &HashSet<K>)
    requires
        is_lawful_key::<K>(),
    ensures
        hash_set_wf(set),
;

/// The capability names, as written in `metadata`, `raw_credentials` and `routing`.
pub assume_specification[ crate::extensions::metadata::CAP_FRAMEWORK_PUBLISH_METADATA ] -> (name: &'static str)
    ensures
        name@ == "__framework_publish_metadata"@,
;

pub assume_specification[ crate::extensions::raw_credentials::CAP_FRAMEWORK_WRITE_DELEGATED_TOKENS ] -> (name: &'static str)
    ensures
        name@ == "__framework_write_delegated_tokens"@,
;

pub assume_specification[ crate::extensions::routing::CAP_WRITE_CANDIDATE_CONSTRAINT ] -> (name: &'static str)
    ensures
        name@ == "write_candidate_constraint"@,
;

pub assume_specification[ crate::extensions::routing::CAP_FRAMEWORK_NARROW_CREDENTIALS ] -> (name: &'static str)
    ensures
        name@ == "__framework_narrow_credentials"@,
;

pub assume_specification[ crate::extensions::security::CAP_FRAMEWORK_PUBLISH_SESSION ] -> (name: &'static str)
    ensures
        name@ == "__framework_publish_session"@,
;

/// Whether the framework registered a plugin is recorded when it is registered.
pub assume_specification[ PluginRef::is_framework_registered ](plugin: &PluginRef) -> (out: bool)
    ensures
        out == is_framework(*plugin),
;

/// A plugin's capabilities are those of its trusted config.
pub assume_specification[ PluginRef::capabilities ](plugin: &PluginRef) -> (out: &HashSet<String>)
    ensures
        out@ == capabilities_of(*plugin),
;

/// Equal delegation keys hash alike, and a clone equals its original.
pub(super) axiom fn delegation_key_is_a_lawful_key()
    ensures
        is_lawful_key::<DelegationKey>(),
;

/// A backend constraint compares equal to one with the same value.
pub(super) axiom fn candidate_constraints_compare_by_value()
    ensures
        CandidateConstraintExtension::obeys_eq_spec(),
        forall|a: CandidateConstraintExtension, b: CandidateConstraintExtension|
            a == b ==> #[trigger] a.eq_spec(&b),
;

/// A credential constraint compares equal to one with the same value.
pub(super) axiom fn credential_constraints_compare_by_value()
    ensures
        CredentialConstraintExtension::obeys_eq_spec(),
        forall|a: CredentialConstraintExtension, b: CredentialConstraintExtension|
            a == b ==> #[trigger] a.eq_spec(&b),
;

/// A narrowed constraint lets in no backend that either side keeps out, and is
/// hard if either is.
pub assume_specification[ CandidateConstraintExtension::narrowed_by ](standing: &CandidateConstraintExtension, returned: &CandidateConstraintExtension) -> (out: CandidateConstraintExtension)
    ensures
        eligible(out).subset_of(eligible(*standing)),
        eligible(out).subset_of(eligible(*returned)),
        is_hard(*standing) || is_hard(*returned) ==> is_hard(out),
;

/// Intersecting two constraints allows only what both allow.
pub assume_specification[ CredentialConstraintExtension::intersect ](standing: &CredentialConstraintExtension, other: &CredentialConstraintExtension) -> (out: CredentialConstraintExtension)
    ensures
        allowed(out) == allowed(*standing).intersect(allowed(*other)),
;

/// Opening a guard returns the value inside it.
pub assume_specification<T>[ Guarded::<T>::into_inner ](guard: Guarded<T>) -> (out: T)
    ensures
        out == guarded(guard),
;

/// An update that returns none of these slots has not tampered with one.
pub assume_specification[ Extensions::validate_immutable_slots ](current: &Extensions, modified: &OwnedExtensions) -> (out: bool)
    ensures
        !out ==> returns_ungranted_slot(*modified) && may_be_tampered(*current, *modified),
;

/// A slot that the plugin did not return is untouched.
pub assume_specification<T>[ is_untouched ](canonical: Option<&Arc<T>>, returned: Option<&Arc<T>>) -> (out: bool)
    ensures
        !out ==> returned is Some && may_be_replaced(slot(canonical), slot(returned)),
;

/// A cloned HTTP slot equals its original. Nothing is said about response headers.
pub assume_specification[ <HttpExtension as Clone>::clone ](value: &HttpExtension) -> (out: HttpExtension)
    ensures
        same_request_line(Some(Arc::new(*value)), Some(Arc::new(out))),
        out.request_headers@ == value.request_headers@,
;

/// A default HTTP slot is empty.
pub assume_specification[ <HttpExtension as Default>::default ]() -> (out: HttpExtension)
    ensures
        same_request_line(None, Some(Arc::new(out))),
        out.request_headers@ == Map::<String, String>::empty(),
;

/// A cloned credentials slot equals its original.
pub assume_specification[ <RawCredentialsExtension as Clone>::clone ](value: &RawCredentialsExtension) -> (out: RawCredentialsExtension)
    ensures
        out.inbound_tokens@ == value.inbound_tokens@,
        out.delegated_tokens@ == value.delegated_tokens@,
        out.delegation_unmet == value.delegation_unmet,
        same_other_credentials(Some(Arc::new(*value)), Some(Arc::new(out))),
;

/// A default credentials slot is empty.
pub assume_specification[ <RawCredentialsExtension as Default>::default ]() -> (out: RawCredentialsExtension)
    ensures
        out.inbound_tokens@ == Map::<TokenRole, RawInboundToken>::empty(),
        out.delegated_tokens@ == Map::<DelegationKey, RawDelegatedToken>::empty(),
        !out.delegation_unmet,
        same_other_credentials(None, Some(Arc::new(out))),
;

/// `is_same_hop` compares every field but `from_cache`.
pub assume_specification[ is_same_hop ](before: &DelegationHop, after: &DelegationHop) -> (out: bool)
    ensures
        out == keeps_hop(*before, *after),
;

/// A cloned delegation slot equals its original.
pub assume_specification[ <DelegationExtension as Clone>::clone ](value: &DelegationExtension) -> (out: DelegationExtension)
    ensures
        out.actor_subject_id == value.actor_subject_id,
        out.age_seconds == value.age_seconds,
        out.chain@ == value.chain@,
        out.origin_subject_id == value.origin_subject_id,
        same_other_delegation(Some(Arc::new(*value)), Some(Arc::new(out))),
;

/// A default delegation slot has no hop, no origin and no actor.
pub assume_specification[ <DelegationExtension as Default>::default ]() -> (out: DelegationExtension)
    ensures
        out.actor_subject_id is None,
        out.actor_subject_id == empty_delegation().actor_subject_id,
        out.age_seconds == empty_delegation().age_seconds,
        out.chain@.len() == 0,
        out.chain@ == empty_delegation().chain@,
        out.origin_subject_id is None,
        out.origin_subject_id == empty_delegation().origin_subject_id,
        same_other_delegation(None, Some(Arc::new(out))),
;

/// `is_kept_by` finds every record in the later slot and compares it.
pub assume_specification[ MetadataExtension::is_kept_by ](before: &MetadataExtension, after: &MetadataExtension) -> (out: bool)
    ensures
        out == has_records_of(*after, *before),
;

/// The superset check compares every value.
pub assume_specification<T: Eq + Hash>[ MonotonicSet::<T>::is_superset ](set: &MonotonicSet<T>, other: &MonotonicSet<T>) -> (out: bool)
    ensures
        is_lawful_key::<T>() ==> out == other@.subset_of(set@),
;

/// A label is found whatever its case.
pub assume_specification[ MonotonicSet::<String>::has_label ](set: &MonotonicSet<String>, label: &str) -> (out: bool)
    ensures
        out == exists|held: String| #[trigger] set@.contains(held) && folded(held@) == folded(label@),
;

/// A cloned security slot holds the same labels.
pub assume_specification[ <SecurityExtension as Clone>::clone ](value: &SecurityExtension) -> (out: SecurityExtension)
    ensures
        out.labels@ == value.labels@,
        same_identity(Some(Arc::new(*value)), Some(Arc::new(out))),
;

/// A default security slot holds no labels.
pub assume_specification[ <SecurityExtension as Default>::default ]() -> (out: SecurityExtension)
    ensures
        out.labels@ == Set::<String>::empty(),
        same_identity(None, Some(Arc::new(out))),
;

// -----------------------------------------------------------------------------
// The standard library, where `vstd` says nothing
// -----------------------------------------------------------------------------

/// The value that the pointer in the slot leads to, if there is one.
pub assume_specification<T: std::ops::Deref>[ Option::<T>::as_deref ](slot: &Option<T>) -> (out: Option<&T::Target>)
    ensures
        out is Some == slot is Some,
        slot is Some ==> T::deref.ensures((&slot->0,), out->0),
;

#[verifier::external_trait_specification]
pub trait ExAsRef<T: PointeeSized>: PointeeSized {
    type ExternalTraitSpecificationFor: AsRef<T>;

    fn as_ref(&self) -> &T;
}

/// Two pointers to one allocation hold the same value. Nothing says when two
/// allocations differ.
pub assume_specification<T: ?Sized, A: std::alloc::Allocator>[ Arc::<T, A>::ptr_eq ](this: &Arc<T, A>, other: &Arc<T, A>) -> (out: bool)
    ensures
        out ==> this == other,
;

/// The name in ASCII lower case.
pub assume_specification[ str::to_ascii_lowercase ](name: &str) -> (out: String)
    ensures
        out == lower_case(name@),
;

// -----------------------------------------------------------------------------
// Types whose contents the proofs do not look into
// -----------------------------------------------------------------------------

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExAgentExtension(AgentExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExCandidateConstraintExtension(CandidateConstraintExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExClientAddress(ClientAddress);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExDelegationKey(DelegationKey);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExRawDelegatedToken(RawDelegatedToken);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExRawInboundToken(RawInboundToken);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExTokenRole(TokenRole);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExClientExtension(ClientExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExCompletionExtension(CompletionExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExCredentialConstraintExtension(CredentialConstraintExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExDataPolicy(DataPolicy);

#[verifier::external_type_specification]
pub struct ExDelegationHop(DelegationHop);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExSubjectType(SubjectType);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExAuthorizationDetail(AuthorizationDetail);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExDelegationStrategy(DelegationStrategy);

#[verifier::external_trait_specification]
pub trait ExOffset: Sized + Clone + std::fmt::Debug {
    type ExternalTraitSpecificationFor: Offset;
}

#[verifier::external_trait_specification]
pub trait ExTimeZone: Sized + Clone {
    type ExternalTraitSpecificationFor: TimeZone;
    type Offset: Offset;
}

#[verifier::external_body]
#[verifier::external_type_specification]
#[verifier::reject_recursive_types(Tz)]
pub struct ExDateTime<Tz: TimeZone>(DateTime<Tz>);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExUtc(Utc);

#[verifier::external_type_specification]
pub struct ExDelegationExtension(DelegationExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExFrameworkExtension(FrameworkExtension);

#[verifier::external_type_specification]
pub struct ExHttpExtension(HttpExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExLLMExtension(LLMExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExLlmRequest(LlmRequest);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExMCPExtension(MCPExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExMetaExtension(MetaExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExMetadataExtension(MetadataExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExObjectSecurityProfile(ObjectSecurityProfile);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExPluginRef(PluginRef);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExProvenanceExtension(ProvenanceExtension);

#[verifier::external_type_specification]
pub struct ExRawCredentialsExtension(RawCredentialsExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExRequestExtension(RequestExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExResolvedSession(ResolvedSession);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExSubjectExtension(SubjectExtension);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExWorkloadIdentity(WorkloadIdentity);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExWriteToken(WriteToken);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExEffectLogSlot(EffectLogSlot);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExHttpTransportSlot(HttpTransportSlot);

#[verifier::external_body]
#[verifier::external_type_specification]
pub struct ExValue(serde_json::Value);

#[verifier::external_body]
#[verifier::external_type_specification]
#[verifier::reject_recursive_types(T)]
pub struct ExGuarded<T>(Guarded<T>);

#[verifier::external_type_specification]
pub struct ExExtensions(Extensions);

#[verifier::external_type_specification]
pub struct ExOwnedExtensions(OwnedExtensions);

#[verifier::external_type_specification]
pub struct ExSecurityExtension(SecurityExtension);

} // verus!
