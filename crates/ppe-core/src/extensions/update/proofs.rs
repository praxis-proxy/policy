// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Vocabulary for the proofs about [`super::apply`].

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::Arc;

use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;
use vstd::std_specs::borrow::BorrowSpec;
use vstd::std_specs::cmp::PartialEqSpec;
use vstd::std_specs::hash::{
    hash_map_inv, hash_map_wf, hash_set_inv, hash_set_wf, obeys_key_model,
};

use super::trusted::{a_map_is_well_formed, a_set_is_well_formed};
use super::{CanonicalExtensions, Grants, Rejection, Returned};
pub(super) use crate::extensions::DelegationKey;
use crate::extensions::http::SecretHeaderProvenance;
use crate::extensions::{
    CandidateConstraintExtension, ClientAddress, CredentialConstraintExtension, DataPolicy,
    DelegationExtension, DelegationHop, Extensions, Guarded, HttpExtension, MetadataExtension,
    ObjectSecurityProfile, OwnedExtensions, RawCredentialsExtension, RawDelegatedToken,
    RawInboundToken, ResolvedSession, SecurityExtension, TokenRole,
};
use crate::registry::PluginRef;

verus! {

/// Whether the plugin was registered by the framework.
pub uninterp spec fn is_framework(plugin: PluginRef) -> bool;

/// The capabilities in the plugin's trusted config.
pub uninterp spec fn capabilities_of(plugin: PluginRef) -> Set<String>;

/// What a plugin may change, from its own registration and capabilities.
pub(crate) open spec fn grants_of(plugin: PluginRef) -> Grants {
    let holds = |name: Seq<char>| includes(capabilities_of(plugin), name);
    let framework_holds = |name: Seq<char>| is_framework(plugin) && holds(name);
    Grants {
        add_delegated_tokens: framework_holds("__framework_write_delegated_tokens"@),
        append_delegation: holds("append_delegation"@),
        append_labels: holds("append_labels"@),
        narrow_credentials: framework_holds("__framework_narrow_credentials"@),
        publish_metadata: framework_holds("__framework_publish_metadata"@),
        publish_session: framework_holds("__framework_publish_session"@),
        read_labels: holds("read_labels"@),
        write_candidate_constraint: holds("write_candidate_constraint"@),
        write_headers: holds("write_headers"@),
    }
}

/// The plugin returned extensions, let the request continue, and ran in a phase
/// that accepts changes.
pub(crate) open spec fn offers_changes(returned: Returned, may_modify: bool) -> bool {
    returned.allows && may_modify && returned.extensions is Some
}

/// The extensions that a step took, if it took any.
pub(crate) open spec fn taken(returned: Returned, result: Result<bool, Rejection>) -> Option<OwnedExtensions> {
    if result == Ok::<bool, Rejection>(true) { returned.extensions } else { None }
}

/// No grant opens `custom`, so whatever the plugin returned is stored.
pub(crate) open spec fn custom_after_step(
    before: Option<Arc<HashMap<String, serde_json::Value>>>,
    after: Option<Arc<HashMap<String, serde_json::Value>>>,
    taken: Option<OwnedExtensions>,
) -> bool {
    if taken is Some { holds(after, taken->0.custom) } else { after == before }
}

pub(crate) open spec fn candidate_after_step(
    before: Option<Arc<CandidateConstraintExtension>>,
    after: Option<Arc<CandidateConstraintExtension>>,
    taken: Option<OwnedExtensions>,
    grants: Grants,
) -> bool {
    if taken is Some && grants.write_candidate_constraint {
        &&& narrows_backends(before, after)
        &&& applies_backends(before, after, taken->0.candidate_constraint)
    } else {
        after == before
    }
}

pub(crate) open spec fn credential_after_step(
    before: Option<Arc<CredentialConstraintExtension>>,
    after: Option<Arc<CredentialConstraintExtension>>,
    taken: Option<OwnedExtensions>,
    grants: Grants,
) -> bool {
    if taken is Some && grants.narrow_credentials {
        applies(before, after, taken->0.credential_constraint)
    } else {
        after == before
    }
}

pub(crate) open spec fn delegation_after_step(
    before: Option<Arc<DelegationExtension>>,
    after: Option<Arc<DelegationExtension>>,
    taken: Option<OwnedExtensions>,
    grants: Grants,
) -> bool {
    if taken is Some && grants.append_delegation {
        &&& keeps_chain(before, after)
        &&& same_other_delegation(before, after)
        &&& takes_delegation(before, after, taken->0.delegation)
    } else {
        after == before
    }
}

pub(crate) open spec fn http_after_step(
    before: Option<Arc<HttpExtension>>,
    after: Option<Arc<HttpExtension>>,
    taken: Option<OwnedExtensions>,
    grants: Grants,
) -> bool {
    if taken is Some && grants.write_headers {
        &&& same_request_line(before, after)
        &&& same_secret_headers(before, after)
        &&& takes_headers(before, after, taken->0.http)
    } else {
        after == before
    }
}

pub(crate) open spec fn metadata_after_step(
    before: Option<Arc<MetadataExtension>>,
    after: Option<Arc<MetadataExtension>>,
    taken: Option<OwnedExtensions>,
    grants: Grants,
) -> bool {
    if taken is Some && taken->0.metadata is Some && grants.publish_metadata {
        after == taken->0.metadata && (after == before || same_records(before, after))
    } else {
        after == before
    }
}

pub(crate) open spec fn raw_credentials_after_step(
    before: Option<Arc<RawCredentialsExtension>>,
    after: Option<Arc<RawCredentialsExtension>>,
    taken: Option<OwnedExtensions>,
    grants: Grants,
) -> bool {
    if taken is Some {
        let returned = taken->0.raw_credentials;
        &&& inbound(after) == inbound(before)
        &&& same_other_credentials(before, after)
        &&& unmet(after) == (unmet(before) || unmet(returned))
        &&& if grants.add_delegated_tokens {
            adds_tokens(before, after, returned)
        } else {
            delegated(after) == delegated(before)
        }
    } else {
        after == before
    }
}

/// Labels join the ones already there, and the session is the one published.
/// Nothing else in the slot changes.
pub(crate) open spec fn security_after_step(
    before: Option<Arc<SecurityExtension>>,
    after: Option<Arc<SecurityExtension>>,
    taken: Option<OwnedExtensions>,
    session: Option<ResolvedSession>,
    grants: Grants,
) -> bool {
    let adds_labels = taken is Some && grants.append_labels;
    let sets_session = session is Some && grants.publish_session;
    if adds_labels || sets_session {
        &&& same_other_security(before, after)
        &&& labels(after) == if adds_labels {
            labels(before).union(returned_labels(taken->0.security))
        } else {
            labels(before)
        }
        &&& session_in(after) == if sets_session { session } else { session_in(before) }
        &&& taken is Some && grants.read_labels && before is Some && taken->0.security is Some
            ==> labels(before).subset_of(returned_labels(taken->0.security))
    } else {
        after == before
    }
}

/// The published session. An absent slot has none.
pub(crate) open spec fn session_in(slot: Option<Arc<SecurityExtension>>) -> Option<ResolvedSession> {
    match slot {
        Some(security) => security.session,
        None => None,
    }
}

/// Everything in the security slot is the same, including any field added later,
/// except the labels and the session.
pub(crate) open spec fn same_other_security(
    before: Option<Arc<SecurityExtension>>,
    after: Option<Arc<SecurityExtension>>,
) -> bool {
    match after {
        Some(after) => *after == (SecurityExtension {
            labels: after.labels,
            session: after.session,
            ..if before is Some { *before->0 } else { empty_security() }
        }),
        None => before is None,
    }
}

/// Whether `names` has a string with the text of `name`.
pub(crate) open spec fn includes(names: Set<String>, name: Seq<char>) -> bool {
    exists|held: String| #[trigger] names.contains(held) && held@ == name
}

/// The labels in a security slot. An absent slot has none.
pub open(crate) spec fn labels(slot: Option<Arc<SecurityExtension>>) -> Set<String> {
    match slot {
        Some(security) => security.labels@,
        None => Set::empty(),
    }
}

/// The labels a plugin returned. An absent slot returns none.
pub open(crate) spec fn returned_labels(slot: Option<SecurityExtension>) -> Set<String> {
    match slot {
        Some(security) => security.labels@,
        None => Set::empty(),
    }
}

/// Only the slots named here differ. Each has its own rules, and a slot that is
/// not named, such as one added later, keeps its value.
pub open(crate) spec fn same_ungranted_slots(before: Extensions, after: Extensions) -> bool {
    after == (Extensions {
        candidate_constraint: after.candidate_constraint,
        credential_constraint: after.credential_constraint,
        custom: after.custom,
        delegation: after.delegation,
        http: after.http,
        metadata: after.metadata,
        raw_credentials: after.raw_credentials,
        security: after.security,
        ..before
    })
}

/// What a plugin that fills no slot returns.
pub uninterp spec fn nothing_returned() -> OwnedExtensions;

/// The plugin returned a value in a slot that no grant opens, which is any slot
/// not named here.
pub open spec fn returns_ungranted_slot(returned: OwnedExtensions) -> bool {
    returned != (OwnedExtensions {
        candidate_constraint: returned.candidate_constraint,
        credential_constraint: returned.credential_constraint,
        custom: returned.custom,
        delegation: returned.delegation,
        delegation_write_token: returned.delegation_write_token,
        http: returned.http,
        http_write_token: returned.http_write_token,
        labels_write_token: returned.labels_write_token,
        metadata: returned.metadata,
        raw_credentials: returned.raw_credentials,
        security: returned.security,
        ..nothing_returned()
    })
}

/// Holds whenever the check of the ungranted slots fails. The check compares
/// addresses, which a specification cannot see, so nothing says when it does not
/// hold. A refusal that skips the check cannot prove it.
pub uninterp spec fn may_be_tampered(current: Extensions, returned: OwnedExtensions) -> bool;

/// Like [`may_be_tampered`], for one slot.
pub uninterp spec fn may_be_replaced<T>(current: Option<Arc<T>>, returned: Option<Arc<T>>) -> bool;

/// The slot behind a reference to it.
pub open spec fn slot<T>(slot: Option<&Arc<T>>) -> Option<Arc<T>> {
    match slot {
        Some(value) => Some(*value),
        None => None,
    }
}

/// The only reasons to refuse an update.
pub(crate) open spec fn may_refuse(
    current: Extensions,
    returned: OwnedExtensions,
    grants: Grants,
) -> bool {
    ||| returns_ungranted_slot(returned) && may_be_tampered(current, returned)
    ||| if grants.publish_metadata {
        !same_records(current.metadata, returned.metadata)
    } else {
        returned.metadata is Some && may_be_replaced(current.metadata, returned.metadata)
    }
    ||| grants.read_labels && current.security is Some && returned.security is Some
        && !labels(current.security).subset_of(returned_labels(returned.security))
    ||| !grants.write_candidate_constraint
        && !holds(current.candidate_constraint, returned.candidate_constraint)
    ||| !grants.narrow_credentials
        && !holds(current.credential_constraint, returned.credential_constraint)
    ||| !grants.add_delegated_tokens
        && !delegated(returned.raw_credentials).dom().subset_of(delegated(current.raw_credentials).dom())
}

/// The security slot of a request that has none.
pub uninterp spec fn empty_security() -> SecurityExtension;

/// Everything in the security slot except the labels is the same, including any
/// field added later. A slot that did not exist before holds nothing else.
pub open spec fn same_identity(
    before: Option<Arc<SecurityExtension>>,
    after: Option<Arc<SecurityExtension>>,
) -> bool {
    match (before, after) {
        (Some(before), Some(after)) => *after == (SecurityExtension { labels: after.labels, ..*before }),
        (None, Some(after)) => {
            &&& *after == (SecurityExtension { labels: after.labels, ..empty_security() })
            &&& after.classification is None
            &&& after.subject is None
            &&& after.client is None
            &&& after.caller_workload is None
            &&& after.this_workload is None
            &&& after.auth_method is None
            &&& after.objects@ == Map::<String, ObjectSecurityProfile>::empty()
            &&& after.data@ == Map::<String, DataPolicy>::empty()
            &&& after.session is None
        },
        (_, None) => before is None,
    }
}

/// `slot` holds what the plugin returned, in a new `Arc`.
pub open(crate) spec fn holds<T>(slot: Option<Arc<T>>, returned: Option<T>) -> bool {
    match (slot, returned) {
        (Some(slot), Some(returned)) => *slot == returned,
        (None, None) => true,
        _ => false,
    }
}

/// The secrets a credential constraint allows.
pub uninterp spec fn allowed(constraint: CredentialConstraintExtension) -> Set<String>;

/// The backends that meet a constraint, each given by its labels. Which cost tier
/// is cheaper is the host's to say, and any fixed order will do here.
pub uninterp spec fn eligible(constraint: CandidateConstraintExtension) -> Set<Map<Seq<char>, Seq<char>>>;

/// The constraint limits something, and says that the host must refuse when no
/// backend is left.
pub uninterp spec fn is_hard(constraint: CandidateConstraintExtension) -> bool;

/// The backend constraint only narrows, and stays hard. An absent one can be set.
pub open(crate) spec fn narrows_backends(
    before: Option<Arc<CandidateConstraintExtension>>,
    after: Option<Arc<CandidateConstraintExtension>>,
) -> bool {
    before is Some ==> {
        &&& after is Some
        &&& eligible(*after->0).subset_of(eligible(*before->0))
        &&& is_hard(*before->0) ==> is_hard(*after->0)
    }
}

/// A returned backend constraint takes effect: no backend is left that it keeps
/// out. Returning none changes nothing.
pub open(crate) spec fn applies_backends(
    before: Option<Arc<CandidateConstraintExtension>>,
    after: Option<Arc<CandidateConstraintExtension>>,
    returned: Option<CandidateConstraintExtension>,
) -> bool {
    match (before, returned) {
        (_, None) => after == before,
        (None, Some(returned)) => after is Some && *after->0 == returned,
        (Some(_), Some(returned)) => {
            &&& after is Some
            &&& eligible(*after->0).subset_of(eligible(returned))
            &&& is_hard(returned) ==> is_hard(*after->0)
        },
    }
}

/// The credential constraint only narrows. An absent one can be set.
pub(crate) open spec fn narrows(
    before: Option<Arc<CredentialConstraintExtension>>,
    after: Option<Arc<CredentialConstraintExtension>>,
) -> bool {
    before is Some ==> after is Some && allowed(*after->0).subset_of(allowed(*before->0))
}

/// A returned constraint takes effect: what stays allowed is what both allow.
/// Returning none changes nothing.
pub(crate) open spec fn applies(
    before: Option<Arc<CredentialConstraintExtension>>,
    after: Option<Arc<CredentialConstraintExtension>>,
    returned: Option<CredentialConstraintExtension>,
) -> bool {
    match (before, returned) {
        (_, None) => after == before,
        (None, Some(returned)) => after is Some && *after->0 == returned,
        (Some(before), Some(returned)) => after is Some
            && allowed(*after->0) == allowed(*before).intersect(allowed(returned)),
    }
}

/// The caller's own tokens. An absent slot has none.
pub open(crate) spec fn inbound(
    slot: Option<Arc<RawCredentialsExtension>>,
) -> Map<TokenRole, RawInboundToken> {
    match slot {
        Some(raw) => raw.inbound_tokens@,
        None => Map::empty(),
    }
}

/// The minted tokens. An absent slot has none.
pub open(crate) spec fn delegated(
    slot: Option<Arc<RawCredentialsExtension>>,
) -> Map<DelegationKey, RawDelegatedToken> {
    match slot {
        Some(raw) => raw.delegated_tokens@,
        None => Map::empty(),
    }
}

/// The credentials slot of a request that has none.
pub uninterp spec fn empty_credentials() -> RawCredentialsExtension;

/// Everything in the credentials slot is the same, including any field added
/// later, except the fields named here. They have their own rules.
pub open spec fn same_other_credentials(
    before: Option<Arc<RawCredentialsExtension>>,
    after: Option<Arc<RawCredentialsExtension>>,
) -> bool {
    match after {
        Some(after) => *after == (RawCredentialsExtension {
            delegated_tokens: after.delegated_tokens,
            delegation_unmet: after.delegation_unmet,
            ..if before is Some { *before->0 } else { empty_credentials() }
        }),
        None => before is None,
    }
}

/// Every returned token is stored under its key, unless that key had one.
pub open(crate) spec fn adds_tokens(
    before: Option<Arc<RawCredentialsExtension>>,
    after: Option<Arc<RawCredentialsExtension>>,
    returned: Option<Arc<RawCredentialsExtension>>,
) -> bool {
    delegated(after) =~= delegated(returned).union_prefer_right(delegated(before))
}

/// Whether a delegation is recorded as unmet.
pub open(crate) spec fn unmet(slot: Option<Arc<RawCredentialsExtension>>) -> bool {
    slot is Some && slot->0.delegation_unmet
}

/// `label` with the case of its letters removed.
pub uninterp spec fn folded(label: Seq<char>) -> Seq<char>;

/// `name` in lower case.
pub uninterp spec fn lower_case(name: Seq<char>) -> String;

/// Whether the engine marked the header `name` as secret.
pub open(crate) spec fn is_marked(secrets: SecretHeaderProvenance, name: String) -> bool {
    secrets.markers@.contains_key(lower_case(name@))
}

/// The HTTP slot of a request that has none.
pub uninterp spec fn empty_http() -> HttpExtension;

/// Everything in the HTTP slot except the headers is the same, including any field
/// added later. A slot that did not exist before has headers only.
pub open(crate) spec fn same_request_line(
    before: Option<Arc<HttpExtension>>,
    after: Option<Arc<HttpExtension>>,
) -> bool {
    match (before, after) {
        (Some(before), Some(after)) => {
            &&& same_but_headers(*before, *after)
            &&& after.secret_headers.markers@ == before.secret_headers.markers@
        },
        (None, Some(after)) => {
            &&& same_but_headers(empty_http(), *after)
            &&& after.client_address == unset_address()
            &&& after.secret_headers.markers@ == Map::<String, String>::empty()
            &&& after.status is None
            &&& after.method is None
            &&& after.path is None
            &&& after.query is None
            &&& after.host is None
            &&& after.scheme is None
        },
        (_, None) => before is None,
    }
}

/// Only the fields named here differ. They hold headers, and have their own rules.
pub open(crate) spec fn same_but_headers(before: HttpExtension, after: HttpExtension) -> bool {
    &&& after == (HttpExtension {
        request_headers: after.request_headers,
        response_headers: after.response_headers,
        secret_headers: after.secret_headers,
        ..before
    })
    &&& after.secret_headers == (SecretHeaderProvenance {
        markers: after.secret_headers.markers,
        ..before.secret_headers
    })
}

/// The address of a request whose client is not known.
pub uninterp spec fn unset_address() -> ClientAddress;

/// Headers marked secret keep their value or absence.
pub open(crate) spec fn same_secret_headers(
    before: Option<Arc<HttpExtension>>,
    after: Option<Arc<HttpExtension>>,
) -> bool {
    before is Some ==> after is Some && forall|name: String| is_marked(before->0.secret_headers, name)
        ==> #[trigger] after->0.request_headers@.get(name) == before->0.request_headers@.get(name)
}

/// The value inside a guard.
pub uninterp spec fn guarded<T>(guard: Guarded<T>) -> T;

/// The headers are the plugin's, except request headers marked secret.
/// Returning no slot changes nothing.
pub open(crate) spec fn takes_headers(
    before: Option<Arc<HttpExtension>>,
    after: Option<Arc<HttpExtension>>,
    returned: Option<Guarded<HttpExtension>>,
) -> bool {
    &&& returned is None ==> after == before
    &&& returned is Some ==> {
        &&& after is Some
        &&& after->0.response_headers@ == guarded(returned->0).response_headers@
        &&& forall|name: String| !is_marked(after->0.secret_headers, name)
            ==> #[trigger] after->0.request_headers@.get(name)
                == guarded(returned->0).request_headers@.get(name)
    }
}

/// Whether a returned hop has every field of the original but `from_cache`.
pub uninterp spec fn keeps_hop(before: DelegationHop, after: DelegationHop) -> bool;

/// `after` starts with the hops of `before`, and may add more.
pub open spec fn extends(before: Seq<DelegationHop>, after: Seq<DelegationHop>) -> bool {
    &&& before.len() <= after.len()
    &&& forall|i: int| 0 <= i < before.len() ==> keeps_hop(#[trigger] before[i], after[i])
}

/// The delegation slot of a request that has none.
pub uninterp spec fn empty_delegation() -> DelegationExtension;

/// The delegation slot a merge starts from.
pub open spec fn standing_delegation(slot: Option<Arc<DelegationExtension>>) -> DelegationExtension {
    if slot is Some { *slot->0 } else { empty_delegation() }
}

/// Any field added to the delegation slot later is the same. The fields named here
/// have their own rules.
pub open spec fn same_other_delegation(
    before: Option<Arc<DelegationExtension>>,
    after: Option<Arc<DelegationExtension>>,
) -> bool {
    match after {
        Some(after) => *after == (DelegationExtension {
            actor_subject_id: after.actor_subject_id,
            age_seconds: after.age_seconds,
            chain: after.chain,
            delegated: after.delegated,
            depth: after.depth,
            origin_subject_id: after.origin_subject_id,
            ..if before is Some { *before->0 } else { empty_delegation() }
        }),
        None => before is None,
    }
}

/// The slot is untouched, or its chain grew, its origin stayed once set, and its
/// depth and flag describe the new chain.
pub open(crate) spec fn keeps_chain(
    before: Option<Arc<DelegationExtension>>,
    after: Option<Arc<DelegationExtension>>,
) -> bool {
    after == before || {
        &&& after is Some
        &&& before is Some ==> extends(before->0.chain@, after->0.chain@)
        &&& before is Some && before->0.origin_subject_id is Some
            ==> after->0.origin_subject_id == before->0.origin_subject_id
        &&& describes_chain(*after->0)
    }
}

/// The depth and flag are those of the chain.
pub open(crate) spec fn describes_chain(slot: DelegationExtension) -> bool {
    &&& slot.depth == if slot.chain@.len() <= u32::MAX { slot.chain@.len() as int } else { u32::MAX as int }
    &&& slot.delegated == (slot.chain@.len() > 0)
}

/// The greater of two ages, or `standing` if they do not compare.
pub uninterp spec fn older_of(standing: f64, returned: f64) -> f64;

/// Whether `hop` says that `actor` delegated. Anyone may if nobody acted before.
pub open(crate) spec fn is_from(hop: DelegationHop, actor: Option<String>) -> bool {
    actor is Some ==> actor->0@ == hop.subject_id@
}

/// The chain is the plugin's. Without a new hop, the origin, actor and age stay.
/// With one, the origin is the plugin's if none was set, the actor is the plugin's
/// if it names one and the first new hop is from the actor before, and the age is
/// the older one.
/// Returning no slot, or a chain that does not extend the standing one, changes
/// nothing.
pub open(crate) spec fn takes_delegation(
    before: Option<Arc<DelegationExtension>>,
    after: Option<Arc<DelegationExtension>>,
    returned: Option<DelegationExtension>,
) -> bool {
    let standing = standing_delegation(before);
    let hops = standing.chain@.len() as int;
    if returned is None || !extends(standing.chain@, returned->0.chain@) {
        after == before
    } else {
        &&& after is Some
        &&& after->0.chain@ == returned->0.chain@
        &&& describes_chain(*after->0)
        &&& if returned->0.chain@.len() > hops {
            &&& after->0.origin_subject_id == if standing.origin_subject_id is Some {
                standing.origin_subject_id
            } else {
                returned->0.origin_subject_id
            }
            &&& after->0.actor_subject_id == if returned->0.actor_subject_id is Some
                && is_from(returned->0.chain@[hops], standing.actor_subject_id) {
                returned->0.actor_subject_id
            } else {
                standing.actor_subject_id
            }
            &&& after->0.age_seconds == older_of(standing.age_seconds, returned->0.age_seconds)
        } else {
            &&& after->0.origin_subject_id == standing.origin_subject_id
            &&& after->0.actor_subject_id == standing.actor_subject_id
            &&& after->0.age_seconds == standing.age_seconds
        }
    }
}

/// Whether `after` has every record of `before`, unchanged.
pub uninterp spec fn has_records_of(after: MetadataExtension, before: MetadataExtension) -> bool;

/// Published records stay, and more may be added.
pub(crate) open spec fn same_records(
    before: Option<Arc<MetadataExtension>>,
    after: Option<Arc<MetadataExtension>>,
) -> bool {
    before is Some ==> after is Some && has_records_of(*after->0, *before->0)
}

/// Equal keys are the same value and hash alike, and a clone equals its original.
pub open spec fn is_lawful_key<K: Eq + Hash>() -> bool {
    obeys_key_model::<K>() && obeys_concrete_eq::<K>()
}

/// `vstd` describes a map only if this holds.
pub(crate) broadcast proof fn a_map_holds_a_key_once<K: Eq + Hash, V>(map: &HashMap<K, V>)
    requires
        is_lawful_key::<K>(),
    ensures
        #![trigger hash_map_wf(map)]
        #![trigger hash_map_inv(map)]
        hash_map_inv(map),
{
    a_map_is_well_formed(map);
    reveal(obeys_concrete_eq);
}

/// Like [`a_map_holds_a_key_once`], for a set.
pub(crate) broadcast proof fn a_set_holds_a_value_once<K: Eq + Hash>(set: &HashSet<K>)
    requires
        is_lawful_key::<K>(),
    ensures
        #![trigger hash_set_wf(set)]
        #![trigger hash_set_inv(set)]
        hash_set_inv(set),
{
    a_set_is_well_formed(set);
    reveal(obeys_concrete_eq);
}

/// Looking up a `str` finds the `String` with the same text.
pub(crate) proof fn a_name_finds_its_string(names: Set<String>, name: &str)
    ensures
        includes(names, name@) == exists|held: String| #[trigger] names.contains(held)
            && name.eq_spec(<String as BorrowSpec<str>>::borrow_spec(&held)),
{
    broadcast use vstd::std_specs::borrow::group_borrow_axioms;
}

/// The entries that a loop reaches are those of `map`.
pub(crate) open spec fn visits<K, V>(entries: Seq<(&K, &V)>, map: Map<K, V>) -> bool {
    &&& forall|i: int| 0 <= i < entries.len() ==> map.contains_pair(*(#[trigger] entries[i]).0, *entries[i].1)
    &&& forall|key: K| #[trigger] map.contains_key(key)
        ==> exists|i: int| 0 <= i < entries.len() && *(#[trigger] entries[i]).0 == key
}

/// What `HashMap::iter` promises is enough for [`visits`].
pub(crate) proof fn a_loop_visits_every_entry<K, V>(entries: Seq<(&K, &V)>, map: Map<K, V>)
    requires
        entries.unref().to_set() == map.kv_pairs(),
    ensures
        visits(entries, map),
{
    assert forall|i: int| 0 <= i < entries.len() implies map.contains_pair(
        *(#[trigger] entries[i]).0,
        *entries[i].1,
    ) by {
        assert(entries.unref()[i] == (*entries[i].0, *entries[i].1));
        assert(entries.unref().to_set().contains((*entries[i].0, *entries[i].1)));
    }
    assert forall|key: K| #[trigger] map.contains_key(key) implies exists|i: int|
        0 <= i < entries.len() && *(#[trigger] entries[i]).0 == key by {
        assert(map.kv_pairs().contains((key, map[key])));
        let i = choose|i: int| 0 <= i < entries.unref().len() && entries.unref()[i] == (key, map[key]);
        assert(*entries[i].0 == key);
    }
}

/// A loop over a set's elements reaches each member, and nothing else.
pub(crate) proof fn a_loop_visits_every_member()
    ensures
        forall|seq: Seq<&String>, member: String| #[trigger] seq.unref().to_set().contains(member)
            <==> exists|i: int| 0 <= i < seq.len() && *#[trigger] seq[i] == member,
{
    assert forall|seq: Seq<&String>, member: String| #[trigger] seq.unref().to_set().contains(member)
        <==> exists|i: int| 0 <= i < seq.len() && *#[trigger] seq[i] == member by {
        if seq.unref().to_set().contains(member) {
            let i = choose|i: int| 0 <= i < seq.unref().len() && seq.unref()[i] == member;
            assert(*seq[i] == member);
        }
        if exists|i: int| 0 <= i < seq.len() && *#[trigger] seq[i] == member {
            let i = choose|i: int| 0 <= i < seq.len() && *#[trigger] seq[i] == member;
            assert(seq.unref()[i] == member);
        }
    }
}

} // verus!
