// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Decides and applies the extension changes a plugin returns.
//!
//! [`settle`] is the only way what a serial plugin returned reaches canonical
//! state. The executor holds that state as [`CanonicalExtensions`], which it can
//! read and not write. [`apply`] rejects an update that breaks a tier rule and
//! otherwise merges it field by field, under the [`Grants`] of the plugin that
//! returned it. Both are synchronous and do no I/O, so their rules can be tested
//! and proved without the executor around them.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::container::{Extensions, OwnedExtensions, chain_extends, is_untouched};
use super::delegation::DelegationExtension;
use super::guarded::Guarded;
use super::http::{HttpExtension, SecretHeaderProvenance};
use super::metadata::{CAP_FRAMEWORK_PUBLISH_METADATA, MetadataExtension};
use super::raw_credentials::{CAP_FRAMEWORK_WRITE_DELEGATED_TOKENS, RawCredentialsExtension};
use super::routing::{
    CAP_FRAMEWORK_NARROW_CREDENTIALS, CAP_WRITE_CANDIDATE_CONSTRAINT, CandidateConstraintExtension,
    CredentialConstraintExtension,
};
use super::security::{CAP_FRAMEWORK_PUBLISH_SESSION, ResolvedSession, SecurityExtension};
use crate::registry::PluginRef;

mod plumbing;
mod step;

use plumbing::{add_missing_tokens, copy_or_default, older};
pub(crate) use step::{CanonicalExtensions, Returned, settle};

#[cfg(verus)]
use proofs::*;
#[cfg(verus)]
use vstd::prelude::*;
#[cfg(verus)]
use vstd::std_specs::cmp::PartialEqSpec;
#[cfg(verus)]
use vstd::std_specs::iter::IteratorSpec;

#[cfg(verus)]
pub(super) mod proofs;
// Verus cannot read what the `tracing` macros expand to. This module hides the
// crate from the proof, which then takes logging to change nothing.
#[cfg(verus)]
mod tracing;
#[cfg(verus)]
mod trusted;

#[cfg(verus)]
verus! {

broadcast use {
    vstd::std_specs::hash::group_hash_axioms,
    proofs::a_map_holds_a_key_once,
    proofs::a_set_holds_a_value_once,
};

} // verus!

// -----------------------------------------------------------------------------
// Grants
// -----------------------------------------------------------------------------

/// What one plugin may change.
///
/// Always derived from the plugin's registration and declared capabilities,
/// never from the value it returned. A handler is free to build its
/// `OwnedExtensions` any way it likes, so what that value carries is a
/// statement about plumbing, not about permission.
#[derive(Clone, Copy, Debug, Default)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) struct Grants {
    /// Framework only: may add delegated tokens.
    pub(crate) add_delegated_tokens: bool,
    /// May append hops to the delegation chain.
    pub(crate) append_delegation: bool,
    /// May add security labels.
    pub(crate) append_labels: bool,
    /// Framework only: may narrow the credential constraint.
    pub(crate) narrow_credentials: bool,
    /// Framework only: may publish acquired metadata.
    pub(crate) publish_metadata: bool,
    /// Framework only: may publish the session it resolved.
    pub(crate) publish_session: bool,
    /// Sees security labels, so a missing label is a removal.
    pub(crate) read_labels: bool,
    /// May create or narrow the candidate constraint.
    pub(crate) write_candidate_constraint: bool,
    /// May write HTTP headers.
    pub(crate) write_headers: bool,
}

#[cfg_attr(verus, verus_verify)]
impl Grants {
    /// The grants of `plugin`, from its registration and trusted config alone.
    #[cfg_attr(verus, verus_spec(grants =>
        ensures
            grants == grants_of(*plugin),
    ))]
    pub(crate) fn of(plugin: &PluginRef) -> Self {
        granted(plugin.is_framework_registered(), plugin.capabilities())
    }
}

/// What a plugin with `capabilities` may change.
///
/// `is_framework` comes from the internal registration marker, which an
/// ordinary registration cannot create, so naming a framework capability is not
/// enough to hold it.
#[cfg_attr(verus, verus_spec(grants =>
    ensures
        grants.add_delegated_tokens
            == (is_framework && includes(capabilities@, "__framework_write_delegated_tokens"@)),
        grants.append_delegation == includes(capabilities@, "append_delegation"@),
        grants.append_labels == includes(capabilities@, "append_labels"@),
        grants.narrow_credentials
            == (is_framework && includes(capabilities@, "__framework_narrow_credentials"@)),
        grants.publish_metadata
            == (is_framework && includes(capabilities@, "__framework_publish_metadata"@)),
        grants.publish_session
            == (is_framework && includes(capabilities@, "__framework_publish_session"@)),
        grants.read_labels == includes(capabilities@, "read_labels"@),
        grants.write_candidate_constraint
            == includes(capabilities@, "write_candidate_constraint"@),
        grants.write_headers == includes(capabilities@, "write_headers"@),
))]
fn granted(is_framework: bool, capabilities: &HashSet<String>) -> Grants {
    Grants {
        add_delegated_tokens: is_framework
            && declares(capabilities, CAP_FRAMEWORK_WRITE_DELEGATED_TOKENS),
        append_delegation: declares(capabilities, "append_delegation"),
        append_labels: declares(capabilities, "append_labels"),
        narrow_credentials: is_framework
            && declares(capabilities, CAP_FRAMEWORK_NARROW_CREDENTIALS),
        publish_metadata: is_framework && declares(capabilities, CAP_FRAMEWORK_PUBLISH_METADATA),
        publish_session: is_framework && declares(capabilities, CAP_FRAMEWORK_PUBLISH_SESSION),
        read_labels: declares(capabilities, "read_labels"),
        write_candidate_constraint: declares(capabilities, CAP_WRITE_CANDIDATE_CONSTRAINT),
        write_headers: declares(capabilities, "write_headers"),
    }
}

/// The grants a direct caller of `Extensions::merge_owned` acts under.
///
/// That caller is a host merging a value it already trusts, so only the fields
/// with a write token are gated.
#[cfg_attr(verus, verus_spec(grants =>
    ensures
        grants.add_delegated_tokens,
        grants.append_delegation == (owned.delegation_write_token is Some),
        grants.append_labels == (owned.labels_write_token is Some),
        grants.write_candidate_constraint,
        grants.write_headers == (owned.http_write_token is Some),
))]
pub(super) fn granted_by_tokens(owned: &OwnedExtensions) -> Grants {
    Grants {
        add_delegated_tokens: true,
        append_delegation: owned.delegation_write_token.is_some(),
        append_labels: owned.labels_write_token.is_some(),
        narrow_credentials: false,
        publish_metadata: false,
        publish_session: false,
        read_labels: false,
        write_candidate_constraint: true,
        write_headers: owned.http_write_token.is_some(),
    }
}

#[cfg_attr(verus, verus_spec(declares =>
    ensures
        declares == includes(capabilities@, capability@),
))]
fn declares(capabilities: &HashSet<String>, capability: &str) -> bool {
    #[cfg(verus)]
    proof! {
        trusted::string_is_a_lawful_key();
        a_name_finds_its_string(capabilities@, capability);
    }
    capabilities.contains(capability)
}

// -----------------------------------------------------------------------------
// Decision
// -----------------------------------------------------------------------------

/// Why an update was refused. A refused update changes nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) enum Rejection {
    /// The candidate constraint changed without the capability.
    CandidateConstraint,
    /// The credential constraint changed outside the policy handler.
    CredentialConstraint,
    /// A delegated token was added outside the delegation path.
    DelegatedToken,
    /// An immutable slot was replaced or fabricated.
    ImmutableSlot,
    /// A label the plugin could see is missing.
    LabelRemoved,
}

impl Rejection {
    /// What the plugin did, phrased to follow its name in a log line.
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::CandidateConstraint => {
                "lacks `write_candidate_constraint` — attempted to modify the policy engine's \
                 routing constraint"
            },
            Self::CredentialConstraint => {
                "attempted to modify the set of credentials policy allows this request"
            },
            Self::DelegatedToken => {
                "attempted to add a delegated token outside the delegation path"
            },
            Self::ImmutableSlot => "violated immutable tier — modified an immutable extension slot",
            Self::LabelRemoved => "violated monotonic tier — removed a security label",
        }
    }
}

/// Check `returned` against `grants` and merge it into `current`.
///
/// # Errors
///
/// Returns the first broken rule, in which case `current` is unchanged.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is Err ==> *final(current) == *old(current),
        result is Err ==> may_refuse(*old(current), returned, grants),
        same_ungranted_slots(*old(current), *final(current)),
        same_identity(old(current).security, final(current).security),
        same_request_line(old(current).http, final(current).http),
        same_secret_headers(old(current).http, final(current).http),
        inbound(final(current).raw_credentials) == inbound(old(current).raw_credentials),
        same_other_credentials(old(current).raw_credentials, final(current).raw_credentials),
        delegated(old(current).raw_credentials).submap_of(delegated(final(current).raw_credentials)),
        !grants.add_delegated_tokens
            ==> delegated(final(current).raw_credentials) == delegated(old(current).raw_credentials),
        unmet(old(current).raw_credentials) ==> unmet(final(current).raw_credentials),
        keeps_chain(old(current).delegation, final(current).delegation),
        same_other_delegation(old(current).delegation, final(current).delegation),
        !grants.append_delegation ==> final(current).delegation == old(current).delegation,
        !grants.write_candidate_constraint ==> final(current).candidate_constraint == old(current).candidate_constraint,
        !grants.write_headers ==> final(current).http == old(current).http,
        !grants.narrow_credentials ==> final(current).credential_constraint == old(current).credential_constraint,
        !grants.publish_metadata ==> final(current).metadata == old(current).metadata,
        final(current).metadata == old(current).metadata
            || same_records(old(current).metadata, final(current).metadata),
        narrows(old(current).credential_constraint, final(current).credential_constraint),
        result is Ok && grants.append_delegation
            ==> takes_delegation(old(current).delegation, final(current).delegation, returned.delegation),
        result is Ok && grants.write_headers
            ==> takes_headers(old(current).http, final(current).http, returned.http),
        result is Ok && grants.narrow_credentials
            ==> applies(
                old(current).credential_constraint,
                final(current).credential_constraint,
                returned.credential_constraint,
            ),
        returned.metadata is None ==> final(current).metadata == old(current).metadata,
        result is Ok && grants.publish_metadata && returned.metadata is Some
            ==> final(current).metadata == returned.metadata,
        result is Ok && grants.add_delegated_tokens
            ==> adds_tokens(old(current).raw_credentials, final(current).raw_credentials, returned.raw_credentials),
        result is Ok ==> holds(final(current).custom, returned.custom),
        result is Ok ==> unmet(final(current).raw_credentials)
            == (unmet(old(current).raw_credentials) || unmet(returned.raw_credentials)),
        narrows_backends(old(current).candidate_constraint, final(current).candidate_constraint),
        result is Ok && grants.write_candidate_constraint
            ==> applies_backends(
                old(current).candidate_constraint,
                final(current).candidate_constraint,
                returned.candidate_constraint,
            ),
        labels(old(current).security).subset_of(labels(final(current).security)),
        !grants.append_labels ==> final(current).security == old(current).security,
        result is Ok && grants.append_labels ==> labels(final(current).security)
            == labels(old(current).security).union(returned_labels(returned.security)),
        result is Ok && grants.read_labels && old(current).security is Some && returned.security is Some
            ==> labels(old(current).security).subset_of(returned_labels(returned.security)),
))]
pub(super) fn apply(
    current: &mut Extensions,
    mut returned: OwnedExtensions,
    grants: Grants,
) -> Result<(), Rejection> {
    check(current, &returned, grants)?;

    if grants.narrow_credentials {
        current.credential_constraint = narrow_credentials(
            current.credential_constraint.take(),
            returned.credential_constraint.take(),
        );
    }

    let published = returned.metadata.take();
    merge(current, returned, grants);

    if grants.publish_metadata && published.is_some() {
        current.metadata = published;
    }
    Ok(())
}

#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is Ok && grants.read_labels && current.security is Some && returned.security is Some
            ==> labels(current.security).subset_of(returned_labels(returned.security)),
        result is Ok && grants.publish_metadata ==> same_records(current.metadata, returned.metadata),
        result is Err ==> may_refuse(*current, *returned, grants),
))]
fn check(
    current: &Extensions,
    returned: &OwnedExtensions,
    grants: Grants,
) -> Result<(), Rejection> {
    #[cfg(verus)]
    proof! {
        trusted::candidate_constraints_compare_by_value();
        trusted::credential_constraints_compare_by_value();
    }
    let metadata_allowed = if grants.publish_metadata {
        keeps_records(current.metadata.as_ref(), returned.metadata.as_ref())
    } else {
        is_untouched(current.metadata.as_ref(), returned.metadata.as_ref())
    };
    if !metadata_allowed || !current.validate_immutable_slots(returned) {
        return Err(Rejection::ImmutableSlot);
    }

    if grants.read_labels && removes_label(current, returned) {
        return Err(Rejection::LabelRemoved);
    }

    // Compared by value, not by `Arc` pointer, because these slots legitimately
    // round-trip through a fresh `Arc` on every merge.
    if !grants.write_candidate_constraint
        && !is_same_value(
            current.candidate_constraint.as_ref(),
            returned.candidate_constraint.as_ref(),
        )
    {
        return Err(Rejection::CandidateConstraint);
    }

    if !grants.narrow_credentials
        && !is_same_value(
            current.credential_constraint.as_ref(),
            returned.credential_constraint.as_ref(),
        )
    {
        return Err(Rejection::CredentialConstraint);
    }

    if !grants.add_delegated_tokens && adds_delegated_token(current, returned) {
        return Err(Rejection::DelegatedToken);
    }
    Ok(())
}

/// Whether `returned` has every published record, unchanged. It may add more.
#[cfg_attr(verus, verus_spec(keeps =>
    ensures
        keeps == (current is Some ==> returned is Some && has_records_of(**returned->0, **current->0)),
))]
fn keeps_records(
    current: Option<&Arc<MetadataExtension>>,
    returned: Option<&Arc<MetadataExtension>>,
) -> bool {
    match (current, returned) {
        (Some(current), Some(returned)) => current.is_kept_by(returned),
        (Some(_), None) => false,
        (None, _) => true,
    }
}

/// Whether a label in `current` is missing from `returned`. An absent slot is
/// not a removal.
#[cfg_attr(verus, verus_spec(removes =>
    ensures
        removes == (current.security is Some && returned.security is Some
            && !labels(current.security).subset_of(returned_labels(returned.security))),
))]
fn removes_label(current: &Extensions, returned: &OwnedExtensions) -> bool {
    #[cfg(verus)]
    proof! {
        trusted::string_is_a_lawful_key();
    }
    match (&current.security, &returned.security) {
        (Some(before), Some(after)) => !after.labels.is_superset(&before.labels),
        _ => false,
    }
}

/// Whether a plugin returned the constraint it was given, in any allocation.
#[cfg_attr(verus, verus_spec(same =>
    ensures
        T::obeys_eq_spec() ==> same == match (canonical, returned) {
            (Some(canonical), Some(returned)) => (**canonical).eq_spec(returned),
            (None, None) => true,
            _ => false,
        },
))]
fn is_same_value<T: PartialEq>(canonical: Option<&Arc<T>>, returned: Option<&T>) -> bool {
    canonical.map(Arc::as_ref) == returned
}

/// Whether `returned` holds a delegated token key that `current` does not.
/// Returning keys already present is an echo, not an addition.
#[cfg_attr(verus, verus_spec(adds =>
    ensures
        adds == !delegated(returned.raw_credentials).dom()
            .subset_of(delegated(current.raw_credentials).dom()),
))]
fn adds_delegated_token(current: &Extensions, returned: &OwnedExtensions) -> bool {
    let Some(offered) = returned.raw_credentials.as_deref() else {
        return false;
    };
    let Some(standing) = current.raw_credentials.as_deref() else {
        return !offered.delegated_tokens.is_empty();
    };

    #[cfg(verus)]
    proof! {
        trusted::delegation_key_is_a_lawful_key();
    }
    let offers = offered.delegated_tokens.iter();
    #[cfg(verus)]
    proof_decl! {
        let ghost entries = offers.remaining();
        a_loop_visits_every_entry(entries, offered.delegated_tokens@);
    }
    #[cfg_attr(verus, verus_spec(it =>
        invariant
            is_lawful_key::<DelegationKey>(),
            it.seq() == entries,
            visits(entries, delegated(returned.raw_credentials)),
            standing.delegated_tokens@ == delegated(current.raw_credentials),
            forall|i: int| 0 <= i < it.index@
                ==> standing.delegated_tokens@.contains_key(*(#[trigger] entries[i]).0),
    ))]
    for (key, _) in offers {
        if !standing.delegated_tokens.contains_key(key) {
            return true;
        }
    }
    false
}

// -----------------------------------------------------------------------------
// Merge
// -----------------------------------------------------------------------------

/// Set `security.session` and keep the rest of the slot. No session changes
/// nothing.
#[cfg_attr(verus, verus_spec(published =>
    ensures
        session is None ==> published == canonical,
        session is Some ==> published is Some && published->0.session == session,
        labels(published) == labels(canonical),
        same_other_security(canonical, published),
))]
fn publish_session(
    canonical: Option<Arc<SecurityExtension>>,
    session: Option<ResolvedSession>,
) -> Option<Arc<SecurityExtension>> {
    if session.is_none() {
        return canonical;
    }
    let mut published = copy_or_default(canonical);
    published.session = session;
    Some(Arc::new(published))
}

/// Merge `owned` into `current` field by field, taking only what `grants`
/// permits. See `Extensions::merge_owned` for why it is not a slot swap.
///
/// Each slot has a function that takes the canonical slot and returns its new
/// value, so merging one slot cannot reach another.
#[cfg_attr(verus, verus_spec(
    ensures
        same_ungranted_slots(*old(current), *final(current)),
        same_identity(old(current).security, final(current).security),
        same_request_line(old(current).http, final(current).http),
        same_secret_headers(old(current).http, final(current).http),
        inbound(final(current).raw_credentials) == inbound(old(current).raw_credentials),
        same_other_credentials(old(current).raw_credentials, final(current).raw_credentials),
        delegated(old(current).raw_credentials).submap_of(delegated(final(current).raw_credentials)),
        !grants.add_delegated_tokens
            ==> delegated(final(current).raw_credentials) == delegated(old(current).raw_credentials),
        unmet(old(current).raw_credentials) ==> unmet(final(current).raw_credentials),
        keeps_chain(old(current).delegation, final(current).delegation),
        same_other_delegation(old(current).delegation, final(current).delegation),
        !grants.append_delegation ==> final(current).delegation == old(current).delegation,
        !grants.write_candidate_constraint ==> final(current).candidate_constraint == old(current).candidate_constraint,
        !grants.write_headers ==> final(current).http == old(current).http,
        final(current).credential_constraint == old(current).credential_constraint,
        final(current).metadata == old(current).metadata,
        grants.append_delegation
            ==> takes_delegation(old(current).delegation, final(current).delegation, owned.delegation),
        grants.write_headers ==> takes_headers(old(current).http, final(current).http, owned.http),
        grants.add_delegated_tokens
            ==> adds_tokens(old(current).raw_credentials, final(current).raw_credentials, owned.raw_credentials),
        holds(final(current).custom, owned.custom),
        unmet(final(current).raw_credentials)
            == (unmet(old(current).raw_credentials) || unmet(owned.raw_credentials)),
        narrows_backends(old(current).candidate_constraint, final(current).candidate_constraint),
        grants.write_candidate_constraint
            ==> applies_backends(
                old(current).candidate_constraint,
                final(current).candidate_constraint,
                owned.candidate_constraint,
            ),
        !grants.append_labels ==> final(current).security == old(current).security,
        grants.append_labels ==> labels(final(current).security)
            == labels(old(current).security).union(returned_labels(owned.security)),
))]
pub(super) fn merge(current: &mut Extensions, owned: OwnedExtensions, grants: Grants) {
    if grants.write_headers {
        current.http = merge_http(current.http.take(), owned.http);
    }
    if grants.append_labels {
        current.security = merge_labels(current.security.take(), owned.security);
    }
    if grants.write_candidate_constraint {
        current.candidate_constraint = narrow_candidates(
            current.candidate_constraint.take(),
            owned.candidate_constraint,
        );
    }
    if grants.append_delegation {
        current.delegation = merge_delegation(current.delegation.take(), owned.delegation);
    }

    // `custom` is the Mutable tier with `AccessPolicy::Unrestricted` — no
    // capability gates it, so it merges without a grant. It is also the
    // only slot in that position, which is why it must not be able to drag
    // a gated slot along with it.
    current.custom = owned.custom.map(Arc::new);
    current.raw_credentials = merge_raw_credentials(
        current.raw_credentials.take(),
        owned.raw_credentials,
        grants.add_delegated_tokens,
    );
}

/// Fold the backend constraint a plugin returned onto the standing one. Leaving
/// the slot out does not lift the standing constraint.
#[cfg_attr(verus, verus_spec(narrowed =>
    ensures
        narrows_backends(canonical, narrowed),
        applies_backends(canonical, narrowed, narrower),
))]
fn narrow_candidates(
    canonical: Option<Arc<CandidateConstraintExtension>>,
    narrower: Option<CandidateConstraintExtension>,
) -> Option<Arc<CandidateConstraintExtension>> {
    let Some(narrower) = narrower else {
        return canonical;
    };
    let narrowed = match canonical {
        Some(standing) => standing.narrowed_by(&narrower),
        None => narrower,
    };
    Some(Arc::new(narrowed))
}

/// Narrow the credential set by what the policy handler returned. The
/// result only ever intersects, so a handler that dropped the slot leaves
/// the standing set in force.
#[cfg_attr(verus, verus_spec(narrowed =>
    ensures
        narrows(canonical, narrowed),
        applies(canonical, narrowed, narrower),
))]
fn narrow_credentials(
    canonical: Option<Arc<CredentialConstraintExtension>>,
    narrower: Option<CredentialConstraintExtension>,
) -> Option<Arc<CredentialConstraintExtension>> {
    let Some(narrower) = narrower else {
        return canonical;
    };
    let narrowed = match canonical {
        Some(standing) => standing.intersect(&narrower),
        None => narrower,
    };
    Some(Arc::new(narrowed))
}

/// Merge the `raw_credentials` slot: add minted tokens, keep the rest.
///
/// A `delegate(...)` step writes minted tokens and `delegation_unmet`
/// into the APL route handler's view, and they must reach the caller of
/// `invoke_named`. That view is capability-filtered, so a field the
/// plugin could not read is empty in it. A whole-slot swap would drop the
/// caller's inbound credentials the host needs to strip, so:
///
/// - `inbound_tokens` always keep their canonical value;
/// - `delegated_tokens` only gain entries, and only when `may_add` is set; an
///   existing key keeps its token;
/// - `delegation_unmet` can be set but never cleared.
#[cfg_attr(verus, verus_spec(merged =>
    ensures
        inbound(merged) == inbound(canonical),
        same_other_credentials(canonical, merged),
        delegated(canonical).submap_of(delegated(merged)),
        !may_add ==> delegated(merged) == delegated(canonical),
        may_add ==> adds_tokens(canonical, merged, owned),
        unmet(merged) == (unmet(canonical) || unmet(owned)),
))]
fn merge_raw_credentials(
    canonical: Option<Arc<RawCredentialsExtension>>,
    owned: Option<Arc<RawCredentialsExtension>>,
    may_add: bool,
) -> Option<Arc<RawCredentialsExtension>> {
    let Some(owned) = owned else {
        return canonical;
    };
    if is_same_slot(canonical.as_ref(), &owned) {
        return canonical;
    }

    let mut merged = copy_or_default(canonical);
    if may_add {
        add_missing_tokens(&mut merged.delegated_tokens, &owned.delegated_tokens);
    }
    merged.delegation_unmet = merged.delegation_unmet || owned.delegation_unmet;
    Some(Arc::new(merged))
}

#[cfg_attr(verus, verus_spec(same =>
    ensures
        same ==> canonical is Some && **canonical->0 == **owned,
))]
fn is_same_slot(
    canonical: Option<&Arc<RawCredentialsExtension>>,
    owned: &Arc<RawCredentialsExtension>,
) -> bool {
    match canonical {
        Some(canonical) => Arc::ptr_eq(canonical, owned),
        None => false,
    }
}

/// Merge the guarded `http` slot — header maps and the request line.
///
/// `write_headers` authorizes *headers*, which is what the capability is
/// named for. The request line (`method`, `path`, `query`, `host`, `scheme`) and the
/// response `status` are host-populated identity that policies gate on, so
/// they are always preserved from canonical state and never taken from
/// `owned`. `host` in particular must come from a validated authority (see
/// `HttpExtension`), which a plugin's return value is not.
#[cfg_attr(verus, verus_spec(merged =>
    ensures
        same_request_line(canonical, merged),
        same_secret_headers(canonical, merged),
        takes_headers(canonical, merged, owned),
))]
fn merge_http(
    canonical: Option<Arc<HttpExtension>>,
    owned: Option<Guarded<HttpExtension>>,
) -> Option<Arc<HttpExtension>> {
    let Some(owned) = owned else {
        return canonical;
    };
    let owned = owned.into_inner();

    // Without a canonical http slot there is no request line to preserve, so
    // the returned headers stand on their own.
    let mut merged = copy_or_default(canonical);
    merged.request_headers = merge_request_headers(&merged, owned.request_headers);
    merged.response_headers = owned.response_headers;
    Some(Arc::new(merged))
}

/// The headers to keep when a plugin returns `returned`.
///
/// A filtered copy carries markers; header writes cannot replace or remove an
/// engine-asserted credential. Provenance always comes from canonical state.
#[cfg_attr(verus, verus_spec(merged =>
    ensures
        forall|name: String| is_marked(canonical.secret_headers, name)
            ==> #[trigger] merged@.get(name) == canonical.request_headers@.get(name),
        forall|name: String| !is_marked(canonical.secret_headers, name)
            ==> #[trigger] merged@.get(name) == returned@.get(name),
))]
fn merge_request_headers(
    canonical: &HttpExtension,
    returned: HashMap<String, String>,
) -> HashMap<String, String> {
    let secrets = &canonical.secret_headers;
    if secrets.markers.is_empty() {
        return returned;
    }

    #[cfg(verus)]
    proof! {
        trusted::string_is_a_lawful_key();
    }

    let mut merged = HashMap::new();
    let writes = returned.iter();
    #[cfg(verus)]
    proof_decl! {
        let ghost entries = writes.remaining();
        a_loop_visits_every_entry(entries, returned@);
    }
    #[cfg_attr(verus, verus_spec(it =>
        invariant
            is_lawful_key::<String>(),
            it.seq() == entries,
            visits(entries, returned@),
            *secrets == canonical.secret_headers,
            forall|name: String| #[trigger] merged@.contains_key(name) <==> !is_marked(*secrets, name)
                && exists|i: int| 0 <= i < it.index@ && *(#[trigger] entries[i]).0 == name,
            forall|name: String| #[trigger] merged@.contains_key(name) ==> merged@[name] == returned@[name],
    ))]
    for (name, value) in writes {
        if !is_secret(secrets, name) {
            merged.insert(name.clone(), value.clone());
        }
    }
    #[cfg(verus)]
    proof_decl! { let ghost written = merged@; }

    let kept = canonical.request_headers.iter();
    #[cfg(verus)]
    proof_decl! {
        let ghost entries = kept.remaining();
        a_loop_visits_every_entry(entries, canonical.request_headers@);
    }
    #[cfg_attr(verus, verus_spec(it =>
        invariant
            is_lawful_key::<String>(),
            it.seq() == entries,
            visits(entries, canonical.request_headers@),
            *secrets == canonical.secret_headers,
            forall|name: String| !is_marked(*secrets, name)
                ==> (#[trigger] merged@.contains_key(name) <==> written.contains_key(name)),
            forall|name: String| !is_marked(*secrets, name) && #[trigger] merged@.contains_key(name)
                ==> merged@[name] == written[name],
            forall|name: String| is_marked(*secrets, name) ==> (#[trigger] merged@.contains_key(name)
                <==> exists|i: int| 0 <= i < it.index@ && *(#[trigger] entries[i]).0 == name),
            forall|name: String| is_marked(*secrets, name) && #[trigger] merged@.contains_key(name)
                ==> merged@[name] == canonical.request_headers@[name],
    ))]
    for (name, value) in kept {
        if is_secret(secrets, name) {
            merged.insert(name.clone(), value.clone());
        }
    }
    merged
}

#[cfg_attr(verus, verus_spec(secret =>
    ensures
        secret == secrets.markers@.contains_key(lower_case(name@)),
))]
fn is_secret(secrets: &SecretHeaderProvenance, name: &str) -> bool {
    #[cfg(verus)]
    proof! {
        trusted::string_is_a_lawful_key();
    }
    secrets.markers.contains_key(&name.to_ascii_lowercase())
}

/// Merge the `security` slot — labels only, and only as an append.
///
/// Labels are the Monotonic tier: `append_labels` permits growing the set
/// and nothing else. Folding returned labels into the canonical set makes
/// removal structurally impossible; it requires a `DeclassifierToken` no
/// plugin can construct.
///
/// Capability-aware laundering detection happens earlier in [`check`];
/// this layer cannot distinguish a filtered view from a removal attempt.
///
/// Every other field on the slot is Immutable in the tier model with
/// `write_cap: None` — `subject`, `auth_method`, `client`, `caller_workload`,
/// `this_workload`, `classification`, `objects`, `data`, `session`. The
/// executor publishes `session` separately, for the framework handler
/// only. The labels grant does not reach them, so they are preserved from
/// canonical state. Without this, `append_labels` alone would let a plugin
/// rewrite the authenticated subject and the auth method it was
/// authenticated by.
#[cfg_attr(verus, verus_spec(merged =>
    ensures
        same_identity(canonical, merged),
        labels(merged) == labels(canonical).union(returned_labels(owned)),
))]
fn merge_labels(
    canonical: Option<Arc<SecurityExtension>>,
    owned: Option<SecurityExtension>,
) -> Option<Arc<SecurityExtension>> {
    let Some(owned) = owned else {
        return canonical;
    };

    let mut merged = copy_or_default(canonical);

    #[cfg(verus)]
    proof! {
        trusted::string_is_a_lawful_key();
        proofs::a_loop_visits_every_member();
    }
    #[cfg(verus)]
    proof_decl! { let ghost start = merged.labels@; }

    let additions = owned.labels.as_set().iter();

    // Fold additions into canonical labels; never replace the set.
    #[cfg_attr(verus, verus_spec(it =>
        invariant
            is_lawful_key::<String>(),
            it.seq().unref().to_set() == owned.labels@,
            forall|k: String| #[trigger] merged.labels@.contains(k) <==> (start.contains(k)
                || exists|j: int| 0 <= j < it.index@ && *#[trigger] it.seq()[j] == k),
    ))]
    for label in additions {
        merged.labels.insert(label.clone());
    }
    #[cfg(verus)]
    proof! {
        assert(merged.labels@ =~= start.union(owned.labels@));
    }

    Some(Arc::new(merged))
}

/// Fold a returned delegation back in, as [`extended_delegation`] allows.
#[cfg_attr(verus, verus_spec(merged =>
    ensures
        keeps_chain(canonical, merged),
        same_other_delegation(canonical, merged),
        takes_delegation(canonical, merged, owned),
))]
fn merge_delegation(
    canonical: Option<Arc<DelegationExtension>>,
    owned: Option<DelegationExtension>,
) -> Option<Arc<DelegationExtension>> {
    let Some(owned) = owned else {
        return canonical;
    };
    match extended_delegation(canonical.as_ref(), owned) {
        Some(extended) => Some(Arc::new(extended)),
        None => canonical,
    }
}

/// The delegation after an update that returned `owned`, or `None` when the
/// update rewrites the chain and is dropped whole.
///
/// The chain is the Monotonic tier: a writer may append hops. A returned chain
/// must therefore *extend* the canonical one, same length or longer, with every
/// existing hop unchanged. A shortened or rewritten chain is a forged lineage:
/// dropping the hop that recorded a scope narrowing widens effective authority.
///
/// `depth` and `delegated` are recomputed from the merged chain rather than
/// taken from the writer, so it cannot claim a depth its chain does not have.
/// The other fields change only with a new hop, since policy decides on them:
///
/// - `origin_subject_id` is the chain's root identity, and is taken only when
///   canonical state has none.
/// - `actor_subject_id` is taken only when the writer names an actor and the
///   first new hop names the standing actor, if there is one, as the one who
///   delegated. The chain then still shows that actor. A writer that names no
///   actor leaves the standing one.
/// - `age_seconds` never falls, so a writer cannot make a chain look fresh. An
///   age that is not a number stays.
#[cfg_attr(verus, verus_spec(extended =>
    ensures
        extended is None <==> !extends(standing_delegation(slot(canonical)).chain@, owned.chain@),
        extended is Some ==> {
            &&& keeps_chain(slot(canonical), Some(Arc::new(extended->0)))
            &&& same_other_delegation(slot(canonical), Some(Arc::new(extended->0)))
            &&& takes_delegation(slot(canonical), Some(Arc::new(extended->0)), Some(owned))
        },
))]
pub(crate) fn extended_delegation(
    canonical: Option<&Arc<DelegationExtension>>,
    owned: DelegationExtension,
) -> Option<DelegationExtension> {
    let mut merged = copy_or_default(canonical.cloned());
    if !chain_extends(&merged.chain, &owned.chain) {
        return None;
    }
    if let Some(new_hop) = owned.chain.get(merged.chain.len()) {
        if merged.origin_subject_id.is_none() {
            merged.origin_subject_id = owned.origin_subject_id;
        }
        let names_the_actor = match &merged.actor_subject_id {
            Some(actor) => *actor == new_hop.subject_id,
            None => true,
        };
        if owned.actor_subject_id.is_some() && names_the_actor {
            merged.actor_subject_id = owned.actor_subject_id;
        }
        merged.age_seconds = older(merged.age_seconds, owned.age_seconds);
    }
    merged.chain = owned.chain;
    merged.depth = chain_depth(merged.chain.len());
    merged.delegated = !merged.chain.is_empty();
    Some(merged)
}

/// The depth of a chain with this many hops.
///
/// Saturating rather than wrapping: a chain long enough to overflow a `u32`
/// would have failed allocation long ago, but a wrapped depth reads as shallow,
/// and depth is what a `delegation.depth > N` rule tests. Saturating fails
/// closed.
#[cfg_attr(verus, verus_spec(depth =>
    ensures
        depth == if hops <= u32::MAX { hops as int } else { u32::MAX as int },
))]
fn chain_depth(hops: usize) -> u32 {
    u32::try_from(hops).unwrap_or(u32::MAX)
}

#[cfg(test)]
#[expect(clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use std::any::Any;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    use super::reference::Reference as _;
    use super::*;
    use crate::audit::{AttachedSink, AuditHandler};
    use crate::context::PluginContext;
    use crate::decision::{DecisionLog, PluginAction};
    use crate::error::{PluginError, PluginViolation};
    use crate::executor::{ErasedResultFields, Executor};
    use crate::extensions::container::is_same_hop;
    use crate::extensions::llm::LlmRequest;
    use crate::extensions::{
        AcquiredFacts, AuthorizationDetail, ClientAddress, ClientExtension, ClientTrustLevel,
        Credential, DataPolicy, DelegationHop, DelegationKey, DelegationMode, DelegationStrategy,
        KeyBinding, MetadataCacheDisposition, MonotonicSet, ObjectSecurityProfile, OnEmpty,
        RawDelegatedToken, RawInboundToken, RequestExtension, RetentionPolicy, SessionSource,
        SubjectExtension, SubjectType, TokenKind, TokenRole, WorkloadIdentity, WriteToken,
        filter_extensions,
    };
    use crate::hooks::payload::PluginPayload;
    use crate::http_hook::HttpPayload;
    use crate::identity::{IdentityPayload, TokenSource};
    use crate::plugin::{OnError, Plugin, PluginConfig, PluginMode};
    use crate::registry::{AnyHookHandler, HookEntry};
    use crate::trace_capture::capturing_body;

    #[test]
    fn framework_grants_need_the_registration_as_well_as_the_capability() {
        let capabilities = CAPABILITIES.iter().map(|&cap| cap.to_owned()).collect();

        let ordinary = granted(false, &capabilities);
        assert!(
            !(ordinary.add_delegated_tokens
                || ordinary.narrow_credentials
                || ordinary.publish_metadata
                || ordinary.publish_session),
            "an ordinary plugin that names them must not hold them: {ordinary:?}"
        );

        let framework = granted(true, &capabilities);
        assert!(
            framework.add_delegated_tokens
                && framework.narrow_credentials
                && framework.publish_metadata
                && framework.publish_session,
            "a framework handler holds the ones it declares: {framework:?}"
        );
    }

    #[test]
    fn a_capability_constant_holds_the_name_that_policies_use() {
        for (constant, name) in [
            (
                CAP_FRAMEWORK_NARROW_CREDENTIALS,
                "__framework_narrow_credentials",
            ),
            (
                CAP_FRAMEWORK_PUBLISH_METADATA,
                "__framework_publish_metadata",
            ),
            (
                CAP_FRAMEWORK_WRITE_DELEGATED_TOKENS,
                "__framework_write_delegated_tokens",
            ),
            (CAP_FRAMEWORK_PUBLISH_SESSION, "__framework_publish_session"),
            (CAP_WRITE_CANDIDATE_CONSTRAINT, "write_candidate_constraint"),
        ] {
            assert_eq!(constant, name);
        }
    }

    #[test]
    fn a_rejection_names_the_rule_that_was_broken() {
        for (rejection, rule) in [
            (Rejection::CandidateConstraint, "write_candidate_constraint"),
            (Rejection::CredentialConstraint, "credentials policy allows"),
            (Rejection::DelegatedToken, "delegated token"),
            (Rejection::ImmutableSlot, "immutable tier"),
            (Rejection::LabelRemoved, "removed a security label"),
        ] {
            let reason = rejection.reason();
            assert!(
                reason.contains(rule),
                "{rejection:?} must say why: {reason}"
            );
        }
    }

    #[test]
    fn updates_behave_as_they_did_in_the_executor() {
        let seen = RefCell::new(BTreeMap::<String, u32>::new());
        let config = Config {
            cases: 4096,
            source_file: Some(file!()),
            ..Config::default()
        };

        TestRunner::new(config)
            .run(
                &(state(), edits(), capabilities(), any::<bool>()),
                |(state, edits, capabilities, is_framework)| {
                    let before = state.build();
                    let view = filter_extensions(&before, &capabilities);
                    let grants = granted(is_framework, &capabilities);

                    let mut expected = before.clone();
                    let old = reference::apply(
                        &mut expected,
                        edits.apply_to(&view),
                        is_framework,
                        &capabilities,
                    );
                    let mut actual = before.clone();
                    let new = apply(&mut actual, edits.apply_to(&view), grants);

                    prop_assert_eq!(new, old, "the verdict must not change");
                    prop_assert_eq!(
                        snapshot(&actual),
                        snapshot(&expected),
                        "the merged state must not change"
                    );
                    if new.is_err() {
                        prop_assert_eq!(
                            snapshot(&actual),
                            snapshot(&before),
                            "a refused update changes nothing"
                        );
                    }

                    let mut seen = seen.borrow_mut();
                    *seen.entry(format!("{new:?}")).or_default() += 1;
                    if new.is_ok() {
                        for (name, held) in held(grants) {
                            *seen.entry(format!("{name} {held}")).or_default() += 1;
                        }
                    }
                    if let (Some(before), Some(after)) = (&before.delegation, &actual.delegation)
                        && let Some(hop) = after.chain.get(before.chain.len())
                        && let Some(actor) = &before.actor_subject_id
                    {
                        let is_from_actor = hop.subject_id == *actor;
                        *seen
                            .entry(format!("hop from the actor {is_from_actor}"))
                            .or_default() += 1;
                        if let Some((_, names_actor)) = edits.adds_hop {
                            *seen
                                .entry(format!("hop names an actor {names_actor}"))
                                .or_default() += 1;
                        }
                    }
                    Ok(())
                },
            )
            .expect("the old and new logic should agree");

        let mut wanted: Vec<String> = [
            Rejection::CandidateConstraint,
            Rejection::CredentialConstraint,
            Rejection::DelegatedToken,
            Rejection::ImmutableSlot,
            Rejection::LabelRemoved,
        ]
        .iter()
        .map(|rejection| format!("Err({rejection:?})"))
        .collect();
        for (name, _) in held(Grants::default()) {
            wanted.push(format!("{name} true"));
            wanted.push(format!("{name} false"));
        }
        wanted.push("hop from the actor true".to_owned());
        wanted.push("hop from the actor false".to_owned());
        wanted.push("hop names an actor true".to_owned());
        wanted.push("hop names an actor false".to_owned());
        let seen = seen.into_inner();
        for outcome in wanted {
            assert!(
                seen.contains_key(&outcome),
                "no generated case reached `{outcome}`: {seen:?}"
            );
        }
    }

    /// The proof covers [`settle`] and not the executor. This runs plugins that
    /// return anything at all through the executor, and works out what the
    /// request must hold from [`settle`] alone.
    #[test]
    fn the_executor_changes_a_request_only_as_settle_says() {
        let seen = RefCell::new(BTreeMap::<String, u32>::new());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("the runtime starts");
        let config = Config {
            cases: 4096,
            source_file: Some(file!()),
            ..Config::default()
        };

        TestRunner::new(config)
            .run(
                &(
                    state(),
                    proptest::collection::vec(scripted(), 1..4),
                    any::<bool>(),
                ),
                |(state, scripts, records_effects)| {
                    let before = state.build();
                    let entries: Vec<_> = scripts.into_iter().map(entry).collect();

                    let mut expected = CanonicalExtensions::new(before.clone());
                    prop_assert_eq!(snapshot(&expected), snapshot(&before));
                    let steps = expected_steps(&entries, &mut expected);
                    let (result, tasks) = runtime.block_on(async {
                        let entries: Vec<HookEntry> =
                            entries.iter().map(|(entry, _)| entry.clone()).collect();
                        let mut executor = Executor::default();
                        if records_effects {
                            let sink = AttachedSink::new(Arc::new(Unmoved), HashSet::new());
                            executor = executor.with_audit_handlers(vec![sink]);
                        }
                        executor
                            .execute(
                                &entries,
                                Box::new(IdentityPayload::new("token", TokenSource::Bearer)),
                                before.clone(),
                                None,
                                &tokio_util::task::TaskTracker::new(),
                            )
                            .await
                    });
                    drop(tasks);

                    let actual = result.modified_extensions.expect("the host gets them back");
                    prop_assert_eq!(snapshot(&actual), snapshot(&expected));
                    let recorded: Vec<String> = result
                        .decision_log
                        .steps()
                        .iter()
                        .take(steps.len())
                        .map(|step| action_name(&step.action))
                        .collect();
                    prop_assert_eq!(&recorded, &steps);

                    let mut seen = seen.borrow_mut();
                    for step in steps {
                        *seen.entry(step).or_default() += 1;
                    }
                    if result
                        .violation
                        .is_some_and(|v| v.reason.starts_with("no identity resolver"))
                    {
                        *seen.entry("declined".to_owned()).or_default() += 1;
                    }
                    if format!("{:?}", actual.security).contains("published-") {
                        *seen.entry("published".to_owned()).or_default() += 1;
                    }
                    Ok(())
                },
            )
            .expect("the executor should do what `settle` says");

        let seen = seen.into_inner();
        for outcome in [
            "Allowed",
            "Denied",
            "DenyIgnored",
            "Error",
            "ModifiedExtensions",
            "ModifiedPayload",
            "declined",
            "published",
        ] {
            assert!(
                seen.get(outcome).copied().unwrap_or_default() > 20,
                "too few cases reach `{outcome}`: {seen:?}"
            );
        }
    }

    /// A runtime that is shutting down drops a plugin's task before it ends.
    #[test]
    fn a_plugin_whose_task_is_lost_changes_nothing() {
        let stopped = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("the runtime starts")
            .handle()
            .clone();
        let _context = stopped.enter();

        TestRunner::new(Config {
            source_file: Some(file!()),
            ..Config::default()
        })
        .run(&(state(), scripted()), |(state, scripted)| {
            let before = state.build();
            let mode = scripted.config.mode;
            let (entry, _) = entry(scripted);

            let (result, tasks) = futures::executor::block_on(Executor::default().execute(
                &[entry],
                Box::new(HttpPayload),
                before.clone(),
                None,
                &tokio_util::task::TaskTracker::new(),
            ));
            drop(tasks);

            if matches!(
                mode,
                PluginMode::Sequential
                    | PluginMode::Transform
                    | PluginMode::Audit
                    | PluginMode::Concurrent
            ) {
                prop_assert!(
                    format!("{:?}", result.decision_log).contains("ended without a result"),
                    "the task was not lost: {:?}",
                    result.decision_log
                );
            }
            if matches!(mode, PluginMode::Sequential | PluginMode::Concurrent) {
                prop_assert!(!result.continue_processing, "a lost task must not allow");
            }
            let actual = result.modified_extensions.expect("the host gets them back");
            prop_assert_eq!(snapshot(&actual), snapshot(&before));
            Ok(())
        })
        .expect("a lost task should leave the request alone");
    }

    #[test]
    fn a_direct_merge_behaves_as_it_did() {
        let tokens = (any::<bool>(), any::<bool>(), any::<bool>());

        TestRunner::new(Config {
            cases: 1024,
            source_file: Some(file!()),
            ..Config::default()
        })
        .run(
            &(state(), edits(), tokens),
            |(state, edits, (http, labels, delegation))| {
                let before = state.build();
                let returned = || {
                    let mut owned = edits.apply_to(&before);
                    owned.http_write_token = http.then(WriteToken::new);
                    owned.labels_write_token = labels.then(WriteToken::new);
                    owned.delegation_write_token = delegation.then(WriteToken::new);
                    owned
                };

                let mut expected = before.clone();
                expected.old_merge_owned(returned());
                let mut actual = before.clone();
                actual.merge_owned(returned());

                prop_assert_eq!(snapshot(&actual), snapshot(&expected));
                Ok(())
            },
        )
        .expect("the old and new merge should agree");
    }

    #[test]
    fn publishing_a_session_keeps_every_other_security_field() {
        let before = SecurityExtension {
            auth_method: Some("jwt".to_owned()),
            caller_workload: Some(WorkloadIdentity::default()),
            classification: Some("internal".to_owned()),
            client: Some(ClientExtension::default()),
            data: HashMap::from([("salary".to_owned(), DataPolicy::default())]),
            labels: MonotonicSet::from_set(HashSet::from(["PII".to_owned()])),
            objects: HashMap::from([("hr".to_owned(), ObjectSecurityProfile::default())]),
            session: Some(ResolvedSession {
                audit_id: "earlier".to_owned(),
                source: SessionSource::Agent,
            }),
            subject: Some(SubjectExtension::default()),
            this_workload: Some(WorkloadIdentity::default()),
        };
        let resolved = ResolvedSession {
            audit_id: "resolved".to_owned(),
            source: SessionSource::Agent,
        };

        let published = publish_session(Some(Arc::new(before.clone())), Some(resolved.clone()));

        let mut after = published.as_deref().cloned().expect("the slot stays");
        assert_eq!(after.session, Some(resolved));
        after.session = before.session.clone();
        assert_eq!(format!("{after:?}"), format!("{before:?}"));
    }

    #[test]
    fn a_chain_too_long_to_count_has_the_greatest_depth() {
        for depth in [0, 3, 65, 300, 70_000, 1 << 31, u32::MAX] {
            let hops = usize::try_from(depth).expect("a `u32` fits");
            assert_eq!(chain_depth(hops), depth);
        }
        assert_eq!(chain_depth(usize::MAX), u32::MAX);
        for extra in [1, 2] {
            if let Ok(too_long) = usize::try_from(u64::from(u32::MAX) + extra) {
                assert_eq!(chain_depth(too_long), u32::MAX, "a wrap reads as shallow");
            }
        }
    }

    #[test]
    fn a_constraint_is_unchanged_when_its_value_is() {
        let eu = CandidateConstraintExtension {
            allow_regions: Some(vec!["eu".to_owned()]),
            custom: BTreeMap::from([("tier".to_owned(), "gold".to_owned())]),
            ..CandidateConstraintExtension::default()
        };
        let any = CandidateConstraintExtension::default();
        let standing = Arc::new(eu.clone());

        assert!(is_same_value(Some(&standing), Some(&eu)));
        assert!(!is_same_value(Some(&standing), Some(&any)));
        assert!(!is_same_value(Some(&standing), None));
        assert!(!is_same_value(None, Some(&eu)));
        assert!(is_same_value::<CandidateConstraintExtension>(None, None));

        let secret = CredentialConstraintExtension::new(["openai"]);
        let standing = Arc::new(secret.clone());
        assert!(is_same_value(Some(&standing), Some(&secret)));
        assert!(!is_same_value(
            Some(&standing),
            Some(&CredentialConstraintExtension::default())
        ));
        assert!(!is_same_value(Some(&standing), None));
        assert!(!is_same_value(None, Some(&secret)));
    }

    #[test]
    fn a_constraint_equals_one_with_the_same_value() {
        let backend = CandidateConstraintExtension {
            allow_models: Some(vec!["gpt-*".to_owned()]),
            deny_models: vec!["gpt-3".to_owned()],
            allow_regions: Some(vec!["eu".to_owned()]),
            allow_sites: Some(vec!["dub".to_owned()]),
            max_cost_tiers: vec!["low".to_owned()],
            custom: BTreeMap::from([("tier".to_owned(), "gold".to_owned())]),
            on_empty: OnEmpty::Fallback,
        };
        let secrets = CredentialConstraintExtension::new(["openai", "vault"]);

        assert_eq!(backend, backend.clone());
        assert_eq!(secrets, secrets.clone());
        assert_eq!(
            CandidateConstraintExtension::default(),
            CandidateConstraintExtension::default()
        );
        assert_eq!(
            CredentialConstraintExtension::default(),
            CredentialConstraintExtension::default()
        );
    }

    #[test]
    fn a_token_is_added_only_when_its_key_is_new() {
        let holding = |keys: &[DelegationKey]| Extensions {
            raw_credentials: Some(Arc::new(RawCredentialsExtension {
                delegated_tokens: keys.iter().map(|key| (key.clone(), full_token())).collect(),
                ..RawCredentialsExtension::default()
            })),
            ..Extensions::default()
        };

        let absent = Extensions::default();
        let current = holding(&[full_key()]);
        assert!(!adds_delegated_token(&current, &current.cow_copy()));
        assert!(!adds_delegated_token(&current, &holding(&[]).cow_copy()));
        assert!(!adds_delegated_token(&current, &absent.cow_copy()));
        assert!(adds_delegated_token(&absent, &current.cow_copy()));
        for other in other_keys() {
            let alone = holding(std::slice::from_ref(&other));
            for returned in [alone, holding(&[full_key(), other])] {
                assert!(adds_delegated_token(&current, &returned.cow_copy()));
            }
        }
    }

    #[test]
    fn a_slot_is_tampered_with_only_when_it_is_replaced_or_made_up() {
        type Copy = fn(&OwnedExtensions, &mut OwnedExtensions);
        let slots: [(&str, Copy); 9] = [
            ("agent", |from, to| {
                to.agent.clone_from(&from.agent);
            }),
            ("completion", |from, to| {
                to.completion.clone_from(&from.completion);
            }),
            ("framework", |from, to| {
                to.framework.clone_from(&from.framework);
            }),
            ("llm", |from, to| {
                to.llm.clone_from(&from.llm);
            }),
            ("llm_request", |from, to| {
                to.llm_request.clone_from(&from.llm_request);
            }),
            ("mcp", |from, to| {
                to.mcp.clone_from(&from.mcp);
            }),
            ("meta", |from, to| {
                to.meta.clone_from(&from.meta);
            }),
            ("provenance", |from, to| {
                to.provenance.clone_from(&from.provenance);
            }),
            ("request", |from, to| {
                to.request.clone_from(&from.request);
            }),
        ];
        let absent = Extensions::default();
        let current = every_ungranted_slot();
        let other = every_ungranted_slot().cow_copy();
        let original = current.cow_copy();
        assert!(current.validate_immutable_slots(&original));
        assert!(current.validate_immutable_slots(&absent.cow_copy()));

        for (name, copy) in slots {
            let mut alone = absent.cow_copy();
            copy(&original, &mut alone);
            assert!(
                current.validate_immutable_slots(&alone),
                "{name} is the original, and the rest are hidden"
            );
            assert!(
                !absent.validate_immutable_slots(&alone),
                "{name} is made up"
            );

            let mut replaced = current.cow_copy();
            copy(&other, &mut replaced);
            assert!(
                !current.validate_immutable_slots(&replaced),
                "{name} is replaced"
            );
        }

        let writable = Extensions {
            candidate_constraint: Some(Arc::default()),
            credential_constraint: Some(Arc::default()),
            custom: Some(Arc::default()),
            delegation: Some(Arc::default()),
            http: Some(Arc::default()),
            metadata: Some(Arc::default()),
            raw_credentials: Some(Arc::default()),
            security: Some(Arc::default()),
            ..Extensions::default()
        };
        let rewritten = Extensions {
            metadata: Some(Arc::default()),
            raw_credentials: Some(Arc::default()),
            ..Extensions::default()
        };
        for (before, after) in [
            (&writable, &rewritten),
            (&writable, &absent),
            (&absent, &writable),
        ] {
            assert!(
                before.validate_immutable_slots(&after.cow_copy()),
                "these slots have their own rules"
            );
        }

        let request = current.request.as_ref();
        assert!(is_untouched(request, None));
        assert!(is_untouched(request, request));
        assert!(!is_untouched(request, other.request.as_ref()));
        assert!(!is_untouched(None, request));
    }

    #[test]
    fn a_cloned_token_keeps_every_field() {
        for prefix in ["token ", ""] {
            let token = full_token().with_outbound_prefix(prefix);
            let RawDelegatedToken {
                token: secret,
                outbound_header,
                outbound_prefix,
                audience,
                scopes,
                expires_at,
            } = token.clone();

            assert_eq!(*secret, *token.token);
            assert_eq!(outbound_header, token.outbound_header);
            assert_eq!(outbound_prefix, prefix);
            assert_eq!(audience, token.audience);
            assert_eq!(scopes, token.scopes);
            assert_eq!(expires_at, token.expires_at);
        }
    }

    #[test]
    fn a_guard_opens_to_the_value_it_was_given() {
        assert_eq!(Guarded::new("value").into_inner(), "value");

        let mut guarded = Guarded::new("value");
        *guarded.write(&WriteToken::new()) = "written";
        assert_eq!(guarded.into_inner(), "written");
    }

    #[test]
    fn a_cloned_credentials_slot_keeps_every_token_and_the_flag() {
        fn fields(token: &RawInboundToken) -> (&str, &Credential, &TokenKind, Option<&str>) {
            (
                &token.token,
                &token.source,
                &token.kind,
                token.issuer.as_deref(),
            )
        }

        let source = Credential::Cookie {
            name: "session".to_owned(),
        };
        let mut inbound = RawInboundToken::new("in", source, TokenKind::Opaque);
        inbound.issuer = Some("https://issuer.example".to_owned());
        let roles = [
            TokenRole::User,
            TokenRole::CallerWorkload,
            TokenRole::Custom("partner".to_owned()),
        ];
        let minted = full_token().with_outbound_prefix("");
        let slot = RawCredentialsExtension {
            inbound_tokens: roles
                .iter()
                .map(|role| (role.clone(), inbound.clone()))
                .collect(),
            delegated_tokens: HashMap::from([(full_key(), minted.clone())]),
            delegation_unmet: true,
        };
        let cloned = slot.clone();

        assert_eq!(cloned.inbound_tokens.len(), roles.len());
        for role in &roles {
            assert_eq!(
                cloned.inbound_tokens.get(role).map(fields),
                Some(fields(&inbound)),
                "{role:?}"
            );
        }
        assert_eq!(
            format!("{:?}", cloned.delegated_tokens),
            format!("{:?}", slot.delegated_tokens)
        );
        let kept = cloned.delegated_tokens.get(&full_key());
        assert_eq!(kept.map(|token| &token.token), Some(&minted.token));
        assert!(cloned.delegation_unmet);
    }

    #[test]
    fn a_cloned_http_slot_keeps_every_field() {
        let header = |name: &str| HashMap::from([(name.to_owned(), "value".to_owned())]);
        let slot = HttpExtension {
            client_address: ClientAddress::parse("192.0.2.1"),
            host: Some("API".to_owned()),
            method: Some("POST".to_owned()),
            path: Some("/mcp".to_owned()),
            query: Some("a=b".to_owned()),
            request_headers: header("x-request"),
            response_headers: header("x-response"),
            scheme: Some("https".to_owned()),
            secret_headers: SecretHeaderProvenance {
                markers: header("x-secret"),
            },
            status: Some(200),
        };

        let cloned = slot.clone();
        assert!(
            !slot.client_address.is_unset(),
            "the fixture address parses"
        );
        assert!(cloned.client_address == slot.client_address);
        assert_eq!(cloned.host, slot.host);
        assert_eq!(cloned.method, slot.method);
        assert_eq!(cloned.path, slot.path);
        assert_eq!(cloned.query, slot.query);
        assert_eq!(cloned.request_headers, slot.request_headers);
        assert_eq!(cloned.response_headers, slot.response_headers);
        assert_eq!(cloned.scheme, slot.scheme);
        assert_eq!(cloned.secret_headers.markers, slot.secret_headers.markers);
        assert_eq!(cloned.status, slot.status);

        let headers = ["host", "x-forwarded-for", "x-forwarded-proto"];
        let bare = HttpExtension {
            request_headers: headers
                .map(|name| (name.to_owned(), "192.0.2.9".to_owned()))
                .into(),
            ..HttpExtension::default()
        }
        .clone();
        assert!(
            bare.client_address.is_unset()
                && bare.host.is_none()
                && bare.query.is_none()
                && bare.scheme.is_none(),
            "a header must not fill in the request line"
        );
    }

    #[test]
    fn a_cloned_security_slot_keeps_every_field() {
        let named = |name: &str| Some(name.to_owned());
        let claims = || HashMap::from([("claim".to_owned(), serde_json::json!(1))]);
        let list = |name: &str| vec![name.to_owned()];
        let set = |name: &str| HashSet::from([name.to_owned()]);
        let key_binding = || {
            Some(KeyBinding {
                method: "dpop".to_owned(),
                thumbprint: "print".to_owned(),
            })
        };
        let workload = |name: &str| WorkloadIdentity {
            attested_at: Some(at(1)),
            attestor: named("attestor"),
            client_id: named(name),
            key_binding: key_binding(),
            selectors: list("selector"),
            spiffe_id: named(name),
            trust_domain: named("example"),
        };
        let full = SecurityExtension {
            auth_method: named("jwt"),
            caller_workload: Some(workload("caller")),
            classification: named("internal"),
            client: Some(ClientExtension {
                authorized_audiences: list("audience"),
                authorized_scopes: list("scope"),
                claims: claims(),
                client_id: "client".to_owned(),
                client_name: named("name"),
                key_binding: key_binding(),
                permissions: list("permission"),
                roles: list("role"),
                teams: list("team"),
                trust_level: ClientTrustLevel::FirstParty,
            }),
            data: HashMap::from([(
                "salary".to_owned(),
                DataPolicy {
                    allowed_actions: Some(list("read")),
                    apply_labels: list("PII"),
                    denied_actions: list("export"),
                    retention: Some(RetentionPolicy {
                        delete_after: named("2030-01-01"),
                        max_age_seconds: Some(60),
                        policy: "session".to_owned(),
                    }),
                },
            )]),
            labels: MonotonicSet::from_set(set("PII")),
            objects: HashMap::from([(
                "hr".to_owned(),
                ObjectSecurityProfile {
                    data_scope: list("salary"),
                    managed_by: named("tool"),
                    permissions: list("read"),
                    trust_domain: named("example"),
                },
            )]),
            session: Some(ResolvedSession {
                audit_id: "audit".to_owned(),
                source: SessionSource::Agent,
            }),
            subject: Some(SubjectExtension {
                claims: claims(),
                id: named("alice"),
                key_binding: key_binding(),
                permissions: set("permission"),
                roles: set("role"),
                session_id: named("session"),
                subject_type: Some(SubjectType::User),
                teams: set("team"),
            }),
            this_workload: Some(workload("this")),
        };
        let only_caller = SecurityExtension {
            caller_workload: Some(workload("caller")),
            ..SecurityExtension::default()
        };
        let only_this = SecurityExtension {
            this_workload: Some(workload("this")),
            ..SecurityExtension::default()
        };

        for slot in [full, only_caller, only_this, SecurityExtension::default()] {
            assert_eq!(format!("{:?}", slot.clone()), format!("{slot:?}"));
        }
    }

    #[test]
    fn a_default_slot_is_empty() {
        let security = SecurityExtension::default();
        assert!(
            security.labels.as_set().is_empty(),
            "a slot created by a merge must start without labels"
        );
        assert!(
            security.subject.is_none()
                && security.client.is_none()
                && security.caller_workload.is_none()
                && security.this_workload.is_none()
                && security.auth_method.is_none()
                && security.classification.is_none()
                && security.session.is_none()
                && security.objects.is_empty()
                && security.data.is_empty(),
            "a slot created by a merge must not name anyone: {security:?}"
        );

        let http = HttpExtension::default();
        assert!(
            http.client_address.is_unset()
                && http.secret_headers.markers.is_empty()
                && http.request_headers.is_empty()
                && http.status.is_none()
                && http.method.is_none()
                && http.path.is_none()
                && http.query.is_none()
                && http.host.is_none()
                && http.scheme.is_none(),
            "a slot created by a merge must not describe a request"
        );

        let raw = RawCredentialsExtension::default();
        assert!(
            raw.inbound_tokens.is_empty()
                && raw.delegated_tokens.is_empty()
                && !raw.delegation_unmet,
            "a slot created by a merge must hold no credential"
        );
        assert_eq!(DelegationExtension::default().origin_subject_id, None);
    }

    #[test]
    fn a_default_delegation_slot_names_no_one() {
        let slot = DelegationExtension::default();
        assert!(slot.chain.is_empty());
        assert_eq!(slot.origin_subject_id, None);
        assert_eq!(slot.actor_subject_id, None);
    }

    #[test]
    fn the_older_age_is_the_greater_one() {
        for (standing, returned, age) in [
            (60.0, 90.0, 90.0),
            (60.0, 0.0, 60.0),
            (60.0, f64::NEG_INFINITY, 60.0),
            (60.0, f64::NAN, 60.0),
            (f64::NAN, 5.0, f64::NAN),
            (0.0, f64::INFINITY, f64::INFINITY),
        ] {
            let older = older(standing, returned);
            assert_eq!(older.to_bits(), f64::to_bits(age), "{standing} {returned}");
        }
    }

    #[test]
    fn a_cloned_delegation_slot_keeps_every_field() {
        let slot = DelegationExtension {
            actor_subject_id: Some("agent".to_owned()),
            age_seconds: 1.5,
            chain: vec![full_hop(), DelegationHop::default()],
            delegated: true,
            depth: 2,
            origin_subject_id: Some("alice".to_owned()),
        };

        assert_eq!(format!("{:?}", slot.clone()), format!("{slot:?}"));
    }

    #[test]
    fn a_hop_is_the_same_only_when_every_field_but_from_cache_is() {
        let audience = |audience: Option<&str>| DelegationHop {
            audience: audience.map(str::to_owned),
            ..full_hop()
        };
        let details = |authorization_details| DelegationHop {
            authorization_details,
            ..full_hop()
        };
        let scopes = |scopes: &[&str]| DelegationHop {
            scopes_granted: scopes.iter().map(|&scope| scope.to_owned()).collect(),
            ..full_hop()
        };
        let strategy = |strategy| DelegationHop {
            strategy,
            ..full_hop()
        };
        let subject = |subject_id: &str| DelegationHop {
            subject_id: subject_id.to_owned(),
            ..full_hop()
        };
        let subject_type = |subject_type| DelegationHop {
            subject_type,
            ..full_hop()
        };
        let timestamp = |timestamp| DelegationHop {
            timestamp,
            ..full_hop()
        };
        let ttl = |ttl_seconds| DelegationHop {
            ttl_seconds,
            ..full_hop()
        };
        let changed = [
            audience(None),
            audience(Some("crm")),
            details(Vec::new()),
            details(vec![AuthorizationDetail::default()]),
            scopes(&[]),
            scopes(&["read"]),
            scopes(&["read", "admin"]),
            scopes(&["read", "write", "admin"]),
            strategy(None),
            strategy(Some(DelegationStrategy::Custom("other".to_owned()))),
            strategy(Some(DelegationStrategy::Passthrough)),
            subject(""),
            subject("Alice"),
            subject("bob"),
            subject_type(None),
            subject_type(Some(SubjectType::Agent)),
            timestamp(at(5)),
            timestamp(at(9)),
            ttl(None),
            ttl(Some(1)),
            ttl(Some(600)),
        ];

        for other in &changed {
            assert!(!is_same_hop(&full_hop(), other), "rewritten to {other:?}");
            assert!(!is_same_hop(other, &full_hop()), "rewritten from {other:?}");
        }
        for from_cache in [false, true] {
            let cached = DelegationHop {
                from_cache,
                ..full_hop()
            };
            assert!(is_same_hop(&full_hop(), &cached), "it grants the same");
        }
    }

    #[test]
    fn an_arc_leads_to_the_value_it_holds() {
        let shared = Arc::new("kept".to_owned());
        let other = Arc::new("kept".to_owned());

        assert_eq!(*shared, "kept");
        assert_eq!(AsRef::<String>::as_ref(&shared), "kept");
        assert_eq!(
            Some(Arc::clone(&shared)).as_deref(),
            Some(&"kept".to_owned())
        );
        assert!(None::<Arc<String>>.as_deref().is_none());
        assert!(Arc::ptr_eq(&shared, &Arc::clone(&shared)));
        assert!(!Arc::ptr_eq(&shared, &other));
    }

    #[test]
    fn a_slot_is_copied_or_starts_empty() {
        let slot = Arc::new("kept".to_owned());

        assert_eq!(copy_or_default(Some(Arc::clone(&slot))), "kept");
        assert_eq!(*slot, "kept", "the canonical slot is left alone");
        assert_eq!(copy_or_default(Some(slot)), "kept", "nothing else holds it");
        assert_eq!(copy_or_default::<String>(None), "");
    }

    #[test]
    fn a_shared_slot_is_recognized_by_its_pointer() {
        let slot = Arc::new(RawCredentialsExtension::default());

        assert!(is_same_slot(Some(&slot), &Arc::clone(&slot)));
        assert!(!is_same_slot(None, &slot));
        assert!(
            !is_same_slot(Some(&slot), &Arc::new(RawCredentialsExtension::default())),
            "an equal value in another allocation is merged, not skipped"
        );
        let holding = Arc::new(RawCredentialsExtension {
            delegated_tokens: HashMap::from([(full_key(), full_token())]),
            delegation_unmet: true,
            ..RawCredentialsExtension::default()
        });
        assert!(!is_same_slot(Some(&holding), &Arc::new((*holding).clone())));
    }

    #[test]
    fn a_cloned_delegation_key_is_the_same_set_member() {
        let set = HashSet::from([full_key()]);

        assert_eq!(
            format!("{:?}", full_key().clone()),
            format!("{:?}", full_key())
        );
        assert!(set.contains(&full_key().clone()));
        for other in other_keys() {
            assert_ne!(full_key(), other);
            assert!(!set.contains(&other), "another key: {other:?}");
        }
    }

    proptest! {
        #[test]
        fn a_cloned_security_slot_keeps_its_labels(labels in labels()) {
            let slot = SecurityExtension {
                labels: MonotonicSet::from_set(labels.clone()),
                ..SecurityExtension::default()
            };

            let cloned = slot.clone();

            prop_assert_eq!(cloned.labels.as_set(), &labels);
        }

        #[test]
        fn a_cloned_slot_equals_its_original(state in state()) {
            let original = state.build();
            let cloned = Extensions {
                delegation: original.delegation.as_deref().cloned().map(Arc::new),
                http: original.http.as_deref().cloned().map(Arc::new),
                raw_credentials: original.raw_credentials.as_deref().cloned().map(Arc::new),
                security: original.security.as_deref().cloned().map(Arc::new),
                ..original.clone()
            };

            prop_assert_eq!(snapshot(&cloned), snapshot(&original));
        }

        #[test]
        fn a_map_finds_every_key_it_holds(
            standing in some_tokens(),
            added in some_tokens(),
            names in labels(),
        ) {
            let mut tokens = standing;
            tokens.extend(added);
            for tokens in [tokens.clone(), tokens] {
                for (key, token) in &tokens {
                    let found = tokens.get(&key.clone());
                    prop_assert_eq!(found.map(token_fields), Some(token_fields(token)));
                }
                let held = every_key().iter().filter(|key| tokens.contains_key(key)).count();
                prop_assert_eq!(held, tokens.len(), "each key is held once");
            }
            for names in [names.clone(), names] {
                prop_assert!(names.iter().all(|name| names.contains(name.as_str())));
                prop_assert_eq!(names.iter().collect::<BTreeSet<_>>().len(), names.len());
            }
        }

        #[test]
        fn a_minted_token_is_added_only_under_a_new_key(
            standing in some_tokens(),
            minted in some_tokens(),
        ) {
            let mut tokens = standing.clone();
            add_missing_tokens(&mut tokens, &minted);

            for key in every_key() {
                let expected = standing.get(&key).or_else(|| minted.get(&key));
                let actual = tokens.remove(&key);
                prop_assert_eq!(
                    actual.as_ref().map(token_fields),
                    expected.map(token_fields),
                    "{:?}", key
                );
            }
            prop_assert!(tokens.is_empty(), "no other key may appear: {tokens:?}");
        }

        #[test]
        fn a_cloned_string_is_the_same_set_member(text in any::<String>()) {
            let set = HashSet::from([text.clone()]);

            prop_assert!(set.contains(&text), "a clone must hash and compare alike");
            prop_assert!(!set.contains(&format!("{text}a")), "another string is another member");
        }

        #[test]
        fn showing_a_request_in_a_log_line_changes_nothing(state in state()) {
            let request = state.build();
            let before = snapshot(&request);

            let ((), events) = capturing_body(|| tracing::debug!(?request, "shown"));

            let lines = events.matching("request=Extensions {");
            prop_assert_eq!(lines.len(), 1, "the line must read the request");
            prop_assert_eq!(snapshot(&request), before);
        }

        #[test]
        fn a_name_finds_the_string_with_the_same_text(
            names in proptest::collection::hash_set("[ab_]{0,3}", 0..6),
            name in "[ab_]{0,3}",
        ) {
            let expected = names.iter().any(|held| held.as_str() == name);

            prop_assert_eq!(names.contains(name.as_str()), expected);
        }

        #[test]
        fn a_label_is_found_whatever_its_case(
            held in proptest::collection::hash_set("[aBÉé_]{0,3}", 0..6),
            label in "[AbÉé_]{0,3}",
        ) {
            let expected = held
                .iter()
                .any(|held| held.to_lowercase() == label.to_lowercase());

            prop_assert_eq!(MonotonicSet::from_set(held).has_label(&label), expected);
        }

        #[test]
        fn a_header_is_secret_when_its_lower_case_name_is_marked(
            marked in labels(),
            name in "[HhRrPpIi]{2,3}",
        ) {
            let secrets = SecretHeaderProvenance {
                markers: marked
                    .iter()
                    .map(|name| (name.to_ascii_lowercase(), "<secret>".to_owned()))
                    .collect(),
            };
            let expected = marked.contains(&name.to_ascii_uppercase());

            prop_assert_eq!(is_secret(&secrets, &name), expected);

            let unnamed = SecretHeaderProvenance {
                markers: HashMap::from([("x_key".to_owned(), String::new())]),
            };
            prop_assert!(is_secret(&unnamed, "X_Key"));
            prop_assert!(!is_secret(&unnamed, "X-Key"));
        }

        #[test]
        fn a_narrowed_constraint_allows_only_what_both_allow(set in labels(), other in labels()) {
            let both = CredentialConstraintExtension::new(set.clone())
                .intersect(&CredentialConstraintExtension::new(other.clone()));

            for secret in ["HR", "PII", "SECRET"] {
                prop_assert_eq!(both.allows(secret), set.contains(secret) && other.contains(secret));
            }

            let inexact = CredentialConstraintExtension::new(["OpenAI"])
                .intersect(&CredentialConstraintExtension::new(["openai", "*"]));
            prop_assert!(!inexact.allows("OpenAI") && !inexact.allows("openai"));
        }

        #[test]
        fn a_superset_holds_every_value(set in labels(), other in labels()) {
            let holds_all = other.iter().all(|label| set.contains(label));
            let set = MonotonicSet::from_set(set);

            prop_assert_eq!(set.is_superset(&MonotonicSet::from_set(other)), holds_all);
        }
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    fn every_ungranted_slot() -> Extensions {
        Extensions {
            agent: Some(Arc::default()),
            completion: Some(Arc::default()),
            framework: Some(Arc::default()),
            llm: Some(Arc::default()),
            llm_request: Some(LlmRequest::new(serde_json::json!({}))),
            mcp: Some(Arc::default()),
            meta: Some(Arc::default()),
            provenance: Some(Arc::default()),
            request: Some(Arc::default()),
            ..Extensions::default()
        }
    }

    const CAPABILITIES: [&str; 15] = [
        "append_delegation",
        "append_labels",
        "read_delegated_tokens",
        "read_delegation",
        "read_headers",
        "read_inbound_credentials",
        "read_labels",
        "read_metadata",
        "read_subject",
        "write_headers",
        CAP_FRAMEWORK_NARROW_CREDENTIALS,
        CAP_FRAMEWORK_PUBLISH_METADATA,
        CAP_FRAMEWORK_PUBLISH_SESSION,
        CAP_FRAMEWORK_WRITE_DELEGATED_TOKENS,
        CAP_WRITE_CANDIDATE_CONSTRAINT,
    ];

    fn capabilities() -> impl Strategy<Value = HashSet<String>> {
        proptest::collection::vec(any::<bool>(), CAPABILITIES.len()).prop_map(|held| {
            CAPABILITIES
                .iter()
                .zip(held)
                .filter(|(_, held)| *held)
                .map(|(&cap, _)| cap.to_owned())
                .collect()
        })
    }

    fn held(grants: Grants) -> [(&'static str, bool); 9] {
        [
            ("add_delegated_tokens", grants.add_delegated_tokens),
            ("append_delegation", grants.append_delegation),
            ("append_labels", grants.append_labels),
            ("narrow_credentials", grants.narrow_credentials),
            ("publish_metadata", grants.publish_metadata),
            ("publish_session", grants.publish_session),
            ("read_labels", grants.read_labels),
            (
                "write_candidate_constraint",
                grants.write_candidate_constraint,
            ),
            ("write_headers", grants.write_headers),
        ]
    }

    fn labels() -> impl Strategy<Value = HashSet<String>> {
        names(&["HR", "PII", "SECRET"])
            .prop_map(|names| names.into_iter().map(str::to_owned).collect())
    }

    type Names = BTreeSet<&'static str>;

    /// Some of `from`, so that states and edits often overlap.
    fn names(from: &'static [&'static str]) -> impl Strategy<Value = Names> {
        proptest::sample::subsequence(from, 0..=from.len())
            .prop_map(|names| names.into_iter().collect())
    }

    /// Contents for each mergeable slot, small enough that a returned value
    /// often collides with the canonical one.
    #[derive(Clone, Debug)]
    struct Slots {
        candidate: Option<Names>,
        chain: Option<(Vec<(u8, bool)>, Option<u8>, Option<u8>)>,
        credential: Option<Names>,
        custom: Option<Names>,
        http: Option<(BTreeMap<&'static str, u8>, Names, u8)>,
        metadata: Option<BTreeMap<&'static str, bool>>,
        raw: Option<(Option<u8>, BTreeMap<&'static str, u8>, bool)>,
        request: Option<u8>,
        security: Option<(Names, Option<u8>)>,
    }

    fn state() -> impl Strategy<Value = Slots> {
        const HEADERS: &[&str] = &["Authorization", "authorization", "X-Key", "x-trace"];
        let id = || 0..3_u8;
        let headers =
            proptest::collection::btree_map(proptest::sample::select(HEADERS), id(), 0..4);
        let tokens = proptest::collection::btree_map(
            proptest::sample::select(&["api", "db", "mail"][..]),
            id(),
            0..3,
        );
        let records = proptest::collection::btree_map(
            proptest::sample::select(&["geo", "risk"][..]),
            any::<bool>(),
            0..3,
        );
        let chain = proptest::collection::vec((0..2_u8, any::<bool>()), 0..4);

        (
            proptest::option::of(names(&["eu", "us"])),
            proptest::option::of((
                chain,
                proptest::option::of(id()),
                proptest::option::of(id()),
            )),
            proptest::option::of(names(&["anthropic", "openai"])),
            proptest::option::of(names(&["a", "b"])),
            proptest::option::of((headers, names(&["authorization", "x-key"]), id())),
            proptest::option::of(records),
            proptest::option::of((proptest::option::of(id()), tokens, any::<bool>())),
            proptest::option::of(id()),
            proptest::option::of((names(&["HR", "PII", "SECRET"]), proptest::option::of(id()))),
        )
            .prop_map(
                |(candidate, chain, credential, custom, http, metadata, raw, request, security)| {
                    Slots {
                        candidate,
                        chain,
                        credential,
                        custom,
                        http,
                        metadata,
                        raw,
                        request,
                        security,
                    }
                },
            )
    }

    fn at(seconds: i64) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(seconds, 0).expect("a small timestamp is valid")
    }

    fn full_hop() -> DelegationHop {
        DelegationHop {
            audience: Some("hr".to_owned()),
            authorization_details: vec![AuthorizationDetail {
                actions: Some(vec!["read".to_owned()]),
                ..AuthorizationDetail::default()
            }],
            from_cache: true,
            scopes_granted: vec!["read".to_owned(), "write".to_owned()],
            strategy: Some(DelegationStrategy::Custom("own".to_owned())),
            subject_id: "alice".to_owned(),
            subject_type: Some(SubjectType::User),
            timestamp: at(5) + chrono::Duration::nanoseconds(5),
            ttl_seconds: Some(60),
        }
    }

    fn full_key() -> DelegationKey {
        DelegationKey::new(
            DelegationMode::AsClient,
            "hr",
            vec!["write".to_owned(), "read".to_owned()],
        )
        .with_client_id(Some("client".to_owned()))
        .with_delegator_name("delegator")
        .with_subject_id("alice")
        .with_target_name("target")
        .with_workload_id(Some("workload".to_owned()))
    }

    /// Keys that differ from [`full_key`] in one field each.
    fn other_keys() -> [DelegationKey; 10] {
        [
            DelegationKey {
                scopes: vec!["read".to_owned(), "write".to_owned()],
                ..full_key()
            },
            full_key().with_subject_id(""),
            DelegationKey {
                audience: "HR".to_owned(),
                ..full_key()
            },
            DelegationKey {
                mode: DelegationMode::OnBehalfOfUser,
                ..full_key()
            },
            DelegationKey {
                scopes: Vec::new(),
                ..full_key()
            },
            full_key().with_client_id(None),
            full_key().with_delegator_name("other"),
            full_key().with_subject_id("bob"),
            full_key().with_target_name("other"),
            full_key().with_workload_id(None),
        ]
    }

    fn every_key() -> Vec<DelegationKey> {
        other_keys().into_iter().chain([full_key()]).collect()
    }

    /// A map that holds some of [`every_key`], each with one of a few tokens.
    fn some_tokens() -> impl Strategy<Value = HashMap<DelegationKey, RawDelegatedToken>> {
        let slot = proptest::option::of(0_i64..4);
        proptest::collection::vec(slot, every_key().len()).prop_map(|numbers| {
            let entries = every_key().into_iter().zip(numbers);
            entries
                .filter_map(|(key, number)| Some((key, numbered_token(number?))))
                .collect()
        })
    }

    /// Every field, with the secret that `Debug` hides.
    fn token_fields(token: &RawDelegatedToken) -> (&str, &str, &str, &str, &[String], String) {
        let RawDelegatedToken {
            token,
            outbound_header,
            outbound_prefix,
            audience,
            scopes,
            expires_at,
        } = token;
        (
            token,
            outbound_header,
            outbound_prefix,
            audience,
            scopes,
            expires_at.to_string(),
        )
    }

    fn numbered_token(number: i64) -> RawDelegatedToken {
        RawDelegatedToken::new(
            format!("minted-{number}"),
            format!("x-key-{number}"),
            format!("audience-{number}"),
            (0..number)
                .map(|scope| format!("scope-{number}-{scope}"))
                .collect(),
            at(number) + chrono::Duration::nanoseconds(number),
        )
        .with_outbound_prefix(if number == 0 {
            String::new()
        } else {
            format!("Prefix{number} ")
        })
    }

    fn full_token() -> RawDelegatedToken {
        RawDelegatedToken::new(
            "minted",
            "x-upstream-key",
            "hr",
            vec!["read".to_owned(), "write".to_owned()],
            at(7) + chrono::Duration::nanoseconds(7),
        )
    }

    fn token_key(audience: &str) -> DelegationKey {
        DelegationKey::new(DelegationMode::OnBehalfOfUser, audience, Vec::new())
    }

    impl Slots {
        fn build(&self) -> Extensions {
            Extensions {
                candidate_constraint: self.candidate.as_ref().map(|regions| {
                    Arc::new(CandidateConstraintExtension {
                        allow_regions: Some(regions.iter().map(|&r| r.to_owned()).collect()),
                        ..Default::default()
                    })
                }),
                credential_constraint: self.credential.as_ref().map(|allowed| {
                    Arc::new(CredentialConstraintExtension::new(allowed.iter().copied()))
                }),
                custom: self.custom.as_ref().map(|keys| {
                    Arc::new(
                        keys.iter()
                            .map(|&key| (key.to_owned(), serde_json::json!(key)))
                            .collect(),
                    )
                }),
                delegation: self.chain.as_ref().map(|(chain, origin, actor)| {
                    Arc::new(DelegationExtension {
                        chain: chain
                            .iter()
                            .map(|(id, from_cache)| DelegationHop {
                                subject_id: format!("hop-{id}"),
                                timestamp: at(0),
                                from_cache: *from_cache,
                                ..Default::default()
                            })
                            .collect(),
                        depth: 7,
                        origin_subject_id: origin.map(|id| format!("origin-{id}")),
                        actor_subject_id: actor.map(|id| format!("hop-{id}")),
                        delegated: chain.is_empty(),
                        age_seconds: actor.map_or(0.0, f64::from),
                    })
                }),
                http: self.http.as_ref().map(|(headers, secrets, line)| {
                    let headers: HashMap<String, String> = headers
                        .iter()
                        .map(|(&name, value)| (name.to_owned(), format!("v{value}")))
                        .collect();
                    let mut http = HttpExtension {
                        request_headers: headers.clone(),
                        response_headers: headers,
                        status: Some(200 + u16::from(*line)),
                        method: Some(format!("M{line}")),
                        path: Some(format!("/{line}")),
                        ..Default::default()
                    };
                    http.secret_headers.markers = secrets
                        .iter()
                        .map(|&name| (name.to_owned(), "<secret>".to_owned()))
                        .collect();
                    Arc::new(http)
                }),
                metadata: self.metadata.as_ref().and_then(|records| {
                    let mut holder = Extensions::default();
                    for (&name, value) in records {
                        let facts = AcquiredFacts::success(
                            serde_json::json!(value),
                            at(0),
                            MetadataCacheDisposition::Disabled,
                        );
                        holder
                            .install_metadata(name, "test/source", facts)
                            .expect("a generated record is valid");
                    }
                    holder.metadata
                }),
                raw_credentials: self.raw.as_ref().map(|(inbound, tokens, unmet)| {
                    let mut raw = RawCredentialsExtension {
                        delegation_unmet: *unmet,
                        ..Default::default()
                    };
                    if let Some(id) = inbound {
                        let source = Credential::Header {
                            name: "Authorization".to_owned(),
                        };
                        let token =
                            RawInboundToken::new(format!("in-{id}"), source, TokenKind::Jwt);
                        raw.inbound_tokens.insert(TokenRole::User, token);
                    }
                    for (&audience, id) in tokens {
                        let token = RawDelegatedToken::new(
                            format!("out-{id}"),
                            "Authorization",
                            audience,
                            Vec::new(),
                            at(0),
                        );
                        raw.delegated_tokens.insert(token_key(audience), token);
                    }
                    Arc::new(raw)
                }),
                request: self.request.map(|id| {
                    Arc::new(RequestExtension {
                        request_id: Some(format!("r{id}")),
                        ..Default::default()
                    })
                }),
                security: self.security.as_ref().map(|(labels, subject)| {
                    let mut security = SecurityExtension {
                        auth_method: subject.map(|id| format!("auth-{id}")),
                        subject: subject.map(|id| SubjectExtension {
                            id: Some(format!("s{id}")),
                            ..Default::default()
                        }),
                        ..Default::default()
                    };
                    for &label in labels {
                        security.add_label(label);
                    }
                    Arc::new(security)
                }),
                ..Default::default()
            }
        }
    }

    /// Which slots a plugin replaces. The rest keep what its view held.
    #[derive(Clone, Debug)]
    struct Edits {
        /// Whether the plugin adds a hop to the chain that it was given, whether
        /// that hop comes from the actor, and whether the plugin names a new actor.
        adds_hop: Option<(bool, bool)>,
        /// Which of the slots that no plugin may change is filled in.
        intrudes: Option<u8>,
        replaced: Vec<bool>,
        with: Slots,
    }

    /// Each slot is usually left alone, so that a later check is not always
    /// hidden behind an earlier rejection.
    fn edits() -> impl Strategy<Value = Edits> {
        let replaced = proptest::collection::vec(proptest::bool::weighted(0.25), 9);
        let intrudes = proptest::option::weighted(0.1, 0..8_u8);
        let adds_hop = proptest::option::weighted(0.75, any::<(bool, bool)>());
        (adds_hop, intrudes, replaced, state()).prop_map(|(adds_hop, intrudes, replaced, with)| {
            Edits {
                adds_hop,
                intrudes,
                replaced,
                with,
            }
        })
    }

    impl Edits {
        fn apply_to(&self, view: &Extensions) -> OwnedExtensions {
            let mut owned = view.cow_copy();
            let with = self.with.build().cow_copy();
            let mut replaced = self.replaced.iter().copied();
            let mut next = || replaced.next().unwrap_or_default();

            if next() {
                owned.candidate_constraint = with.candidate_constraint;
            }
            if next() {
                owned.credential_constraint = with.credential_constraint;
            }
            if next() {
                owned.custom = with.custom;
            }
            if next() {
                owned.delegation = with.delegation;
            }
            if next() {
                owned.http = with.http;
            }
            if next() {
                owned.metadata = with.metadata;
            }
            if next() {
                owned.raw_credentials = with.raw_credentials;
            }
            if next() {
                owned.request = with.request;
            }
            if next() {
                owned.security = with.security;
            }
            if let (Some((from_actor, names_actor)), Some(delegation)) =
                (self.adds_hop, &mut owned.delegation)
            {
                let actor = delegation.actor_subject_id.clone().filter(|_| from_actor);
                delegation.chain.push(DelegationHop {
                    subject_id: actor.unwrap_or_else(|| "hop-other".to_owned()),
                    timestamp: at(0),
                    ..Default::default()
                });
                delegation.actor_subject_id = names_actor.then(|| "hop-new".to_owned());
            }
            match self.intrudes {
                Some(0) => owned.agent = Some(Arc::default()),
                Some(1) => owned.completion = Some(Arc::default()),
                Some(2) => owned.framework = Some(Arc::default()),
                Some(3) => owned.llm = Some(Arc::default()),
                Some(4) => owned.llm_request = Some(LlmRequest::new(serde_json::Value::Null)),
                Some(5) => owned.mcp = Some(Arc::default()),
                Some(6) => owned.meta = Some(Arc::default()),
                Some(7) => owned.provenance = Some(Arc::default()),
                _ => {},
            }
            owned
        }
    }

    /// A plugin that returns its view with `edits`.
    #[derive(Clone, Debug)]
    struct Scripted {
        allows: bool,
        config: PluginConfig,
        edits: Option<Edits>,
        ending: Ending,
        is_framework: bool,
        payload: Option<Rewrite>,
        session: Option<ResolvedSession>,
        violation: Option<&'static str>,
    }

    #[derive(Clone, Copy, Debug)]
    enum Rewrite {
        Http,
        Identity { declines: bool, resolves: bool },
    }

    impl Rewrite {
        fn build(self) -> Box<dyn PluginPayload> {
            let Self::Identity { declines, resolves } = self else {
                return Box::new(HttpPayload);
            };
            let mut identity = IdentityPayload::new("token", TokenSource::Bearer);
            if declines {
                identity.mark_credential_declined(TokenRole::User);
            }
            identity.subject = resolves.then(|| SubjectExtension {
                id: Some("resolved".to_owned()),
                ..Default::default()
            });
            Box::new(identity)
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Ending {
        Returns,
        ReturnsAnotherType,
        Fails,
        Panics,
        NeverEnds,
    }

    fn scripted() -> impl Strategy<Value = Scripted> {
        const MODES: &[PluginMode] = &[
            PluginMode::Sequential,
            PluginMode::Transform,
            PluginMode::Sequential,
            PluginMode::Transform,
            PluginMode::Audit,
            PluginMode::Concurrent,
            PluginMode::FireAndForget,
        ];
        let ending = prop_oneof![
            12 => Just(Ending::Returns),
            1 => Just(Ending::ReturnsAnotherType),
            1 => Just(Ending::Fails),
            1 => Just(Ending::Panics),
            1 => Just(Ending::NeverEnds),
        ];
        let payload = proptest::option::of(prop_oneof![
            Just(Rewrite::Http),
            any::<(bool, bool)>()
                .prop_map(|(declines, resolves)| Rewrite::Identity { declines, resolves }),
        ]);
        // One code that only a plugin uses, and those that the executor gives.
        let codes = [
            "scripted",
            "auth.unrecognized_credential",
            "executor_invariant",
            "plugin_deny",
            "plugin_error",
            "plugin_panic",
            "plugin_timeout",
        ];
        let violation = proptest::option::of(proptest::sample::select(codes.to_vec()));
        let on_error =
            proptest::sample::select(&[OnError::Fail, OnError::Ignore, OnError::Disable][..]);
        (
            (proptest::bool::weighted(0.8), payload, violation),
            capabilities(),
            proptest::sample::select(MODES),
            proptest::option::weighted(0.9, edits()),
            any::<bool>(),
            proptest::option::of(0..3_u8),
            (ending, on_error),
        )
            .prop_map(
                |(
                    (allows, payload, violation),
                    capabilities,
                    mode,
                    edits,
                    is_framework,
                    session,
                    (ending, on_error),
                )| Scripted {
                    allows,
                    config: PluginConfig {
                        name: "scripted".to_owned(),
                        capabilities,
                        mode,
                        on_error,
                        ..Default::default()
                    },
                    edits,
                    ending,
                    payload,
                    violation,
                    is_framework,
                    session: session.map(|id| ResolvedSession {
                        audit_id: format!("published-{id}"),
                        source: SessionSource::Agent,
                    }),
                },
            )
    }

    impl Scripted {
        fn returns(&self, view: &Extensions) -> Returned {
            Returned {
                allows: self.allows,
                extensions: self.edits.as_ref().map(|edits| edits.apply_to(view)),
                session: self.session.clone(),
            }
        }
    }

    /// A sink that ignores what it is told.
    struct Unmoved;

    #[async_trait::async_trait]
    impl AuditHandler for Unmoved {
        async fn handle(&self, _: &dyn PluginPayload, _: &Extensions, _: &DecisionLog) {}
    }

    impl Plugin for Scripted {
        fn config(&self) -> &PluginConfig {
            &self.config
        }
    }

    #[async_trait::async_trait]
    impl AnyHookHandler for Scripted {
        async fn invoke(
            &self,
            _payload: &dyn PluginPayload,
            extensions: &Extensions,
            _ctx: &mut PluginContext,
        ) -> Result<Box<dyn Any + Send + Sync>, Box<PluginError>> {
            match self.ending {
                Ending::Returns => {},
                Ending::ReturnsAnotherType => return Ok(Box::new("not a result")),
                Ending::Fails => {
                    return Err(Box::new(PluginError::Config {
                        message: "the plugin failed".to_owned(),
                    }));
                },
                Ending::Panics => panic!("the plugin panicked"),
                Ending::NeverEnds => std::future::pending().await,
            }
            let returned = self.returns(extensions);
            Ok(Box::new(ErasedResultFields {
                continue_processing: returned.allows,
                modified_payload: self.payload.map(Rewrite::build),
                modified_extensions: returned.extensions,
                violation: self
                    .violation
                    .map(|code| PluginViolation::new(code, "a reason")),
                published_session: returned.session,
            }))
        }

        fn hook_type_name(&self) -> &'static str {
            "test_hook"
        }
    }

    fn entry(scripted: Scripted) -> (HookEntry, Scripted) {
        let plugin = Arc::new(scripted.clone());
        let config = scripted.config.clone();
        let plugin_ref = if scripted.is_framework {
            PluginRef::new_framework(plugin.clone(), config)
        } else {
            PluginRef::new(plugin.clone(), config)
        };
        let entry = HookEntry {
            plugin_ref: Arc::new(plugin_ref),
            handler: plugin,
        };
        (entry, scripted)
    }

    /// Run the sequential plugins and then the transforming ones on `canonical`.
    /// Return what the decision log must say about each.
    fn expected_steps(
        entries: &[(HookEntry, Scripted)],
        canonical: &mut CanonicalExtensions,
    ) -> Vec<String> {
        let mut steps = Vec::new();
        for mode in [PluginMode::Sequential, PluginMode::Transform] {
            for (entry, scripted) in entries.iter().filter(|(_, s)| s.config.mode == mode) {
                let blocks = mode == PluginMode::Sequential;
                // The hook's payload is an identity one, so a plugin that goes on
                // with an HTTP payload returns one of another type and fails.
                let fails = scripted.ending != Ending::Returns
                    || (scripted.allows && matches!(scripted.payload, Some(Rewrite::Http)));
                let (action, stops) = if fails {
                    let stops = blocks && scripted.config.on_error == OnError::Fail;
                    ("Error", stops)
                } else {
                    let view = filter_extensions(canonical, &scripted.config.capabilities);
                    let settled =
                        settle(canonical, scripted.returns(&view), &entry.plugin_ref, true);
                    match scripted.allows {
                        false if blocks => ("Denied", true),
                        false => ("DenyIgnored", false),
                        true if scripted.payload.is_some() => ("ModifiedPayload", false),
                        true if settled == Ok(true) => ("ModifiedExtensions", false),
                        true => ("Allowed", false),
                    }
                };
                steps.push(action.to_owned());
                if stops {
                    return steps;
                }
            }
        }
        steps
    }

    fn action_name(action: &PluginAction) -> String {
        let shown = format!("{action:?}");
        shown
            .split('(')
            .next()
            .map(str::to_owned)
            .unwrap_or_default()
    }

    /// Everything an update could change, in a form that compares by value.
    fn snapshot(ext: &Extensions) -> BTreeMap<&'static str, String> {
        let mut out = BTreeMap::new();
        let mut put = |name, value: Option<String>| {
            out.insert(name, value.unwrap_or_else(|| "absent".to_owned()));
        };

        put(
            "candidate",
            ext.candidate_constraint.as_ref().map(|c| format!("{c:?}")),
        );
        put(
            "credential",
            ext.credential_constraint.as_ref().map(|c| format!("{c:?}")),
        );
        put(
            "custom",
            ext.custom
                .as_ref()
                .map(|c| format!("{:?}", c.iter().collect::<BTreeMap<_, _>>())),
        );
        put(
            "delegation",
            ext.delegation.as_ref().map(|d| format!("{d:?}")),
        );
        put(
            "http",
            ext.http.as_ref().map(|h| {
                let sorted = |map: &HashMap<String, String>| {
                    format!("{:?}", map.iter().collect::<BTreeMap<_, _>>())
                };
                format!(
                    "{} {} {} {:?} {:?} {:?}",
                    sorted(&h.request_headers),
                    sorted(&h.response_headers),
                    sorted(&h.secret_headers.markers),
                    h.status,
                    h.method,
                    h.path
                )
            }),
        );
        put("metadata", ext.metadata.as_ref().map(|m| format!("{m:?}")));
        put(
            "raw",
            ext.raw_credentials.as_ref().map(|raw| {
                let inbound = raw
                    .inbound_tokens
                    .get(&TokenRole::User)
                    .map(|t| t.token.as_str());
                let minted: BTreeMap<&str, &str> = raw
                    .delegated_tokens
                    .iter()
                    .map(|(key, token)| (key.audience.as_str(), token.token.as_str()))
                    .collect();
                format!("{inbound:?} {minted:?} {}", raw.delegation_unmet)
            }),
        );
        let others = Extensions {
            candidate_constraint: None,
            credential_constraint: None,
            custom: None,
            delegation: None,
            http: None,
            metadata: None,
            raw_credentials: None,
            security: None,
            ..ext.clone()
        };
        put("others", Some(format!("{others:?}")));
        put(
            "request",
            ext.request
                .as_ref()
                .map(|r| format!("{:p}", Arc::as_ptr(r))),
        );
        put(
            "security",
            ext.security.as_ref().map(|s| {
                let labels: BTreeSet<&String> = s.labels.iter().collect();
                let subject = s.subject.as_ref().map(|subject| subject.id.clone());
                format!("{labels:?} {subject:?} {:?} {:?}", s.auth_method, s.session)
            }),
        );
        out
    }
}

#[cfg(test)]
mod reference {
    //! The update logic as it stood before this module existed, so that the
    //! property tests can compare against it. Two rules changed since: a
    //! backend constraint folds in, and the origin, actor and age need a new hop.

    use std::collections::HashSet;
    use std::sync::Arc;

    use super::Rejection;
    use crate::extensions::container::chain_extends;
    use crate::extensions::{
        CredentialConstraintExtension, DelegationExtension, Extensions, Guarded, HttpExtension,
        OwnedExtensions, RawCredentialsExtension, SecurityExtension, WriteToken,
    };

    pub(super) fn apply(
        extensions: &mut Extensions,
        mut owned: OwnedExtensions,
        is_framework_registered: bool,
        capabilities: &HashSet<String>,
    ) -> Result<(), Rejection> {
        let mut immutable_ok = false;
        let may_publish_metadata = is_framework_registered
            && capabilities.contains(crate::extensions::CAP_FRAMEWORK_PUBLISH_METADATA);
        let may_narrow_credentials = is_framework_registered
            && capabilities.contains(crate::extensions::CAP_FRAMEWORK_NARROW_CREDENTIALS);
        let may_add_delegated_tokens = is_framework_registered
            && capabilities.contains(crate::extensions::CAP_FRAMEWORK_WRITE_DELEGATED_TOKENS);
        let published_metadata = may_publish_metadata
            .then(|| owned.metadata.clone())
            .flatten();
        let metadata_ok = if may_publish_metadata {
            match (&extensions.metadata, &owned.metadata) {
                (None, _) => true,
                (Some(_), None) => false,
                (Some(current), Some(published)) => current.iter().all(|(name, facts)| {
                    published
                        .get(name)
                        .is_some_and(|candidate| candidate == facts)
                }),
            }
        } else {
            match (&extensions.metadata, &owned.metadata) {
                (Some(current), Some(returned)) => Arc::ptr_eq(current, returned),
                (None, Some(_)) => false,
                (_, None) => true,
            }
        };
        if metadata_ok && extensions.validate_immutable_slots(&owned) {
            owned.http_write_token = capabilities.contains("write_headers").then(WriteToken::new);
            owned.labels_write_token = capabilities.contains("append_labels").then(WriteToken::new);
            owned.delegation_write_token = capabilities
                .contains("append_delegation")
                .then(WriteToken::new);
            immutable_ok = true;
        }
        let labels_ok = !capabilities.contains("read_labels")
            || match (&extensions.security, &owned.security) {
                (Some(orig), Some(new)) => new.labels.is_superset(&orig.labels),
                _ => true,
            };
        let constraint_ok = extensions.candidate_constraint_write_ok(&owned, capabilities);
        let credentials_ok =
            extensions.credential_constraint_write_ok(&owned, may_narrow_credentials);
        let delegated_tokens_ok =
            extensions.delegated_tokens_write_ok(&owned, may_add_delegated_tokens);

        if !immutable_ok {
            Err(Rejection::ImmutableSlot)
        } else if !labels_ok {
            Err(Rejection::LabelRemoved)
        } else if !constraint_ok {
            Err(Rejection::CandidateConstraint)
        } else if !credentials_ok {
            Err(Rejection::CredentialConstraint)
        } else if !delegated_tokens_ok {
            Err(Rejection::DelegatedToken)
        } else {
            if may_narrow_credentials {
                extensions.narrow_credentials(owned.credential_constraint.take());
            }
            extensions.old_merge_owned(owned);
            if let Some(metadata) = published_metadata {
                extensions.metadata = Some(metadata);
            }
            Ok(())
        }
    }

    pub(super) trait Reference {
        fn credential_constraint_write_ok(
            &self,
            modified: &OwnedExtensions,
            may_narrow: bool,
        ) -> bool;
        fn delegated_tokens_write_ok(&self, modified: &OwnedExtensions, may_add: bool) -> bool;
        fn narrow_credentials(&mut self, narrower: Option<CredentialConstraintExtension>);
        fn old_merge_owned(&mut self, owned: OwnedExtensions);
        fn merge_raw_credentials(&mut self, owned: Option<Arc<RawCredentialsExtension>>);
        fn merge_http(&mut self, owned: Option<Guarded<HttpExtension>>, token: Option<&WriteToken>);
        fn merge_security(&mut self, owned: Option<SecurityExtension>, token: Option<&WriteToken>);
        fn merge_delegation(
            &mut self,
            owned: Option<DelegationExtension>,
            token: Option<&WriteToken>,
        );
    }

    impl Reference for Extensions {
        fn credential_constraint_write_ok(
            &self,
            modified: &OwnedExtensions,
            may_narrow: bool,
        ) -> bool {
            may_narrow
                || modified.credential_constraint.as_ref() == self.credential_constraint.as_deref()
        }

        fn delegated_tokens_write_ok(&self, modified: &OwnedExtensions, may_add: bool) -> bool {
            if may_add {
                return true;
            }
            let Some(returned) = modified.raw_credentials.as_deref() else {
                return true;
            };
            let canonical = self.raw_credentials.as_deref();
            returned
                .delegated_tokens
                .keys()
                .all(|key| canonical.is_some_and(|raw| raw.delegated_tokens.contains_key(key)))
        }

        fn narrow_credentials(&mut self, narrower: Option<CredentialConstraintExtension>) {
            let Some(narrower) = narrower else { return };
            let narrowed = match self.credential_constraint.as_deref() {
                Some(current) => current.intersect(&narrower),
                None => narrower,
            };
            self.credential_constraint = Some(Arc::new(narrowed));
        }

        fn old_merge_owned(&mut self, owned: OwnedExtensions) {
            self.merge_http(owned.http, owned.http_write_token.as_ref());
            self.merge_security(owned.security, owned.labels_write_token.as_ref());
            self.candidate_constraint = match (
                self.candidate_constraint.as_deref(),
                owned.candidate_constraint,
            ) {
                (Some(standing), Some(returned)) => Some(Arc::new(standing.narrowed_by(&returned))),
                (Some(standing), None) => Some(Arc::new(standing.clone())),
                (None, returned) => returned.map(Arc::new),
            };
            self.merge_delegation(owned.delegation, owned.delegation_write_token.as_ref());

            self.custom = owned.custom.map(Arc::new);
            self.merge_raw_credentials(owned.raw_credentials);
        }

        fn merge_raw_credentials(&mut self, owned: Option<Arc<RawCredentialsExtension>>) {
            let Some(owned) = owned else { return };
            if self
                .raw_credentials
                .as_ref()
                .is_some_and(|canonical| Arc::ptr_eq(canonical, &owned))
            {
                return;
            }
            let mut merged = self.raw_credentials.as_deref().cloned().unwrap_or_default();
            for (key, token) in &owned.delegated_tokens {
                merged
                    .delegated_tokens
                    .entry(key.clone())
                    .or_insert_with(|| token.clone());
            }
            merged.delegation_unmet |= owned.delegation_unmet;
            self.raw_credentials = Some(Arc::new(merged));
        }

        fn merge_http(
            &mut self,
            owned: Option<Guarded<HttpExtension>>,
            token: Option<&WriteToken>,
        ) {
            let Some(owned) = owned else { return };
            if token.is_none() {
                return;
            }
            let owned = owned.into_inner();

            let mut merged = match self.http.as_ref() {
                Some(canonical) => (**canonical).clone(),
                None => HttpExtension::default(),
            };
            let mut request_headers = owned.request_headers;
            if !merged.secret_headers.markers.is_empty() {
                request_headers.retain(|name, _| {
                    !merged
                        .secret_headers
                        .markers
                        .contains_key(&name.to_ascii_lowercase())
                });
                for (name, value) in &merged.request_headers {
                    if merged
                        .secret_headers
                        .markers
                        .contains_key(&name.to_ascii_lowercase())
                    {
                        request_headers.insert(name.clone(), value.clone());
                    }
                }
            }
            merged.request_headers = request_headers;
            merged.response_headers = owned.response_headers;
            self.http = Some(Arc::new(merged));
        }

        fn merge_security(&mut self, owned: Option<SecurityExtension>, token: Option<&WriteToken>) {
            let Some(owned) = owned else { return };
            if token.is_none() {
                return;
            }

            let mut merged = match self.security.as_ref() {
                Some(canonical) => (**canonical).clone(),
                None => SecurityExtension::default(),
            };

            for label in owned.labels.iter() {
                merged.labels.add_label(label.clone());
            }

            self.security = Some(Arc::new(merged));
        }

        fn merge_delegation(
            &mut self,
            owned: Option<DelegationExtension>,
            token: Option<&WriteToken>,
        ) {
            let Some(owned) = owned else { return };
            if token.is_none() {
                return;
            }

            let canonical = self.delegation.as_ref().map(|arc| (**arc).clone());
            let mut merged = canonical.clone().unwrap_or_default();

            if let Some(canonical) = canonical.as_ref()
                && !chain_extends(&canonical.chain, &owned.chain)
            {
                return;
            }
            let hops = merged.chain.len();
            merged.chain = owned.chain;
            merged.depth = u32::try_from(merged.chain.len()).unwrap_or(u32::MAX);
            merged.delegated = !merged.chain.is_empty();

            if let Some(hop) = merged.chain.get(hops) {
                merged.origin_subject_id = merged.origin_subject_id.or(owned.origin_subject_id);
                if owned.actor_subject_id.is_some()
                    && [None, Some(&hop.subject_id)].contains(&merged.actor_subject_id.as_ref())
                {
                    merged.actor_subject_id = owned.actor_subject_id;
                }
                if merged.age_seconds < owned.age_seconds {
                    merged.age_seconds = owned.age_seconds;
                }
            }

            self.delegation = Some(Arc::new(merged));
        }
    }
}
