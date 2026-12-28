// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The one place that changes a request's extensions while its plugins run.
//!
//! Only this file can reach inside [`CanonicalExtensions`], so keep it small: a
//! function added here can change any slot.

#[cfg(verus)]
use super::proofs::*;
use super::{Grants, Rejection, apply, publish_session};
use crate::extensions::container::{Extensions, OwnedExtensions};
use crate::extensions::security::ResolvedSession;
use crate::registry::PluginRef;
#[cfg(verus)]
use vstd::prelude::*;

#[cfg(verus)]
verus! {

impl CanonicalExtensions {
    /// The extensions that it holds.
    pub(crate) closed spec fn inner(self) -> Extensions {
        self.0
    }
}

} // verus!

/// A request's extensions while its plugins run.
///
/// Anyone may read them, and only [`settle`] changes them. A phase that holds
/// them cannot write a slot itself, so a new write has to be added here, under
/// the rules that [`settle`] states.
#[cfg_attr(verus, verus_verify)]
pub(crate) struct CanonicalExtensions(Extensions);

#[cfg_attr(verus, verus_verify)]
impl CanonicalExtensions {
    #[cfg_attr(verus, verus_spec(canonical =>
        ensures
            canonical.inner() == extensions,
    ))]
    pub(crate) fn new(extensions: Extensions) -> Self {
        Self(extensions)
    }

    #[cfg_attr(verus, verus_spec(extensions =>
        ensures
            extensions == self.inner(),
    ))]
    pub(crate) fn into_inner(self) -> Extensions {
        self.0
    }
}

impl std::ops::Deref for CanonicalExtensions {
    type Target = Extensions;

    fn deref(&self) -> &Extensions {
        &self.0
    }
}

/// What a plugin returned that may change the request's extensions.
#[cfg_attr(verus, verus_verify)]
pub(crate) struct Returned {
    /// Whether the plugin let the request continue. The extensions of one that
    /// did not are dropped.
    pub(crate) allows: bool,
    /// The extensions it returned, if it changed them.
    pub(crate) extensions: Option<OwnedExtensions>,
    /// The session it resolved. It counts even from a plugin that denies, so
    /// that the denial's audit record names the session.
    pub(crate) session: Option<ResolvedSession>,
}

/// Take what `plugin` returned into `current`, and say whether its extensions
/// were taken. `may_modify` is whether the phase it ran in accepts changes.
///
/// The contract is the whole result of a step: it names every slot, and says
/// both when the slot changes and what it then holds.
///
/// # Errors
///
/// Returns the first rule that the extensions broke. None of them is taken then,
/// though a session still is.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is Ok ==> result->Ok_0 == offers_changes(returned, may_modify),
        result is Err ==> offers_changes(returned, may_modify)
            && may_refuse(old(current).inner(), returned.extensions->0, grants_of(*plugin)),
        same_ungranted_slots(old(current).inner(), final(current).inner()),
        custom_after_step(old(current).inner().custom, final(current).inner().custom, taken(returned, result)),
        candidate_after_step(
            old(current).inner().candidate_constraint,
            final(current).inner().candidate_constraint,
            taken(returned, result),
            grants_of(*plugin),
        ),
        credential_after_step(
            old(current).inner().credential_constraint,
            final(current).inner().credential_constraint,
            taken(returned, result),
            grants_of(*plugin),
        ),
        delegation_after_step(
            old(current).inner().delegation,
            final(current).inner().delegation,
            taken(returned, result),
            grants_of(*plugin),
        ),
        http_after_step(
            old(current).inner().http,
            final(current).inner().http,
            taken(returned, result),
            grants_of(*plugin),
        ),
        metadata_after_step(
            old(current).inner().metadata,
            final(current).inner().metadata,
            taken(returned, result),
            grants_of(*plugin),
        ),
        raw_credentials_after_step(
            old(current).inner().raw_credentials,
            final(current).inner().raw_credentials,
            taken(returned, result),
            grants_of(*plugin),
        ),
        security_after_step(
            old(current).inner().security,
            final(current).inner().security,
            taken(returned, result),
            returned.session,
            grants_of(*plugin),
        ),
))]
pub(crate) fn settle(
    current: &mut CanonicalExtensions,
    returned: Returned,
    plugin: &PluginRef,
    may_modify: bool,
) -> Result<bool, Rejection> {
    let grants = Grants::of(plugin);
    let result = match returned.extensions {
        Some(extensions) if may_modify && returned.allows => {
            match apply(&mut current.0, extensions, grants) {
                Ok(()) => Ok(true),
                Err(rejection) => Err(rejection),
            }
        },
        _ => Ok(false),
    };
    if grants.publish_session {
        current.0.security = publish_session(current.0.security.take(), returned.session);
    }
    result
}
