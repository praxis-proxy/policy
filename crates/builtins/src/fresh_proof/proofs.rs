// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What it means for a proof of possession to be for a request, and to be used.

use std::collections::HashMap;

use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;
use vstd::std_specs::hash::{hash_map_inv, hash_map_wf};

use super::trusted::{a_map_of_proof_ids_is_well_formed, a_proof_id_is_a_lawful_key};
use super::{
    AuthScheme, Bound, Demand, MAX_JTI_LEN, ProofId, ProofRecord, Statement, UsedProofs, Wanted,
};

verus! {

/// A client that sends the token on its own, or that names no scheme, says that
/// it has no proof.
pub(crate) open spec fn allows_a_proof(scheme: AuthScheme) -> bool {
    scheme is Dpop || scheme is PreExtracted
}

/// A proof has to be by the key that the token is bound to, and by no other.
pub(crate) open spec fn names_the_key(demand: Demand<'_>, bound: Bound<'_>) -> bool {
    match demand {
        Demand::Proof(thumbprint) => bound == Bound::ToKey(thumbprint),
        _ => true,
    }
}

/// Whether a proof of `issued_at` counts at `now`.
pub(crate) open spec fn is_recent(issued_at: i64, now: i64, window: u64) -> bool {
    issued_at > 0 && issued_at - window <= now <= issued_at + window
}

/// Whether a proof was made for this request.
pub(crate) open spec fn is_for(said: Statement<'_>, wanted: Wanted<'_>) -> bool {
    &&& said.method@ == wanted.method@
    &&& said.url is Some && said.url->0@ == wanted.url@
    &&& said.token_hash is Some && said.token_hash->0@ == wanted.token_hash@
    &&& is_recent(said.issued_at, wanted.now, wanted.window)
    &&& !said.id.is_empty() && said.id.len() <= MAX_JTI_LEN
}

/// Whether both record the same proof, used for the same request and token.
pub(crate) open spec fn is_the_same_use(one: ProofRecord, other: ProofRecord) -> bool {
    &&& one.issuer@ == other.issuer@
    &&& one.thumbprint@ == other.thumbprint@
    &&& one.jti@ == other.jti@
    &&& one.htm@ == other.htm@
    &&& one.htu@ == other.htu@
    &&& one.ath@ == other.ath@
    &&& one.replay_guard == other.replay_guard
}

/// What expired by `now` is gone, and the rest is as it was.
pub(crate) open spec fn keeps_what_is_live(
    before: Map<ProofId, i64>,
    after: Map<ProofId, i64>,
    now: i64,
) -> bool {
    forall|id: ProofId| {
        &&& #[trigger] after.contains_key(id) <==> before.contains_key(id) && before[id] > now
        &&& after.contains_key(id) ==> after[id] == before[id]
    }
}

/// The same as [`keeps_what_is_live`], for every ID but one.
pub(crate) open spec fn other_proofs_stay(
    before: Map<ProofId, i64>,
    after: Map<ProofId, i64>,
    used: ProofId,
    now: i64,
) -> bool {
    forall|id: ProofId| id != used ==> {
        &&& #[trigger] after.contains_key(id) <==> before.contains_key(id) && before[id] > now
        &&& after.contains_key(id) ==> after[id] == before[id]
    }
}

/// `vstd` describes a map only if this holds.
pub(crate) broadcast proof fn a_map_holds_a_proof_once(map: &HashMap<ProofId, i64>)
    ensures
        #![trigger hash_map_wf(map)]
        #![trigger hash_map_inv(map)]
        hash_map_inv(map),
{
    a_proof_id_is_a_lawful_key();
    a_map_of_proof_ids_is_well_formed(map);
    reveal(obeys_concrete_eq);
}

impl UsedProofs {
    /// Both orders hold the same proofs.
    pub(crate) open spec fn is_consistent(self) -> bool {
        forall|until: i64, scope: String, id: String| #[trigger] self.by_expiry@.contains((until, scope, id))
            <==> self.until@.contains_key((scope, id)) && self.until@[(scope, id)] == until
    }

    /// Whether the proof was used and still counts as recent.
    pub(crate) open spec fn remembers(self, id: ProofId, now: i64) -> bool {
        self.until@.contains_key(id) && self.until@[id] > now
    }
}

} // verus!
