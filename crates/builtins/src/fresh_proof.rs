// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What makes a proof of possession count for one request, and only one.
//!
//! The rules behind `DPoP` that need no cryptography and no JSON: when a token
//! needs a proof, which request a proof is for, how long it counts as recent,
//! and which proofs were used already. Verus proves them. The signature, the
//! key and the hashes are up to the caller, `identity/jwt`.

mod plumbing;
#[cfg(verus)]
mod proofs;
#[cfg(verus)]
mod trusted;

use std::collections::{BTreeSet, HashMap};

use praxis_policy_core::extensions::KeyBinding;
use serde::{Deserialize, Serialize};
#[cfg(verus)]
use vstd::prelude::*;

use plumbing::{Held, file, same_binding, take_expired};
#[cfg(verus)]
use proofs::*;

#[cfg(verus)]
verus! {

broadcast use {vstd::std_specs::hash::group_hash_axioms, proofs::a_map_holds_a_proof_once};

} // verus!

/// Upper bound on a proof's `jti`, so a client cannot make the replay store
/// hold arbitrarily large keys.
#[cfg_attr(verus, verus_verify)]
pub(crate) const MAX_JTI_LEN: usize = 256;

/// How the token was presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) enum AuthScheme {
    /// `Bearer <token>`.
    Bearer,
    /// `DPoP <token>` ([RFC 9449 Section 7.1]).
    ///
    /// [RFC 9449 Section 7.1]: https://datatracker.ietf.org/doc/html/rfc9449#section-7.1
    Dpop,
    /// A bare token in the configured header.
    Unspecified,
    /// The host supplied a token without its original authorization scheme.
    PreExtracted,
}

/// What a token's `cnf` claim says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) enum Bound<'a> {
    /// The token has no `cnf`.
    No,
    /// The token is bound in a way that a `DPoP` proof cannot show.
    Otherwise,
    /// The token is bound to the key with this thumbprint.
    ToKey(&'a str),
}

/// What a token needs before it is accepted.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) enum Demand<'a> {
    /// Nothing more.
    Nothing,
    /// A proof by the key with this thumbprint.
    Proof(&'a str),
    /// No proof would help.
    Refused(Refusal),
}

/// Why no proof would help.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) enum Refusal {
    /// The issuer does not check proofs, but the token came with the `DPoP` scheme.
    NotChecked,
    /// The token is bound in a way that a `DPoP` proof cannot show.
    BoundOtherwise,
    /// The token came with the `DPoP` scheme but is not bound to a key.
    NothingToProve,
    /// The issuer requires bound tokens, and this one is not.
    Unbound,
    /// The token is bound to a key but came with another scheme.
    WrongScheme,
}

/// What a token needs, for an issuer that `checks` proofs and may accept only
/// tokens that need one.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is Proof <==> checks && bound is ToKey && allows_a_proof(scheme),
        names_the_key(result, bound),
        result is Nothing <==> !(scheme is Dpop) && (!checks || (bound is No && !requires_bound)),
))]
pub(crate) fn demand(
    checks: bool,
    requires_bound: bool,
    scheme: AuthScheme,
    bound: Bound<'_>,
) -> Demand<'_> {
    if !checks {
        return match scheme {
            AuthScheme::Dpop => Demand::Refused(Refusal::NotChecked),
            _ => Demand::Nothing,
        };
    }
    match (bound, scheme) {
        (Bound::Otherwise, _) => Demand::Refused(Refusal::BoundOtherwise),
        (Bound::No, AuthScheme::Dpop) => Demand::Refused(Refusal::NothingToProve),
        (Bound::No, _) if requires_bound => Demand::Refused(Refusal::Unbound),
        (Bound::No, _) => Demand::Nothing,
        (Bound::ToKey(_), AuthScheme::Bearer | AuthScheme::Unspecified) => {
            Demand::Refused(Refusal::WrongScheme)
        },
        (Bound::ToKey(thumbprint), _) => Demand::Proof(thumbprint),
    }
}

/// What a signed proof says.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) struct Statement<'a> {
    pub(crate) method: &'a str,
    /// Normalized, or `None` if it is not a URL.
    pub(crate) url: Option<&'a str>,
    pub(crate) issued_at: i64,
    pub(crate) token_hash: Option<&'a str>,
    pub(crate) id: &'a str,
}

/// The request that a proof has to be for.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) struct Wanted<'a> {
    pub(crate) method: &'a str,
    /// Normalized.
    pub(crate) url: &'a str,
    pub(crate) token_hash: &'a str,
    /// Unix seconds.
    pub(crate) now: i64,
    /// How many seconds a proof's time may be from `now`.
    pub(crate) window: u64,
}

/// What is wrong with a proof for a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) enum Misfit {
    Method,
    Url,
    Time,
    Token,
    Id,
}

/// Why a proof is not for this request, or `None` if it is.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is None <==> is_for(said, wanted),
))]
pub(crate) fn misfit(said: Statement<'_>, wanted: Wanted<'_>) -> Option<Misfit> {
    if said.method != wanted.method {
        return Some(Misfit::Method);
    }
    match said.url {
        Some(url) if url == wanted.url => {},
        _ => return Some(Misfit::Url),
    }
    // `abs_diff` cannot overflow, unlike `(issued_at - now).abs()`, which wraps
    // for a time near `i64::MIN` in a release build and would pass the check.
    if said.issued_at <= 0 || said.issued_at.abs_diff(wanted.now) > wanted.window {
        return Some(Misfit::Time);
    }
    match said.token_hash {
        Some(hash) if hash == wanted.token_hash => {},
        _ => return Some(Misfit::Token),
    }
    if said.id.is_empty() || said.id.len() > MAX_JTI_LEN {
        return Some(Misfit::Id);
    }
    None
}

/// Until when to remember a proof that was used at `now`.
///
/// A second gateway's clock may be behind this one's. So this covers every time
/// at which any one clock can accept the proof, even if this gateway first saw
/// it at the end of its own window.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        forall|issued_at: i64, later: i64|
            #[trigger] is_recent(issued_at, now, window) && #[trigger] is_recent(issued_at, later, window)
                ==> later < result || result == i64::MAX,
))]
pub(crate) fn remember_until(now: i64, window: u64) -> i64 {
    let span = window.saturating_mul(2).saturating_add(1);
    now.checked_add_unsigned(span).unwrap_or(i64::MAX)
}

/// A proof this request already accepted, kept in the context table's
/// `global_state` so a later resolution in the same request can reuse it.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) struct ProofRecord {
    pub(crate) issuer: String,
    pub(crate) thumbprint: String,
    pub(crate) jti: String,
    pub(crate) htm: String,
    pub(crate) htu: String,
    pub(crate) ath: String,
    /// The address of the replay guard that consumed the proof. Base and
    /// override instances of one resolver share a guard, and with it its
    /// record, when both got the same guard for the issuer: from the default
    /// factory, or injected by the host.
    pub(crate) replay_guard: usize,
    /// When the guard forgets the proof, Unix seconds.
    pub(crate) expires_at: i64,
    pub(crate) binding: KeyBinding,
}

#[cfg_attr(verus, verus_verify)]
impl ProofRecord {
    /// Whether `stored` records this same proof, request and guard, and the
    /// guard still remembers it at `now`.
    #[cfg_attr(verus, verus_spec(result =>
        ensures
            result ==> now < stored.expires_at && is_the_same_use(*self, *stored),
    ))]
    pub(crate) fn reusable(&self, stored: &Self, now: i64) -> bool {
        let Self {
            ath,
            binding,
            expires_at,
            htm,
            htu,
            issuer,
            jti,
            replay_guard,
            thumbprint,
        } = stored;

        now < *expires_at
            && *ath == self.ath
            && same_binding(binding, &self.binding)
            && *htm == self.htm
            && *htu == self.htu
            && *issuer == self.issuer
            && *jti == self.jti
            && *replay_guard == self.replay_guard
            && *thumbprint == self.thumbprint
    }
}

/// The scope and the ID of a used proof.
pub(crate) type ProofId = (String, String);

/// What [`UsedProofs::use_once`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) enum Use {
    /// The proof was not used before. It is remembered now.
    First,
    /// The proof was used before.
    Again,
    /// The key has too many proofs that are still remembered.
    KeyIsFull,
    /// Too many proofs are still remembered.
    StoreIsFull,
}

/// The proofs that were used and still count as recent.
#[cfg_attr(verus, verus_verify)]
pub(crate) struct UsedProofs {
    /// Until when each one is remembered.
    pub(crate) until: HashMap<ProofId, i64>,
    /// The same entries ordered by expiry, so pruning reads only what expired.
    pub(crate) by_expiry: BTreeSet<(i64, String, String)>,
    /// How many there are of each scope.
    pub(crate) held: Held,
}

#[cfg_attr(verus, verus_verify)]
impl UsedProofs {
    /// A store with nothing in it.
    #[cfg_attr(verus, verus_spec(result =>
        ensures
            result.is_consistent(),
            result.until@ == Map::<ProofId, i64>::empty(),
    ))]
    pub(crate) fn new() -> Self {
        Self {
            until: HashMap::new(),
            by_expiry: BTreeSet::new(),
            held: Held::new(),
        }
    }

    /// Whether nothing is remembered.
    pub(crate) fn is_empty(&self) -> bool {
        self.until.is_empty()
    }

    /// Forget what expired by `now`.
    ///
    /// Oldest first, stopping at the first entry still live, so a call reads
    /// only what has expired.
    #[cfg_attr(verus, verus_spec(
        requires
            old(self).is_consistent(),
        ensures
            final(self).is_consistent(),
            keeps_what_is_live(old(self).until@, final(self).until@, now),
    ))]
    pub(crate) fn forget_expired(&mut self, now: i64) {
        #[cfg(verus)]
        proof! { trusted::a_proof_id_is_a_lawful_key(); }
        #[cfg_attr(verus, verus_spec(
            invariant
                old(self).is_consistent(),
                self.is_consistent(),
                forall|id: ProofId| #[trigger] self.until@.contains_key(id)
                    ==> old(self).until@.contains_key(id) && self.until@[id] == old(self).until@[id],
                forall|id: ProofId| #[trigger] old(self).until@.contains_key(id) && old(self).until@[id] > now
                    ==> self.until@.contains_key(id),
                forall|id: ProofId| #[trigger] self.until@.contains_key(id)
                    ==> self.by_expiry@.contains((self.until@[id], id.0, id.1)),
            ensures
                forall|id: ProofId| #[trigger] self.until@.contains_key(id) ==> self.until@[id] > now,
            decreases
                self.by_expiry@.len(),
        ))]
        while let Some((_, scope, id)) = take_expired(&mut self.by_expiry, now) {
            self.held.release(&scope);
            self.until.remove(&(scope, id));
        }
    }

    /// Use the proof `id` at `now`, and remember it until `until`.
    ///
    /// A full store never forgets a live proof to make room. It refuses the new
    /// one, and still knows the ones that it holds.
    #[cfg_attr(verus, verus_spec(result =>
        requires
            old(self).is_consistent(),
        ensures
            final(self).is_consistent(),
            result is Again <==> old(self).remembers(id, now),
            result is First ==> final(self).until@.contains_key(id) && final(self).until@[id] == until,
            result is First ==> final(self).until@.len() <= capacity,
            result is StoreIsFull ==> final(self).until@.len() >= capacity,
            other_proofs_stay(old(self).until@, final(self).until@, id, now),
            !(result is First) ==> keeps_what_is_live(old(self).until@, final(self).until@, now),
    ))]
    pub(crate) fn use_once(
        &mut self,
        id: ProofId,
        until: i64,
        now: i64,
        capacity: usize,
        capacity_per_key: usize,
    ) -> Use {
        #[cfg(verus)]
        proof! { trusted::a_proof_id_is_a_lawful_key(); }
        self.forget_expired(now);
        if self.until.contains_key(&id) {
            return Use::Again;
        }
        if self.held.count(&id.0) >= capacity_per_key {
            return Use::KeyIsFull;
        }
        if self.until.len() >= capacity {
            return Use::StoreIsFull;
        }
        self.held.add(&id.0);
        file(&mut self.by_expiry, until, &id);
        self.until.insert(id, until);
        Use::First
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;

    const SCHEMES: [AuthScheme; 4] = [
        AuthScheme::Bearer,
        AuthScheme::Dpop,
        AuthScheme::Unspecified,
        AuthScheme::PreExtracted,
    ];

    fn id(scope: &str, jti: &str) -> ProofId {
        (scope.to_owned(), jti.to_owned())
    }

    fn entry(until: i64, scope: &str, jti: &str) -> (i64, String, String) {
        (until, scope.to_owned(), jti.to_owned())
    }

    fn record() -> ProofRecord {
        ProofRecord {
            issuer: "issuer".to_owned(),
            thumbprint: "thumbprint".to_owned(),
            jti: "jti".to_owned(),
            htm: "POST".to_owned(),
            htu: "https://api.example.com/".to_owned(),
            ath: "ath".to_owned(),
            replay_guard: 1,
            expires_at: 100,
            binding: KeyBinding {
                method: "dpop".to_owned(),
                thumbprint: "thumbprint".to_owned(),
            },
        }
    }

    fn statement() -> Statement<'static> {
        Statement {
            method: "POST",
            url: Some("https://api.example.com/"),
            issued_at: 1_000,
            token_hash: Some("hash"),
            id: "jti",
        }
    }

    fn wanted() -> Wanted<'static> {
        Wanted {
            method: "POST",
            url: "https://api.example.com/",
            token_hash: "hash",
            now: 1_000,
            window: 60,
        }
    }

    #[test]
    fn a_bound_token_is_never_accepted_on_its_own_where_proofs_are_checked() {
        for scheme in SCHEMES {
            for requires_bound in [false, true] {
                for bound in [Bound::ToKey("key"), Bound::Otherwise] {
                    let demand = demand(true, requires_bound, scheme, bound);
                    assert_ne!(demand, Demand::Nothing, "{bound:?} with {scheme:?}");
                }
            }
        }
        assert_eq!(
            demand(true, false, AuthScheme::Dpop, Bound::ToKey("key")),
            Demand::Proof("key")
        );
        assert_eq!(
            demand(true, false, AuthScheme::PreExtracted, Bound::ToKey("key")),
            Demand::Proof("key"),
            "a host that took the token out does not lose the check"
        );
    }

    #[test]
    fn a_proof_is_for_one_method_url_time_and_token() {
        assert_eq!(misfit(statement(), wanted()), None);

        let said = statement();
        for (other, expected) in [
            (
                Statement {
                    method: "post",
                    ..said
                },
                Misfit::Method,
            ),
            (Statement { url: None, ..said }, Misfit::Url),
            (
                Statement {
                    url: Some("https://api.example.com/x"),
                    ..said
                },
                Misfit::Url,
            ),
            (
                Statement {
                    issued_at: 939,
                    ..said
                },
                Misfit::Time,
            ),
            (
                Statement {
                    issued_at: 1_061,
                    ..said
                },
                Misfit::Time,
            ),
            (
                Statement {
                    issued_at: i64::MIN,
                    ..said
                },
                Misfit::Time,
            ),
            (
                Statement {
                    token_hash: None,
                    ..said
                },
                Misfit::Token,
            ),
            (
                Statement {
                    token_hash: Some("HASH"),
                    ..said
                },
                Misfit::Token,
            ),
            (Statement { id: "", ..said }, Misfit::Id),
        ] {
            assert_eq!(misfit(other, wanted()), Some(expected), "{other:?}");
        }
        for issued_at in [940, 1_060] {
            assert_eq!(misfit(Statement { issued_at, ..said }, wanted()), None);
        }
    }

    #[test]
    fn a_used_proof_is_remembered_past_its_last_recent_second() {
        // Seen at the start of its window, it stays recent for twice the window.
        assert_eq!(remember_until(940, 60), 1_061);
        assert_eq!(remember_until(i64::MAX - 1, 60), i64::MAX);
        assert_eq!(remember_until(0, u64::MAX), i64::MAX);
    }

    #[test]
    fn a_record_is_reused_only_for_the_same_use() {
        // The context table holds it as JSON.
        let stored = serde_json::to_value(record()).expect("a record is plain data");
        let stored = ProofRecord::deserialize(stored).expect("and reads back");
        assert!(record().reusable(&stored, 99));
        assert!(!record().reusable(&stored, 100), "the guard forgot it");

        let changes: [fn(&mut ProofRecord); 9] = [
            |record| record.issuer.push('x'),
            |record| record.thumbprint.push('x'),
            |record| record.jti.push('x'),
            |record| record.htm.push('x'),
            |record| record.htu.push('x'),
            |record| record.ath.push('x'),
            |record| record.replay_guard += 1,
            |record| record.binding.thumbprint.push('x'),
            |record| record.binding.method.push('x'),
        ];
        for (number, change) in changes.iter().enumerate() {
            let mut other = record();
            change(&mut other);
            assert!(!other.reusable(&stored, 0), "change {number}");
        }
    }

    #[test]
    fn a_proof_is_used_once_until_it_expires() {
        let mut used = UsedProofs::new();
        let mut at = |scope, jti, now| used.use_once(id(scope, jti), 100, now, 10, 10);

        assert_eq!(at("a", "1", 0), Use::First);
        assert_eq!(at("a", "1", 99), Use::Again);
        assert_eq!(at("b", "1", 99), Use::First, "IDs are per scope");
        assert_eq!(at("a1", "", 99), Use::First, "and are not joined with it");
        assert_eq!(at("a", "1", 100), Use::First, "forgotten when it expires");
    }

    #[test]
    fn only_what_expired_is_taken_out_and_the_earliest_first() {
        let mut entries = BTreeSet::from([entry(5, "b", "1"), entry(9, "a", "1")]);
        file(&mut entries, 5, &id("a", "2"));

        assert_eq!(take_expired(&mut entries, 4), None);
        assert_eq!(entries.len(), 3, "nothing expired yet");
        assert_eq!(take_expired(&mut entries, 5), Some(entry(5, "a", "2")));
        assert_eq!(take_expired(&mut entries, 5), Some(entry(5, "b", "1")));
        assert_eq!(take_expired(&mut entries, 8), None);
        assert_eq!(entries, BTreeSet::from([entry(9, "a", "1")]));
        assert_eq!(take_expired(&mut entries, 9), Some(entry(9, "a", "1")));
        assert_eq!(take_expired(&mut entries, i64::MAX), None, "it is empty");
    }

    #[test]
    fn each_scope_is_counted_on_its_own() {
        let mut held = Held::new();
        held.add("a");
        held.add("a");
        held.add("b");
        held.release("a");
        held.release("never added");

        assert_eq!(
            (held.count("a"), held.count("b"), held.count("c")),
            (1, 1, 0)
        );
    }
}
