// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Why no two delegations give the same bytes: each part says where it ends, so
//! the bytes can be read back in only one way.

use vstd::bytes::{
    lemma_auto_spec_u32_to_from_le_bytes, lemma_auto_spec_u64_to_from_le_bytes,
    spec_u32_from_le_bytes, spec_u32_to_le_bytes, spec_u64_from_le_bytes, spec_u64_to_le_bytes,
};
use vstd::prelude::*;
use vstd::string::StringSliceAdditionalSpecFns;

use super::plumbing::Encoder;
use super::{Delegation, Narrowing, Variant};

verus! {

/// The bytes that the HMAC of the encoder was fed.
pub(crate) uninterp spec fn fed(encoder: Encoder) -> Seq<u8>;

pub(crate) open spec fn utf8(text: &str) -> Seq<u8> {
    text.spec_bytes()
}

pub(crate) open spec fn utf8_if_any(text: Option<&str>) -> Option<Seq<u8>> {
    match text {
        None => None,
        Some(text) => Some(utf8(text)),
    }
}

pub(crate) open spec fn utf8_of_all(texts: Seq<&str>) -> Seq<Seq<u8>> {
    texts.map_values(|text: &str| utf8(text))
}

pub(crate) open spec fn alike(a: Variant<'_>, b: Variant<'_>) -> bool {
    a.number == b.number && utf8_if_any(a.name) == utf8_if_any(b.name)
}

pub(crate) open spec fn same_limits(a: Narrowing<'_>, b: Narrowing<'_>) -> bool {
    &&& utf8_of_all(a.capabilities@) == utf8_of_all(b.capabilities@)
    &&& utf8_of_all(a.actions@) == utf8_of_all(b.actions@)
    &&& a.ttl_seconds == b.ttl_seconds
}

/// Whether two delegations are the same in every part.
pub(crate) open spec fn same_delegation(a: Delegation<'_>, b: Delegation<'_>) -> bool {
    &&& utf8(a.domain) == utf8(b.domain)
    &&& utf8(a.instance) == utf8(b.instance)
    &&& utf8(a.token_endpoint) == utf8(b.token_endpoint)
    &&& utf8(a.client_id) == utf8(b.client_id)
    &&& a.subject == b.subject
    &&& utf8(a.credential) == utf8(b.credential)
    &&& a.actor_role is Some == b.actor_role is Some
    &&& a.actor_role is Some ==> alike(a.actor_role->0, b.actor_role->0)
    &&& utf8(a.actor_token) == utf8(b.actor_token)
    &&& utf8(a.target_name) == utf8(b.target_name)
    &&& alike(a.target_type, b.target_type)
    &&& utf8_if_any(a.audience) == utf8_if_any(b.audience)
    &&& utf8_of_all(a.permissions@) == utf8_of_all(b.permissions@)
    &&& utf8_if_any(a.trust_domain) == utf8_if_any(b.trust_domain)
    &&& a.enforced_by == b.enforced_by
    &&& a.narrowing is Some == b.narrowing is Some
    &&& a.narrowing is Some ==> same_limits(a.narrowing->0, b.narrowing->0)
}

/// No other delegation gives the bytes that this one does.
#[verifier::opaque]
pub(crate) open spec fn has_its_own_encoding(it: Delegation<'_>) -> bool {
    forall|other: Delegation<'_>| #![trigger encoding(other)]
        fits(it) && fits(other) && encoding(other) == encoding(it) ==> same_delegation(other, it)
}

pub(crate) open spec fn one(byte: u8) -> Seq<u8> {
    Seq::empty().push(byte)
}

/// Four bytes for a length or a count.
pub(crate) open spec fn count(n: nat) -> Seq<u8> {
    spec_u32_to_le_bytes(if n <= u32::MAX { n as u32 } else { u32::MAX })
}

pub(crate) open spec fn eight(n: u64) -> Seq<u8> {
    spec_u64_to_le_bytes(n)
}

pub(crate) open spec fn framed(bytes: Seq<u8>) -> Seq<u8> {
    count(bytes.len()) + bytes
}

pub(crate) open spec fn maybe(bytes: Option<Seq<u8>>) -> Seq<u8> {
    match bytes {
        None => one(0),
        Some(bytes) => one(1) + framed(bytes),
    }
}

pub(crate) open spec fn variant(it: Variant<'_>) -> Seq<u8> {
    one(it.number) + maybe(utf8_if_any(it.name))
}

pub(crate) open spec fn role(it: Option<Variant<'_>>) -> Seq<u8> {
    match it {
        None => one(0),
        Some(it) => one(1) + variant(it),
    }
}

pub(crate) open spec fn items(texts: Seq<Seq<u8>>) -> Seq<u8>
    decreases texts.len(),
{
    if texts.len() == 0 {
        Seq::empty()
    } else {
        framed(texts[0]) + items(texts.skip(1))
    }
}

pub(crate) open spec fn list(texts: Seq<Seq<u8>>) -> Seq<u8> {
    count(texts.len()) + items(texts)
}

pub(crate) open spec fn seconds(ttl: Option<u64>) -> Option<Seq<u8>> {
    match ttl {
        None => None,
        Some(ttl) => Some(eight(ttl)),
    }
}

pub(crate) open spec fn limits(it: Narrowing<'_>) -> Seq<u8> {
    list(utf8_of_all(it.capabilities@)) + (list(utf8_of_all(it.actions@)) + maybe(seconds(it.ttl_seconds)))
}

pub(crate) open spec fn narrowed(it: Option<Narrowing<'_>>) -> Seq<u8> {
    match it {
        None => one(0),
        Some(it) => one(1) + limits(it),
    }
}

#[verifier::opaque]
pub(crate) open spec fn encoding(it: Delegation<'_>) -> Seq<u8> {
    framed(utf8(it.domain)) + (
    framed(utf8(it.instance)) + (
    framed(utf8(it.token_endpoint)) + (
    framed(utf8(it.client_id)) + (
    one(it.subject) + (
    framed(utf8(it.credential)) + (
    role(it.actor_role) + (
    framed(utf8(it.actor_token)) + (
    framed(utf8(it.target_name)) + (
    variant(it.target_type) + (
    maybe(utf8_if_any(it.audience)) + (
    list(utf8_of_all(it.permissions@)) + (
    maybe(utf8_if_any(it.trust_domain)) + (
    one(it.enforced_by) + (
    narrowed(it.narrowing)))))))))))))))
}

/// The length of a longer text would not fit in four bytes.
pub(crate) open spec fn short(bytes: Seq<u8>) -> bool {
    bytes.len() <= u32::MAX
}

pub(crate) open spec fn short_if_any(bytes: Option<Seq<u8>>) -> bool {
    bytes is Some ==> short(bytes->0)
}

pub(crate) open spec fn all_short(texts: Seq<Seq<u8>>) -> bool {
    &&& texts.len() <= u32::MAX
    &&& forall|i: int| 0 <= i < texts.len() ==> short(#[trigger] texts[i])
}

/// No text and no list of the delegation has 4 GiB or more.
pub(crate) open spec fn fits(it: Delegation<'_>) -> bool {
    &&& short(utf8(it.domain)) && short(utf8(it.instance)) && short(utf8(it.token_endpoint))
    &&& short(utf8(it.client_id)) && short(utf8(it.credential)) && short(utf8(it.actor_token))
    &&& short(utf8(it.target_name)) && short_if_any(utf8_if_any(it.target_type.name))
    &&& it.actor_role is Some ==> short_if_any(utf8_if_any(it.actor_role->0.name))
    &&& short_if_any(utf8_if_any(it.audience)) && short_if_any(utf8_if_any(it.trust_domain))
    &&& all_short(utf8_of_all(it.permissions@))
    &&& it.narrowing is Some ==> narrowing_fits(it.narrowing->0)
}

pub(crate) open spec fn narrowing_fits(it: Narrowing<'_>) -> bool {
    all_short(utf8_of_all(it.capabilities@)) && all_short(utf8_of_all(it.actions@))
}

pub(crate) proof fn regroup(a: Seq<u8>, b: Seq<u8>, c: Seq<u8>)
    ensures
        (a + b) + c == a + (b + c),
{
    assert((a + b) + c =~= a + (b + c));
}

pub(crate) proof fn a_sum_can_be_regrouped()
    ensures
        forall|a: Seq<u8>, b: Seq<u8>, c: Seq<u8>| #[trigger] ((a + b) + c) == a + (b + c),
{
    assert forall|a: Seq<u8>, b: Seq<u8>, c: Seq<u8>| #[trigger] ((a + b) + c) == a + (b + c) by {
        regroup(a, b, c);
    }
}

pub(crate) proof fn one_more_item(texts: Seq<Seq<u8>>, text: Seq<u8>)
    ensures
        items(texts.push(text)) == items(texts) + framed(text),
    decreases texts.len(),
{
    let more = texts.push(text);
    if texts.len() == 0 {
        assert(items(more.skip(1)) =~= Seq::empty());
    } else {
        one_more_item(texts.skip(1), text);
        assert(more.skip(1) =~= texts.skip(1).push(text));
    }
    assert(items(more) =~= items(texts) + framed(text));
}

/// Fed one after the other, the parts are the encoding.
pub(crate) proof fn fed_in_order(sofar: Seq<u8>, it: Delegation<'_>)
    ensures
        sofar + framed(utf8(it.domain)) + framed(utf8(it.instance)) + framed(utf8(it.token_endpoint)) + framed(utf8(it.client_id)) + one(it.subject) + framed(utf8(it.credential)) + role(it.actor_role) + framed(utf8(it.actor_token)) + framed(utf8(it.target_name)) + variant(it.target_type) + maybe(utf8_if_any(it.audience)) + list(utf8_of_all(it.permissions@)) + maybe(utf8_if_any(it.trust_domain)) + one(it.enforced_by) + narrowed(it.narrowing)
            == sofar + encoding(it),
{
    reveal(encoding);
    regroup(sofar + framed(utf8(it.domain)) + framed(utf8(it.instance)) + framed(utf8(it.token_endpoint)) + framed(utf8(it.client_id)) + one(it.subject) + framed(utf8(it.credential)) + role(it.actor_role) + framed(utf8(it.actor_token)) + framed(utf8(it.target_name)) + variant(it.target_type) + maybe(utf8_if_any(it.audience)) + list(utf8_of_all(it.permissions@)) + maybe(utf8_if_any(it.trust_domain)), one(it.enforced_by), narrowed(it.narrowing));
    regroup(sofar + framed(utf8(it.domain)) + framed(utf8(it.instance)) + framed(utf8(it.token_endpoint)) + framed(utf8(it.client_id)) + one(it.subject) + framed(utf8(it.credential)) + role(it.actor_role) + framed(utf8(it.actor_token)) + framed(utf8(it.target_name)) + variant(it.target_type) + maybe(utf8_if_any(it.audience)) + list(utf8_of_all(it.permissions@)), maybe(utf8_if_any(it.trust_domain)), one(it.enforced_by) + (narrowed(it.narrowing)));
    regroup(sofar + framed(utf8(it.domain)) + framed(utf8(it.instance)) + framed(utf8(it.token_endpoint)) + framed(utf8(it.client_id)) + one(it.subject) + framed(utf8(it.credential)) + role(it.actor_role) + framed(utf8(it.actor_token)) + framed(utf8(it.target_name)) + variant(it.target_type) + maybe(utf8_if_any(it.audience)), list(utf8_of_all(it.permissions@)), maybe(utf8_if_any(it.trust_domain)) + (one(it.enforced_by) + (narrowed(it.narrowing))));
    regroup(sofar + framed(utf8(it.domain)) + framed(utf8(it.instance)) + framed(utf8(it.token_endpoint)) + framed(utf8(it.client_id)) + one(it.subject) + framed(utf8(it.credential)) + role(it.actor_role) + framed(utf8(it.actor_token)) + framed(utf8(it.target_name)) + variant(it.target_type), maybe(utf8_if_any(it.audience)), list(utf8_of_all(it.permissions@)) + (maybe(utf8_if_any(it.trust_domain)) + (one(it.enforced_by) + (narrowed(it.narrowing)))));
    regroup(sofar + framed(utf8(it.domain)) + framed(utf8(it.instance)) + framed(utf8(it.token_endpoint)) + framed(utf8(it.client_id)) + one(it.subject) + framed(utf8(it.credential)) + role(it.actor_role) + framed(utf8(it.actor_token)) + framed(utf8(it.target_name)), variant(it.target_type), maybe(utf8_if_any(it.audience)) + (list(utf8_of_all(it.permissions@)) + (maybe(utf8_if_any(it.trust_domain)) + (one(it.enforced_by) + (narrowed(it.narrowing))))));
    regroup(sofar + framed(utf8(it.domain)) + framed(utf8(it.instance)) + framed(utf8(it.token_endpoint)) + framed(utf8(it.client_id)) + one(it.subject) + framed(utf8(it.credential)) + role(it.actor_role) + framed(utf8(it.actor_token)), framed(utf8(it.target_name)), variant(it.target_type) + (maybe(utf8_if_any(it.audience)) + (list(utf8_of_all(it.permissions@)) + (maybe(utf8_if_any(it.trust_domain)) + (one(it.enforced_by) + (narrowed(it.narrowing)))))));
    regroup(sofar + framed(utf8(it.domain)) + framed(utf8(it.instance)) + framed(utf8(it.token_endpoint)) + framed(utf8(it.client_id)) + one(it.subject) + framed(utf8(it.credential)) + role(it.actor_role), framed(utf8(it.actor_token)), framed(utf8(it.target_name)) + (variant(it.target_type) + (maybe(utf8_if_any(it.audience)) + (list(utf8_of_all(it.permissions@)) + (maybe(utf8_if_any(it.trust_domain)) + (one(it.enforced_by) + (narrowed(it.narrowing))))))));
    regroup(sofar + framed(utf8(it.domain)) + framed(utf8(it.instance)) + framed(utf8(it.token_endpoint)) + framed(utf8(it.client_id)) + one(it.subject) + framed(utf8(it.credential)), role(it.actor_role), framed(utf8(it.actor_token)) + (framed(utf8(it.target_name)) + (variant(it.target_type) + (maybe(utf8_if_any(it.audience)) + (list(utf8_of_all(it.permissions@)) + (maybe(utf8_if_any(it.trust_domain)) + (one(it.enforced_by) + (narrowed(it.narrowing)))))))));
    regroup(sofar + framed(utf8(it.domain)) + framed(utf8(it.instance)) + framed(utf8(it.token_endpoint)) + framed(utf8(it.client_id)) + one(it.subject), framed(utf8(it.credential)), role(it.actor_role) + (framed(utf8(it.actor_token)) + (framed(utf8(it.target_name)) + (variant(it.target_type) + (maybe(utf8_if_any(it.audience)) + (list(utf8_of_all(it.permissions@)) + (maybe(utf8_if_any(it.trust_domain)) + (one(it.enforced_by) + (narrowed(it.narrowing))))))))));
    regroup(sofar + framed(utf8(it.domain)) + framed(utf8(it.instance)) + framed(utf8(it.token_endpoint)) + framed(utf8(it.client_id)), one(it.subject), framed(utf8(it.credential)) + (role(it.actor_role) + (framed(utf8(it.actor_token)) + (framed(utf8(it.target_name)) + (variant(it.target_type) + (maybe(utf8_if_any(it.audience)) + (list(utf8_of_all(it.permissions@)) + (maybe(utf8_if_any(it.trust_domain)) + (one(it.enforced_by) + (narrowed(it.narrowing)))))))))));
    regroup(sofar + framed(utf8(it.domain)) + framed(utf8(it.instance)) + framed(utf8(it.token_endpoint)), framed(utf8(it.client_id)), one(it.subject) + (framed(utf8(it.credential)) + (role(it.actor_role) + (framed(utf8(it.actor_token)) + (framed(utf8(it.target_name)) + (variant(it.target_type) + (maybe(utf8_if_any(it.audience)) + (list(utf8_of_all(it.permissions@)) + (maybe(utf8_if_any(it.trust_domain)) + (one(it.enforced_by) + (narrowed(it.narrowing))))))))))));
    regroup(sofar + framed(utf8(it.domain)) + framed(utf8(it.instance)), framed(utf8(it.token_endpoint)), framed(utf8(it.client_id)) + (one(it.subject) + (framed(utf8(it.credential)) + (role(it.actor_role) + (framed(utf8(it.actor_token)) + (framed(utf8(it.target_name)) + (variant(it.target_type) + (maybe(utf8_if_any(it.audience)) + (list(utf8_of_all(it.permissions@)) + (maybe(utf8_if_any(it.trust_domain)) + (one(it.enforced_by) + (narrowed(it.narrowing)))))))))))));
    regroup(sofar + framed(utf8(it.domain)), framed(utf8(it.instance)), framed(utf8(it.token_endpoint)) + (framed(utf8(it.client_id)) + (one(it.subject) + (framed(utf8(it.credential)) + (role(it.actor_role) + (framed(utf8(it.actor_token)) + (framed(utf8(it.target_name)) + (variant(it.target_type) + (maybe(utf8_if_any(it.audience)) + (list(utf8_of_all(it.permissions@)) + (maybe(utf8_if_any(it.trust_domain)) + (one(it.enforced_by) + (narrowed(it.narrowing))))))))))))));
    regroup(sofar, framed(utf8(it.domain)), framed(utf8(it.instance)) + (framed(utf8(it.token_endpoint)) + (framed(utf8(it.client_id)) + (one(it.subject) + (framed(utf8(it.credential)) + (role(it.actor_role) + (framed(utf8(it.actor_token)) + (framed(utf8(it.target_name)) + (variant(it.target_type) + (maybe(utf8_if_any(it.audience)) + (list(utf8_of_all(it.permissions@)) + (maybe(utf8_if_any(it.trust_domain)) + (one(it.enforced_by) + (narrowed(it.narrowing)))))))))))))));
}

proof fn same_front(a: Seq<u8>, b: Seq<u8>, x: Seq<u8>, y: Seq<u8>)
    requires
        a + x == b + y,
        a.len() == b.len(),
    ensures
        a == b,
        x == y,
{
    let n = a.len() as int;
    assert(a =~= (a + x).take(n));
    assert(b =~= (b + y).take(n));
    assert(x =~= (a + x).skip(n));
    assert(y =~= (b + y).skip(n));
}

proof fn same_one(a: u8, b: u8, x: Seq<u8>, y: Seq<u8>)
    requires
        one(a) + x == one(b) + y,
    ensures
        a == b,
        x == y,
{
    same_front(one(a), one(b), x, y);
    assert(one(a)[0] == one(b)[0]);
}

proof fn same_count(m: nat, n: nat, x: Seq<u8>, y: Seq<u8>)
    requires
        count(m) + x == count(n) + y,
        m <= u32::MAX,
        n <= u32::MAX,
    ensures
        m == n,
        x == y,
{
    lemma_auto_spec_u32_to_from_le_bytes();
    same_front(count(m), count(n), x, y);
    assert(spec_u32_from_le_bytes(count(m)) == m as u32);
    assert(spec_u32_from_le_bytes(count(n)) == n as u32);
}

proof fn same_framed(a: Seq<u8>, b: Seq<u8>, x: Seq<u8>, y: Seq<u8>)
    requires
        framed(a) + x == framed(b) + y,
        short(a),
        short(b),
    ensures
        a == b,
        x == y,
{
    regroup(count(a.len()), a, x);
    regroup(count(b.len()), b, y);
    same_count(a.len(), b.len(), a + x, b + y);
    same_front(a, b, x, y);
}

/// For what is `one(0)` if it is absent, and `one(1)` and then `a` if it is not.
proof fn same_presence(is_some: bool, a: Seq<u8>, is_other_some: bool, b: Seq<u8>, x: Seq<u8>, y: Seq<u8>)
    requires
        (if is_some { one(1) + a } else { one(0) }) + x == (if is_other_some { one(1) + b } else { one(0) }) + y,
    ensures
        is_some == is_other_some,
        is_some ==> a + x == b + y,
        !is_some ==> x == y,
{
    regroup(one(1), a, x);
    regroup(one(1), b, y);
    same_one(
        if is_some { 1 } else { 0 },
        if is_other_some { 1 } else { 0 },
        if is_some { a + x } else { x },
        if is_other_some { b + y } else { y },
    );
}

proof fn same_maybe(a: Option<Seq<u8>>, b: Option<Seq<u8>>, x: Seq<u8>, y: Seq<u8>)
    requires
        maybe(a) + x == maybe(b) + y,
        short_if_any(a),
        short_if_any(b),
    ensures
        a == b,
        x == y,
{
    same_presence(a is Some, framed(a->0), b is Some, framed(b->0), x, y);
    if a is Some {
        same_framed(a->0, b->0, x, y);
    }
}

proof fn same_variant(a: Variant<'_>, b: Variant<'_>, x: Seq<u8>, y: Seq<u8>)
    requires
        variant(a) + x == variant(b) + y,
        short_if_any(utf8_if_any(a.name)),
        short_if_any(utf8_if_any(b.name)),
    ensures
        alike(a, b),
        x == y,
{
    let (c, d) = (maybe(utf8_if_any(a.name)), maybe(utf8_if_any(b.name)));
    regroup(one(a.number), c, x);
    regroup(one(b.number), d, y);
    same_one(a.number, b.number, c + x, d + y);
    same_maybe(utf8_if_any(a.name), utf8_if_any(b.name), x, y);
}

proof fn same_role(a: Option<Variant<'_>>, b: Option<Variant<'_>>, x: Seq<u8>, y: Seq<u8>)
    requires
        role(a) + x == role(b) + y,
        a is Some ==> short_if_any(utf8_if_any(a->0.name)),
        b is Some ==> short_if_any(utf8_if_any(b->0.name)),
    ensures
        a is Some == b is Some,
        a is Some ==> alike(a->0, b->0),
        x == y,
{
    same_presence(a is Some, variant(a->0), b is Some, variant(b->0), x, y);
    if a is Some {
        same_variant(a->0, b->0, x, y);
    }
}

proof fn same_items(a: Seq<Seq<u8>>, b: Seq<Seq<u8>>, x: Seq<u8>, y: Seq<u8>)
    requires
        items(a) + x == items(b) + y,
        a.len() == b.len(),
        all_short(a),
        all_short(b),
    ensures
        a == b,
        x == y,
    decreases a.len(),
{
    if a.len() == 0 {
        assert(items(a) + x =~= x);
        assert(items(b) + y =~= y);
        assert(a =~= b);
    } else {
        let (c, d) = (a.skip(1), b.skip(1));
        regroup(framed(a[0]), items(c), x);
        regroup(framed(b[0]), items(d), y);
        same_framed(a[0], b[0], items(c) + x, items(d) + y);
        assert forall|i: int| 0 <= i < c.len() implies short(#[trigger] c[i]) by {
            assert(c[i] == a[i + 1]);
        }
        assert forall|i: int| 0 <= i < d.len() implies short(#[trigger] d[i]) by {
            assert(d[i] == b[i + 1]);
        }
        same_items(c, d, x, y);
        assert forall|i: int| 0 <= i < a.len() implies a[i] == b[i] by {
            if i > 0 {
                assert(c[i - 1] == a[i] && d[i - 1] == b[i]);
            }
        }
        assert(a =~= b);
    }
}

proof fn same_list(a: Seq<Seq<u8>>, b: Seq<Seq<u8>>, x: Seq<u8>, y: Seq<u8>)
    requires
        list(a) + x == list(b) + y,
        all_short(a),
        all_short(b),
    ensures
        a == b,
        x == y,
{
    regroup(count(a.len()), items(a), x);
    regroup(count(b.len()), items(b), y);
    same_count(a.len(), b.len(), items(a) + x, items(b) + y);
    same_items(a, b, x, y);
}

proof fn same_seconds(a: Option<u64>, b: Option<u64>)
    requires
        maybe(seconds(a)) == maybe(seconds(b)),
    ensures
        a == b,
{
    lemma_auto_spec_u64_to_from_le_bytes();
    same_maybe(seconds(a), seconds(b), Seq::empty(), Seq::empty());
    if a is Some {
        assert(spec_u64_from_le_bytes(eight(a->0)) == a->0);
        assert(spec_u64_from_le_bytes(eight(b->0)) == b->0);
    }
}

proof fn same_narrowed(a: Option<Narrowing<'_>>, b: Option<Narrowing<'_>>)
    requires
        narrowed(a) == narrowed(b),
        a is Some ==> narrowing_fits(a->0),
        b is Some ==> narrowing_fits(b->0),
    ensures
        a is Some == b is Some,
        a is Some ==> same_limits(a->0, b->0),
{
    let none = Seq::empty();
    same_presence(a is Some, limits(a->0), b is Some, limits(b->0), none, none);
    if a is Some {
        let (a, b) = (a->0, b->0);
        assert(limits(a) + none =~= limits(a));
        assert(limits(b) + none =~= limits(b));
        let (c, d) = (utf8_of_all(a.actions@), utf8_of_all(b.actions@));
        let (x, y) = (maybe(seconds(a.ttl_seconds)), maybe(seconds(b.ttl_seconds)));
        same_list(utf8_of_all(a.capabilities@), utf8_of_all(b.capabilities@), list(c) + x, list(d) + y);
        same_list(c, d, x, y);
        same_seconds(a.ttl_seconds, b.ttl_seconds);
    }
}

pub(crate) proof fn each_delegation_has_its_own_encoding(it: Delegation<'_>)
    ensures
        has_its_own_encoding(it),
{
    reveal(has_its_own_encoding);
    assert forall|other: Delegation<'_>| #![trigger encoding(other)]
        fits(it) && fits(other) && encoding(other) == encoding(it) implies same_delegation(other, it) by {
        same_encoding(other, it);
    }
}

proof fn same_encoding(a: Delegation<'_>, b: Delegation<'_>)
    requires
        encoding(a) == encoding(b),
        fits(a),
        fits(b),
    ensures
        same_delegation(a, b),
{
    reveal(encoding);
    let (x0, y0) = (
        framed(utf8(a.instance)) + (framed(utf8(a.token_endpoint)) + (framed(utf8(a.client_id)) + (one(a.subject) + (framed(utf8(a.credential)) + (role(a.actor_role) + (framed(utf8(a.actor_token)) + (framed(utf8(a.target_name)) + (variant(a.target_type) + (maybe(utf8_if_any(a.audience)) + (list(utf8_of_all(a.permissions@)) + (maybe(utf8_if_any(a.trust_domain)) + (one(a.enforced_by) + (narrowed(a.narrowing)))))))))))))),
        framed(utf8(b.instance)) + (framed(utf8(b.token_endpoint)) + (framed(utf8(b.client_id)) + (one(b.subject) + (framed(utf8(b.credential)) + (role(b.actor_role) + (framed(utf8(b.actor_token)) + (framed(utf8(b.target_name)) + (variant(b.target_type) + (maybe(utf8_if_any(b.audience)) + (list(utf8_of_all(b.permissions@)) + (maybe(utf8_if_any(b.trust_domain)) + (one(b.enforced_by) + (narrowed(b.narrowing)))))))))))))),
    );
    same_framed(utf8(a.domain), utf8(b.domain), x0, y0);
    let (x1, y1) = (
        framed(utf8(a.token_endpoint)) + (framed(utf8(a.client_id)) + (one(a.subject) + (framed(utf8(a.credential)) + (role(a.actor_role) + (framed(utf8(a.actor_token)) + (framed(utf8(a.target_name)) + (variant(a.target_type) + (maybe(utf8_if_any(a.audience)) + (list(utf8_of_all(a.permissions@)) + (maybe(utf8_if_any(a.trust_domain)) + (one(a.enforced_by) + (narrowed(a.narrowing))))))))))))),
        framed(utf8(b.token_endpoint)) + (framed(utf8(b.client_id)) + (one(b.subject) + (framed(utf8(b.credential)) + (role(b.actor_role) + (framed(utf8(b.actor_token)) + (framed(utf8(b.target_name)) + (variant(b.target_type) + (maybe(utf8_if_any(b.audience)) + (list(utf8_of_all(b.permissions@)) + (maybe(utf8_if_any(b.trust_domain)) + (one(b.enforced_by) + (narrowed(b.narrowing))))))))))))),
    );
    same_framed(utf8(a.instance), utf8(b.instance), x1, y1);
    let (x2, y2) = (
        framed(utf8(a.client_id)) + (one(a.subject) + (framed(utf8(a.credential)) + (role(a.actor_role) + (framed(utf8(a.actor_token)) + (framed(utf8(a.target_name)) + (variant(a.target_type) + (maybe(utf8_if_any(a.audience)) + (list(utf8_of_all(a.permissions@)) + (maybe(utf8_if_any(a.trust_domain)) + (one(a.enforced_by) + (narrowed(a.narrowing)))))))))))),
        framed(utf8(b.client_id)) + (one(b.subject) + (framed(utf8(b.credential)) + (role(b.actor_role) + (framed(utf8(b.actor_token)) + (framed(utf8(b.target_name)) + (variant(b.target_type) + (maybe(utf8_if_any(b.audience)) + (list(utf8_of_all(b.permissions@)) + (maybe(utf8_if_any(b.trust_domain)) + (one(b.enforced_by) + (narrowed(b.narrowing)))))))))))),
    );
    same_framed(utf8(a.token_endpoint), utf8(b.token_endpoint), x2, y2);
    let (x3, y3) = (
        one(a.subject) + (framed(utf8(a.credential)) + (role(a.actor_role) + (framed(utf8(a.actor_token)) + (framed(utf8(a.target_name)) + (variant(a.target_type) + (maybe(utf8_if_any(a.audience)) + (list(utf8_of_all(a.permissions@)) + (maybe(utf8_if_any(a.trust_domain)) + (one(a.enforced_by) + (narrowed(a.narrowing))))))))))),
        one(b.subject) + (framed(utf8(b.credential)) + (role(b.actor_role) + (framed(utf8(b.actor_token)) + (framed(utf8(b.target_name)) + (variant(b.target_type) + (maybe(utf8_if_any(b.audience)) + (list(utf8_of_all(b.permissions@)) + (maybe(utf8_if_any(b.trust_domain)) + (one(b.enforced_by) + (narrowed(b.narrowing))))))))))),
    );
    same_framed(utf8(a.client_id), utf8(b.client_id), x3, y3);
    let (x4, y4) = (
        framed(utf8(a.credential)) + (role(a.actor_role) + (framed(utf8(a.actor_token)) + (framed(utf8(a.target_name)) + (variant(a.target_type) + (maybe(utf8_if_any(a.audience)) + (list(utf8_of_all(a.permissions@)) + (maybe(utf8_if_any(a.trust_domain)) + (one(a.enforced_by) + (narrowed(a.narrowing)))))))))),
        framed(utf8(b.credential)) + (role(b.actor_role) + (framed(utf8(b.actor_token)) + (framed(utf8(b.target_name)) + (variant(b.target_type) + (maybe(utf8_if_any(b.audience)) + (list(utf8_of_all(b.permissions@)) + (maybe(utf8_if_any(b.trust_domain)) + (one(b.enforced_by) + (narrowed(b.narrowing)))))))))),
    );
    same_one(a.subject, b.subject, x4, y4);
    let (x5, y5) = (
        role(a.actor_role) + (framed(utf8(a.actor_token)) + (framed(utf8(a.target_name)) + (variant(a.target_type) + (maybe(utf8_if_any(a.audience)) + (list(utf8_of_all(a.permissions@)) + (maybe(utf8_if_any(a.trust_domain)) + (one(a.enforced_by) + (narrowed(a.narrowing))))))))),
        role(b.actor_role) + (framed(utf8(b.actor_token)) + (framed(utf8(b.target_name)) + (variant(b.target_type) + (maybe(utf8_if_any(b.audience)) + (list(utf8_of_all(b.permissions@)) + (maybe(utf8_if_any(b.trust_domain)) + (one(b.enforced_by) + (narrowed(b.narrowing))))))))),
    );
    same_framed(utf8(a.credential), utf8(b.credential), x5, y5);
    let (x6, y6) = (
        framed(utf8(a.actor_token)) + (framed(utf8(a.target_name)) + (variant(a.target_type) + (maybe(utf8_if_any(a.audience)) + (list(utf8_of_all(a.permissions@)) + (maybe(utf8_if_any(a.trust_domain)) + (one(a.enforced_by) + (narrowed(a.narrowing)))))))),
        framed(utf8(b.actor_token)) + (framed(utf8(b.target_name)) + (variant(b.target_type) + (maybe(utf8_if_any(b.audience)) + (list(utf8_of_all(b.permissions@)) + (maybe(utf8_if_any(b.trust_domain)) + (one(b.enforced_by) + (narrowed(b.narrowing)))))))),
    );
    same_role(a.actor_role, b.actor_role, x6, y6);
    let (x7, y7) = (
        framed(utf8(a.target_name)) + (variant(a.target_type) + (maybe(utf8_if_any(a.audience)) + (list(utf8_of_all(a.permissions@)) + (maybe(utf8_if_any(a.trust_domain)) + (one(a.enforced_by) + (narrowed(a.narrowing))))))),
        framed(utf8(b.target_name)) + (variant(b.target_type) + (maybe(utf8_if_any(b.audience)) + (list(utf8_of_all(b.permissions@)) + (maybe(utf8_if_any(b.trust_domain)) + (one(b.enforced_by) + (narrowed(b.narrowing))))))),
    );
    same_framed(utf8(a.actor_token), utf8(b.actor_token), x7, y7);
    let (x8, y8) = (
        variant(a.target_type) + (maybe(utf8_if_any(a.audience)) + (list(utf8_of_all(a.permissions@)) + (maybe(utf8_if_any(a.trust_domain)) + (one(a.enforced_by) + (narrowed(a.narrowing)))))),
        variant(b.target_type) + (maybe(utf8_if_any(b.audience)) + (list(utf8_of_all(b.permissions@)) + (maybe(utf8_if_any(b.trust_domain)) + (one(b.enforced_by) + (narrowed(b.narrowing)))))),
    );
    same_framed(utf8(a.target_name), utf8(b.target_name), x8, y8);
    let (x9, y9) = (
        maybe(utf8_if_any(a.audience)) + (list(utf8_of_all(a.permissions@)) + (maybe(utf8_if_any(a.trust_domain)) + (one(a.enforced_by) + (narrowed(a.narrowing))))),
        maybe(utf8_if_any(b.audience)) + (list(utf8_of_all(b.permissions@)) + (maybe(utf8_if_any(b.trust_domain)) + (one(b.enforced_by) + (narrowed(b.narrowing))))),
    );
    same_variant(a.target_type, b.target_type, x9, y9);
    let (x10, y10) = (
        list(utf8_of_all(a.permissions@)) + (maybe(utf8_if_any(a.trust_domain)) + (one(a.enforced_by) + (narrowed(a.narrowing)))),
        list(utf8_of_all(b.permissions@)) + (maybe(utf8_if_any(b.trust_domain)) + (one(b.enforced_by) + (narrowed(b.narrowing)))),
    );
    same_maybe(utf8_if_any(a.audience), utf8_if_any(b.audience), x10, y10);
    let (x11, y11) = (
        maybe(utf8_if_any(a.trust_domain)) + (one(a.enforced_by) + (narrowed(a.narrowing))),
        maybe(utf8_if_any(b.trust_domain)) + (one(b.enforced_by) + (narrowed(b.narrowing))),
    );
    same_list(utf8_of_all(a.permissions@), utf8_of_all(b.permissions@), x11, y11);
    let (x12, y12) = (
        one(a.enforced_by) + (narrowed(a.narrowing)),
        one(b.enforced_by) + (narrowed(b.narrowing)),
    );
    same_maybe(utf8_if_any(a.trust_domain), utf8_if_any(b.trust_domain), x12, y12);
    let (x13, y13) = (
        narrowed(a.narrowing),
        narrowed(b.narrowing),
    );
    same_one(a.enforced_by, b.enforced_by, x13, y13);
    same_narrowed(a.narrowing, b.narrowing);
}

} // verus!
