// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The bytes that the key of a cached delegated token is made from.
//!
//! Two delegations that differ in any part must not share a key, or one caller
//! gets a token that was minted for another. So each text has its length in front
//! of it, each list its count, and each optional part a tag that says whether it
//! is there. Verus proves that no two different delegations give the same bytes.
//!
//! Which parts a delegation has is up to the delegator, see its `cache/key.rs`.

mod plumbing;
#[cfg(verus)]
mod proofs;

use hmac::Hmac;
use plumbing::Encoder;
use sha2::Sha256;
#[cfg(verus)]
use vstd::prelude::*;

#[cfg(verus)]
use proofs::*;

/// An enum variant: its number, and its name if it is a custom one.
#[derive(Clone, Copy)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) struct Variant<'a> {
    pub(crate) number: u8,
    pub(crate) name: Option<&'a str>,
}

/// How a route narrows the token.
#[cfg_attr(verus, verus_verify)]
pub(crate) struct Narrowing<'a> {
    pub(crate) capabilities: Vec<&'a str>,
    pub(crate) actions: Vec<&'a str>,
    pub(crate) ttl_seconds: Option<u64>,
}

/// Every part of a delegation that decides which token comes back.
#[cfg_attr(verus, verus_verify)]
pub(crate) struct Delegation<'a> {
    pub(crate) domain: &'a str,
    pub(crate) instance: &'a str,
    pub(crate) token_endpoint: &'a str,
    pub(crate) client_id: &'a str,
    pub(crate) subject: u8,
    pub(crate) credential: &'a str,
    pub(crate) actor_role: Option<Variant<'a>>,
    pub(crate) actor_token: &'a str,
    pub(crate) target_name: &'a str,
    pub(crate) target_type: Variant<'a>,
    pub(crate) audience: Option<&'a str>,
    pub(crate) permissions: Vec<&'a str>,
    pub(crate) trust_domain: Option<&'a str>,
    pub(crate) enforced_by: u8,
    pub(crate) narrowing: Option<Narrowing<'a>>,
}

#[cfg_attr(verus, verus_verify)]
impl Encoder {
    #[cfg_attr(verus, verus_spec(
        ensures
            fed(*final(self)) == fed(*old(self)) + framed(value@),
    ))]
    fn bytes(&mut self, value: &[u8]) {
        self.absorb(&plumbing::length(value.len()));
        self.absorb(value);
        #[cfg(verus)]
        proof! { a_sum_can_be_regrouped(); }
    }

    #[cfg_attr(verus, verus_spec(
        ensures
            fed(*final(self)) == fed(*old(self)) + framed(utf8(value)),
    ))]
    fn text(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    #[cfg_attr(verus, verus_spec(
        ensures
            fed(*final(self)) == fed(*old(self)) + one(value),
    ))]
    fn tag(&mut self, value: u8) {
        self.absorb(&[value]);
        #[cfg(verus)]
        proof! { assert([value]@ =~= one(value)); }
    }

    /// The tag keeps an absent text apart from an empty one.
    #[cfg_attr(verus, verus_spec(
        ensures
            fed(*final(self)) == fed(*old(self)) + maybe(utf8_if_any(value)),
    ))]
    fn optional(&mut self, value: Option<&str>) {
        match value {
            None => self.tag(0),
            Some(text) => {
                self.tag(1);
                self.text(text);
            },
        }
        #[cfg(verus)]
        proof! { a_sum_can_be_regrouped(); }
    }

    #[cfg_attr(verus, verus_spec(
        ensures
            fed(*final(self)) == fed(*old(self)) + variant(value),
    ))]
    fn variant(&mut self, value: Variant<'_>) {
        self.tag(value.number);
        self.optional(value.name);
        #[cfg(verus)]
        proof! { a_sum_can_be_regrouped(); }
    }

    #[cfg_attr(verus, verus_spec(
        ensures
            fed(*final(self)) == fed(*old(self)) + role(value),
    ))]
    fn role(&mut self, value: Option<Variant<'_>>) {
        match value {
            None => self.tag(0),
            Some(variant) => {
                self.tag(1);
                self.variant(variant);
            },
        }
        #[cfg(verus)]
        proof! { a_sum_can_be_regrouped(); }
    }

    #[cfg_attr(verus, verus_spec(
        ensures
            fed(*final(self)) == fed(*old(self)) + list(utf8_of_all(values@)),
    ))]
    fn list(&mut self, values: &[&str]) {
        self.absorb(&plumbing::length(values.len()));
        let mut next = 0;
        #[cfg(verus)]
        proof! {
            let texts = utf8_of_all(values@);
            assert(texts.take(0) =~= Seq::empty());
            assert(fed(*self) =~= fed(*old(self)) + count(texts.len()) + items(texts.take(0)));
        }
        #[cfg_attr(verus, verus_spec(
            invariant
                next <= values.len(),
                fed(*self) == fed(*old(self)) + count(values@.len()) + items(utf8_of_all(values@).take(next as int)),
            ensures
                next == values.len(),
            decreases values.len() - next,
        ))]
        while let Some(text) = values.get(next) {
            next += 1;
            self.text(text);
            #[cfg(verus)]
            proof! {
                let texts = utf8_of_all(values@);
                let done = texts.take(next - 1);
                let text = texts[next - 1];
                one_more_item(done, text);
                regroup(fed(*old(self)) + count(texts.len()), items(done), framed(text));
                assert(texts.take(next as int) =~= done.push(text));
            }
        }
        #[cfg(verus)]
        proof! {
            let texts = utf8_of_all(values@);
            assert(texts.take(next as int) =~= texts);
            regroup(fed(*old(self)), count(texts.len()), items(texts));
        }
    }

    #[cfg_attr(verus, verus_spec(
        ensures
            fed(*final(self)) == fed(*old(self)) + limits(*value),
    ))]
    fn limits(&mut self, value: &Narrowing<'_>) {
        self.list(&value.capabilities);
        self.list(&value.actions);
        match value.ttl_seconds {
            None => self.tag(0),
            Some(ttl) => {
                self.tag(1);
                self.bytes(&plumbing::number(ttl));
            },
        }
        #[cfg(verus)]
        proof! { a_sum_can_be_regrouped(); }
    }

    #[cfg_attr(verus, verus_spec(
        ensures
            value is None ==> fed(*final(self)) == fed(*old(self)) + narrowed(None),
            value is Some ==> fed(*final(self)) == fed(*old(self)) + narrowed(Some(*value->0)),
    ))]
    fn narrowing(&mut self, value: Option<&Narrowing<'_>>) {
        match value {
            None => self.tag(0),
            Some(narrowing) => {
                self.tag(1);
                self.limits(narrowing);
            },
        }
        #[cfg(verus)]
        proof! { a_sum_can_be_regrouped(); }
    }

    /// Feed the delegation. Whatever other delegation gives the same bytes is the
    /// same in every part.
    #[cfg_attr(verus, verus_spec(
        ensures
            fed(*final(self)) == fed(*old(self)) + encoding(*delegation),
            has_its_own_encoding(*delegation),
    ))]
    fn delegation(&mut self, delegation: &Delegation<'_>) {
        self.text(delegation.domain);
        self.text(delegation.instance);
        self.text(delegation.token_endpoint);
        self.text(delegation.client_id);
        self.tag(delegation.subject);
        self.text(delegation.credential);
        self.role(delegation.actor_role);
        self.text(delegation.actor_token);
        self.text(delegation.target_name);
        self.variant(delegation.target_type);
        self.optional(delegation.audience);
        self.list(&delegation.permissions);
        self.optional(delegation.trust_domain);
        self.tag(delegation.enforced_by);
        self.narrowing(delegation.narrowing.as_ref());
        #[cfg(verus)]
        proof! {
            fed_in_order(fed(*old(self)), *delegation);
            each_delegation_has_its_own_encoding(*delegation);
        }
    }
}

/// The key for a delegation: the tag of its bytes under `keyed`.
pub(crate) fn key(keyed: Hmac<Sha256>, delegation: &Delegation<'_>) -> [u8; 32] {
    let mut encoder = Encoder(keyed);
    encoder.delegation(delegation);
    encoder.finish()
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use hmac::{KeyInit as _, Mac as _};

    use super::*;

    fn keyed() -> Hmac<Sha256> {
        Hmac::new_from_slice(b"secret").unwrap()
    }

    fn example<'a>() -> Delegation<'a> {
        Delegation {
            domain: "d",
            instance: "in",
            token_endpoint: "url",
            client_id: "",
            subject: 9,
            credential: "\u{e9}",
            actor_role: Some(Variant {
                number: 8,
                name: Some("r"),
            }),
            actor_token: "t",
            target_name: "n",
            target_type: Variant {
                number: 7,
                name: None,
            },
            audience: Some("a"),
            permissions: vec!["p", "qq"],
            trust_domain: None,
            enforced_by: 6,
            narrowing: Some(Narrowing {
                capabilities: vec!["c"],
                actions: vec![],
                ttl_seconds: Some(258),
            }),
        }
    }

    /// Also shows that the HMAC gets every byte, in order.
    #[test]
    fn a_key_is_the_tag_of_the_bytes() {
        let mut expected = keyed();
        for part in [
            &b"\x01\0\0\0d\x02\0\0\0in\x03\0\0\0url\0\0\0\0\x09"[..],
            b"\x02\0\0\0\xc3\xa9",
            b"\x01\x08\x01\x01\0\0\0r\x01\0\0\0t",
            b"\x01\0\0\0n\x07\0\x01\x01\0\0\0a",
            b"\x02\0\0\0\x01\0\0\0p\x02\0\0\0qq\0\x06",
            b"\x01\x01\0\0\0\x01\0\0\0c\0\0\0\0",
            b"\x01\x08\0\0\0\x02\x01\0\0\0\0\0\0",
        ] {
            expected.update(part);
        }
        let expected: [u8; 32] = expected.finalize().into_bytes().into();
        assert_eq!(key(keyed(), &example()), expected);
    }

    #[test]
    fn numbers_keep_their_order_of_bytes() {
        assert_eq!(plumbing::length(0x0102_0304), [4, 3, 2, 1]);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(plumbing::length(1 << 32), [0xff; 4]);
        assert_eq!(
            plumbing::number(0x0102_0304_0506_0708),
            [8, 7, 6, 5, 4, 3, 2, 1]
        );
    }
}
