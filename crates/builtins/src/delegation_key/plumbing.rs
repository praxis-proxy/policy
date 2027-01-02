// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The [`Encoder`], and the steps that call the HMAC and turn numbers into bytes.
//!
//! Verus believes the contracts here and does not read the code behind them.
//! Each contract has a test in `super::tests` that must fail when the code
//! breaks it.

use hmac::{Hmac, Mac as _};
use sha2::Sha256;
#[cfg(verus)]
use vstd::prelude::*;

#[cfg(verus)]
use super::proofs::{count, eight, fed};

/// Feeds an HMAC, so that the credential is never copied into a buffer.
#[cfg_attr(verus, verus_verify(external_body))]
pub(crate) struct Encoder(pub(super) Hmac<Sha256>);

#[cfg_attr(verus, verus_verify)]
impl Encoder {
    #[cfg_attr(verus, verus_verify(external_body))]
    #[cfg_attr(verus, verus_spec(
        ensures
            fed(*final(self)) == fed(*old(self)) + bytes@,
    ))]
    pub(super) fn absorb(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    #[cfg_attr(verus, verus_verify(external_body))]
    pub(super) fn finish(self) -> [u8; 32] {
        self.0.finalize().into_bytes().into()
    }
}

/// `u32`, so that the bytes are the same on every platform. No token or setting
/// reaches 4 GiB.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(bytes =>
    ensures
        bytes@ == count(size as nat),
))]
pub(super) fn length(size: usize) -> [u8; 4] {
    u32::try_from(size).unwrap_or(u32::MAX).to_le_bytes()
}

#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(bytes =>
    ensures
        bytes@ == eight(value),
))]
pub(super) fn number(value: u64) -> [u8; 8] {
    value.to_le_bytes()
}
