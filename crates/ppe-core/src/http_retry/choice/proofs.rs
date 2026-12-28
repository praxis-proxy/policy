// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! When it is right to repeat a call.

use vstd::prelude::*;

use crate::http::HttpTransportError;
use crate::http::error::proofs::may_have_arrived;

verus! {

/// The same call would end the same way.
pub(in crate::http_retry) open spec fn is_final(error: HttpTransportError) -> bool {
    ||| error is Rejected
    ||| error is InvalidRequest
    ||| error is ResponseTooLarge
    ||| error is UnauthorizedIo
    ||| error is UnauthorizedResponseTooLarge
}

/// A call that may have arrived is repeated only if its caller said that it is
/// safe to.
pub(in crate::http_retry) open spec fn may_be_repeated(
    repeats_delivered: bool,
    error: HttpTransportError,
) -> bool {
    !is_final(error) && (may_have_arrived(error) ==> repeats_delivered)
}

} // verus!
