// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What a failed call says about the server.

use vstd::prelude::*;

use super::HttpTransportError;

verus! {

/// The request never left, so the server cannot have acted on it.
pub open spec fn never_arrived(error: HttpTransportError) -> bool {
    error is Connect || error is InvalidRequest || error is Rejected
}

/// The server may have acted on the request. This also holds when nobody knows.
pub open spec fn may_have_arrived(error: HttpTransportError) -> bool {
    !never_arrived(error)
}

} // verus!
