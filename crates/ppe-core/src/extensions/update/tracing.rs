// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Stands in for the `tracing` crate while Verus reads [`super`].
//!
//! Its macros expand to nothing, so the proofs do not see the arguments of a log
//! line. An argument that changed state, or that never returned, would be missed.

macro_rules! ignored {
    ($($argument:tt)*) => {
        ()
    };
}

pub(super) use {
    ignored as debug, ignored as error, ignored as info, ignored as trace, ignored as warn,
};
