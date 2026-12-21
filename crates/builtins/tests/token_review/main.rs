// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! End to end behaviour of the Kubernetes `TokenReview` resolver, from a config
//! block and a scripted API server through to a populated identity slot.
//!
//! Response bodies in `fixtures/` were captured from a real API server,
//! which omits `authenticated` when it refuses a token.

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    reason = "test and example code"
)]

mod backend;
#[cfg(feature = "jwt")]
mod bearer_issuer;
#[cfg(feature = "jwt")]
#[path = "../jwt/common/mod.rs"]
mod jwt_support;
mod resolver;

pub mod support;
