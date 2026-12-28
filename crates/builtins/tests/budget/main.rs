// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Budget admission behavior.
//!
//! The normalization fixture is the table shared with the Metering Service:
//! both sides must agree on it, or flags are written under one value and read
//! under another.

mod engine;
mod live;
mod normalize;
