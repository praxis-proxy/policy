// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Experimental budget admission against the Metering Service's precomputed
//! admission flags.
//!
//! Stability: experimental (`experimental-budget` feature). Not covered by semver;
//! not for production.
//!
//! Admission flags are keyed on identity and resource values the Metering
//! Service matches byte-exactly, so every value passes through [`normalize`]
//! before it becomes key material.
//!
//! [`normalize`]: normalize::normalize

/// The admission read contract and its request and result types.
pub mod backend;
/// Plugin configuration and its load validation.
pub mod config;
/// The single normalization applied to identity and resource values.
pub mod normalize;
