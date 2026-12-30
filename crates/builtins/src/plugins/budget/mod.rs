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
/// Constructs the plugin from configuration.
pub mod factory;
/// The admission read and the report handed to the usage event.
pub mod handlers;
/// The [`backend::AdmissionBackend`] over the `metering-admission` crate.
pub mod metering;
/// The single normalization applied to identity and resource values.
pub mod normalize;
/// The Metering Service's flag store, over the shared Valkey pool.
pub mod store;
mod subjects;

pub use factory::{BudgetFactory, KIND};
