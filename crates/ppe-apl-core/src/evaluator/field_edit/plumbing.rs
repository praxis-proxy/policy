// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Steps of [`super::FieldEdit::run`] that look into JSON.
//!
//! Verus believes the contracts here and does not read the code behind them.
//! Each contract has a test in `super::tests` that must fail when the code
//! breaks it. A step that hides a value belongs in [`super`], where it is
//! proved.

use serde_json::Value;
#[cfg(verus)]
use vstd::prelude::*;

use super::super::eval_expression;
#[cfg(verus)]
use super::proofs::{digest_of, says, text_of};
use crate::attributes::AttributeBag;
use crate::pipeline::{Stage, TypeCheck};
use crate::rules::Expression;

/// The text of a string value.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(text =>
    ensures
        text is Some <==> text_of(*value) is Some,
        text is Some ==> text->0@ == text_of(*value)->0,
))]
pub(super) fn as_text(value: &Value) -> Option<&str> {
    value.as_str()
}

/// A string value that holds `text`.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(value =>
    ensures
        text_of(value) == Some(text@),
))]
pub(super) fn string(text: String) -> Value {
    Value::String(text)
}

/// The characters of a text.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(characters =>
    ensures
        characters@ == text@,
))]
pub(super) fn characters(text: &str) -> Vec<char> {
    text.chars().collect()
}

/// The text with these characters.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(text =>
    ensures
        text@ == characters@,
))]
pub(super) fn text_from(characters: &[char]) -> String {
    characters.iter().collect()
}

/// Whether the condition of a `redact` holds, or why that has no answer.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        says(*condition, *bag, result),
))]
pub(super) fn holds(condition: &Expression, bag: &AttributeBag) -> Result<bool, String> {
    match eval_expression(condition, bag) {
        Ok(holds) => Ok(holds),
        Err(unanswered) => Err(why(&unanswered)),
    }
}

/// Why a condition has no answer.
#[cfg_attr(verus, verus_verify(external_body))]
fn why(unanswered: &super::super::Unorderable) -> String {
    unanswered.reason()
}

/// A digest that stands for the value. Simple and deterministic: it is fine
/// for de-identification, not for cryptographic use.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(digest =>
    ensures
        digest@ == digest_of(*value),
))]
pub(super) fn digest(value: &Value) -> String {
    use std::hash::{Hash as _, Hasher as _};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    value_for_hash(value).hash(&mut h);
    format!("hash:{:016x}", h.finish())
}

/// Why a value that is not a string cannot be masked.
#[cfg_attr(verus, verus_verify(external_body))]
pub(super) fn not_text(value: &Value) -> String {
    format!("mask(...) requires string value, got {}", value_kind(value))
}

/// Why a stage that only looks at the value rejects it, if it does.
#[cfg_attr(verus, verus_verify(external_body))]
pub(in crate::evaluator) fn refusal(stage: &Stage, value: &Value) -> Option<String> {
    match stage {
        Stage::Type(tc) => (!type_check(tc, value))
            .then(|| format!("expected {:?}, got {}", tc, value_kind(value))),
        Stage::Length { min, max } => {
            let Some(s) = value.as_str() else {
                return Some(format!(
                    "len(...) requires string value, got {}",
                    value_kind(value)
                ));
            };
            let len = s.chars().count();
            (min.is_some_and(|m| len < m) || max.is_some_and(|m| len > m))
                .then(|| format!("length {len} outside [{min:?}, {max:?}]"))
        },
        Stage::Range { min, max } => {
            let Some(n) = value.as_i64() else {
                return Some(format!(
                    "range requires integer value, got {}",
                    value_kind(value)
                ));
            };
            (min.is_some_and(|m| n < m) || max.is_some_and(|m| n > m))
                .then(|| format!("value outside [{min:?}, {max:?}]"))
        },
        Stage::Enum { values } => {
            let Some(s) = value.as_str() else {
                return Some(format!(
                    "enum(...) requires string value, got {}",
                    value_kind(value)
                ));
            };
            (!values.iter().any(|v| v == s)).then(|| format!("value not in enum {values:?}"))
        },
        Stage::Regex { pattern } => {
            // Compile-at-eval for now. A future step can swap to a
            // route-level pre-compile cache keyed by pattern.
            let re = match regex::Regex::new(pattern) {
                Ok(r) => r,
                Err(e) => return Some(format!("invalid regex `{pattern}`: {e}")),
            };
            let Some(s) = value.as_str() else {
                return Some(format!(
                    "regex requires string value, got {}",
                    value_kind(value)
                ));
            };
            (!re.is_match(s)).then(|| format!("value did not match regex `{pattern}`"))
        },
        // Named-validator dispatch is not implemented in this build. The
        // parser rejects `validate(...)` at compile time (parser.rs); this
        // branch covers IR built programmatically bypassing the parser. Same
        // shape as the parser's diagnostic — operators reach for `regex(...)`
        // or `run(...)` instead.
        Stage::Validate { name } => Some(format!(
            "`validate({name})` is not implemented; use `regex(...)` or `run({name})` instead",
        )),
        Stage::Mask { .. }
        | Stage::Redact { .. }
        | Stage::Omit
        | Stage::Hash
        | Stage::Taint { .. }
        | Stage::Plugin { .. }
        | Stage::Scan { .. } => None,
    }
}

pub(super) fn type_check(tc: &TypeCheck, v: &serde_json::Value) -> bool {
    match tc {
        TypeCheck::Str => v.is_string(),
        TypeCheck::Int => v.is_i64(),
        TypeCheck::Bool => v.is_boolean(),
        TypeCheck::Float => v.is_f64() || v.is_i64(),
        TypeCheck::Email => v
            .as_str()
            .is_some_and(|s| s.contains('@') && s.contains('.')),
        TypeCheck::Url => v
            .as_str()
            .is_some_and(|s| s.starts_with("http://") || s.starts_with("https://")),
        TypeCheck::Uuid => v.as_str().is_some_and(is_uuid_shape),
    }
}

fn is_uuid_shape(s: &str) -> bool {
    // 8-4-4-4-12 hex with `-` separators.
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if b != b'-' {
                    return false;
                }
            },
            _ => {
                if !b.is_ascii_hexdigit() {
                    return false;
                }
            },
        }
    }
    true
}

pub(super) fn value_kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(n) if n.is_i64() => "int",
        serde_json::Value::Number(_) => "float",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// Stable byte representation of a value for hashing — `serde_json`'s
/// `to_string` is canonical enough for our use.
fn value_for_hash(v: &serde_json::Value) -> String {
    serde_json::to_string(v).unwrap_or_default()
}
