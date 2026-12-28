// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// JSON args/result payload → AttributeBag.
//
// Leaf scalars at any nesting depth land in the bag under their dotted
// path. For args/result, nested objects also mark their own path and recurse;
// scalar arrays flatten into a StringSet,
// numbers and bools rendered as strings (empty array → empty set); arrays
// holding a nested array or object receive a non-scalar marker, and one holding
// a number that may have been rounded is noted as such.
//
// The prefix itself is the key when the JSON root is not an object:
//   `"hello"`           → `args` : String("hello")
//   `["a", "b"]`        → `args` : StringSet({"a","b"})
//   `{ "include_ssn": true, "user": { "id": "alice", "roles": ["hr"] } }`
//                       → `args.include_ssn` : Bool(true)
//                         `args.user.id`     : String("alice")
//                         `args.user.roles`  : StringSet({"hr"})
//
// In args/result, null values receive a non-scalar marker, distinct from a
// missing key. Two fields that flatten to one key are refused, and so is a
// dotted member name that reaches beneath a list the bag cannot show. Claim,
// data, framework, and custom paths retain their existing flattening semantics.

use praxis_policy_apl_core::{AttributeBag, AttributeValue};
use serde_json::Value;
use std::collections::HashSet;

use crate::constants::{BAG_ARGS_PREFIX, BAG_RESULT_PREFIX};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// How long the attribute keys of one args or result payload may be together.
///
/// Each key repeats the names of all objects around its field. Without a limit,
/// a small payload with long names and many fields deep inside could take
/// gigabytes.
pub const MAX_KEY_BYTES: usize = 16_777_216; // 16 MiB

/// The end of the `i64` range, which is an exact double.
const I64_END: f64 = 9.223_372_036_854_776e18; // 2^63

/// From here on, an `f64` cannot tell whole numbers apart.
const TWO_TO_THE_53: f64 = 9_007_199_254_740_992.0; // 2^53

/// Fields of an args or result payload that a policy could mistake for one
/// another at one bag key.
///
/// Either two of them flatten to it, as in `{"a": {"b": 1}, "a.b": 2}` at
/// `args.a.b`, or one does beneath a list that holds objects or lists, as in
/// `{"a": [{"b": 1}], "a.b": 2}`. The bag does not show what such a list holds.
///
/// A route refuses such a payload: a policy reading the key could judge the
/// value the tool ignores.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("more than one payload field may be read as the attribute key `{key}`")]
pub struct AmbiguousKey {
    /// The bag key in question.
    pub key: String,
}

/// Why an args or result payload cannot be read as attributes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FlattenError {
    /// A policy could mistake two fields for one another.
    #[error(transparent)]
    AmbiguousKey(#[from] AmbiguousKey),
    /// The attribute keys of all fields take more than [`MAX_KEY_BYTES`].
    #[error("the attribute keys of the payload take more than {MAX_KEY_BYTES} bytes")]
    KeysTooLong,
}

/// Flatten an args JSON value into bag keys. An object writes
/// `args.<dotted>` children; a top-level scalar or scalar array writes
/// the bare key `args`.
///
/// # Errors
/// Returns [`FlattenError::AmbiguousKey`] when two fields flatten to the same
/// key, or one flattens to a key beneath a list that holds objects or lists. A
/// dotted member name that collides with nothing is accepted. Returns
/// [`FlattenError::KeysTooLong`] when all keys together exceed
/// [`MAX_KEY_BYTES`].
///
/// ```
/// use praxis_policy_apl_cmf::{AmbiguousKey, FlattenError, extract_args};
/// use praxis_policy_apl_core::AttributeBag;
/// use serde_json::json;
///
/// let mut bag = AttributeBag::new();
/// extract_args(&json!({"payment.amount": 5}), &mut bag)?;
/// assert_eq!(bag.get_int("args.payment.amount"), Some(5));
///
/// let ambiguous = json!({"payment": {"amount": 1_000_000}, "payment.amount": 5});
/// let error = extract_args(&ambiguous, &mut AttributeBag::new()).unwrap_err();
/// let key = "args.payment.amount".to_owned();
/// assert_eq!(error, FlattenError::AmbiguousKey(AmbiguousKey { key }));
/// # Ok::<(), FlattenError>(())
/// ```
pub fn extract_args(args: &Value, bag: &mut AttributeBag) -> Result<(), FlattenError> {
    // `walk` builds dotted paths itself; strip the trailing `.` from
    // the canonical prefix to match its signature.
    walk_payload(args, BAG_ARGS_PREFIX.trim_end_matches('.'), bag)
}

/// Flatten a result JSON value into bag keys. Same shapes as
/// [`extract_args`], under `result` / `result.<dotted>`.
///
/// # Errors
/// Returns [`FlattenError`] as [`extract_args`] does.
pub fn extract_result(result: &Value, bag: &mut AttributeBag) -> Result<(), FlattenError> {
    walk_payload(result, BAG_RESULT_PREFIX.trim_end_matches('.'), bag)
}

/// Flatten a static attribute tree into `data.*` keys. Same walk as
/// args/result — nested objects recurse, scalar arrays become
/// `StringSet`s (so `data.tenants.x.allowed_models` supports `contains`
/// and interpolated `restrict` references), an empty array an empty set.
pub fn extract_data(tree: &praxis_policy_apl_core::AttributeTree, bag: &mut AttributeBag) {
    walk(tree.as_value(), "data", bag);
    note_names(tree.as_value(), "data", bag);
}

/// Note the names in `value` if it is an object. See [`AttributeBag::note_names`].
pub(crate) fn note_names(value: &Value, prefix: &str, bag: &mut AttributeBag) {
    if let Value::Object(members) = value {
        bag.note_names(prefix, members);
    }
}

pub(crate) fn walk(value: &Value, prefix: &str, bag: &mut AttributeBag) {
    // Only the args and result walk refuses anything, so this one cannot fail.
    let _ = walk_inner(value, prefix, bag, None);
}

/// What the args and result walk has seen, for [`refuse_beneath_lists`] and the
/// limit on the keys.
#[derive(Default)]
struct Seen {
    /// Paths of the lists that hold objects or lists.
    lists: Vec<String>,
    /// Whether a member name holds a `.`. Without one, no key is beneath a list.
    dotted_name: bool,
    /// How many bytes the keys take so far.
    key_bytes: usize,
}

fn walk_payload(value: &Value, prefix: &str, bag: &mut AttributeBag) -> Result<(), FlattenError> {
    let mut seen = Seen::default();
    walk_inner(value, prefix, bag, Some(&mut seen))?;
    note_names(value, prefix, bag);
    Ok(refuse_beneath_lists(&seen, bag)?)
}

/// Refuse a key beneath a list that holds objects or lists. The walk does not
/// flatten such a list, so the key came from a dotted member name, and a rule on
/// `args.o.id` would read `"o.id"` while the tool reads the `id` inside `o`.
fn refuse_beneath_lists(seen: &Seen, bag: &AttributeBag) -> Result<(), AmbiguousKey> {
    if seen.lists.is_empty() || !seen.dotted_name {
        return Ok(());
    }
    // Sorted, so that each list costs one search: the caller chooses how many
    // lists and keys there are.
    let mut keys: Vec<&str> = bag.iter().map(|(key, _)| key).collect();
    keys.sort_unstable();
    for list in &seen.lists {
        let beneath = format!("{list}.");
        let next = keys.partition_point(|key| *key < beneath.as_str());
        if let Some(key) = keys.get(next).filter(|key| key.starts_with(&beneath)) {
            return Err(AmbiguousKey {
                key: (*key).to_owned(),
            });
        }
    }
    Ok(())
}

/// Flatten `value` under `prefix`. `payload` is given for args and result, and
/// selects their semantics: non-scalars are marked, a key written twice is
/// refused, and all keys together have a limit.
fn walk_inner(
    value: &Value,
    prefix: &str,
    bag: &mut AttributeBag,
    mut payload: Option<&mut Seen>,
) -> Result<(), FlattenError> {
    if payload.is_some() && bag.get(prefix).is_some() {
        return Err(FlattenError::AmbiguousKey(AmbiguousKey {
            key: prefix.to_owned(),
        }));
    }
    match value {
        Value::Object(map) => {
            if payload.is_some() && !prefix.is_empty() {
                bag.set(prefix, AttributeValue::NonScalar);
            }
            for (key, sub) in map {
                if let Some(seen) = payload.as_deref_mut() {
                    seen.dotted_name |= key.contains('.');
                    seen.key_bytes += prefix.len() + 1 + key.len();
                    if seen.key_bytes > MAX_KEY_BYTES {
                        return Err(FlattenError::KeysTooLong);
                    }
                }
                let dotted = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                walk_inner(sub, &dotted, bag, payload.as_deref_mut())?;
            }
        },
        Value::Array(items) => {
            // Promote scalar arrays to StringSet — supports
            // `args.tags contains "urgent"` predicates. Numbers and bools
            // render to their string form: a claim arrives in whatever
            // shape the IdP minted, and coercing beats denying every user
            // of a provider that emits `"group_ids": [1, 2]`.
            let mut set: HashSet<String> = HashSet::new();
            let mut ok = true;
            let mut rounded = false;
            for item in items {
                match item {
                    Value::String(s) => {
                        set.insert(s.clone());
                    },
                    Value::Number(n) => {
                        rounded |= may_be_rounded(n);
                        set.insert(number_text(n));
                    },
                    Value::Bool(b) => {
                        set.insert(b.to_string());
                    },
                    // Null is absent, so it contributes no element.
                    Value::Null => {},
                    // Nested arrays/objects have no bag representation.
                    Value::Array(_) | Value::Object(_) => {
                        ok = false;
                        break;
                    },
                }
            }
            // Empty arrays included: a strict PDP errors on a missing key
            // but evaluates an empty set fine. See `security.rs`.
            if ok && payload.is_some() && rounded {
                // The text of a rounded number can be a neighbor's, so a caller
                // could hide a number behind it.
                bag.set_rounded_list(prefix, set);
            } else if ok {
                bag.set(prefix, set);
            } else if let Some(seen) = payload {
                bag.set(prefix, AttributeValue::NonScalar);
                seen.lists.push(prefix.to_owned());
            }
        },
        Value::String(s) => bag.set(prefix, s.clone()),
        Value::Bool(b) => bag.set(prefix, *b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                bag.set(prefix, i);
            } else if let Some(f) = n.as_f64() {
                bag.set(prefix, f);
            }
        },
        Value::Null if payload.is_some() => bag.set(prefix, AttributeValue::NonScalar),
        Value::Null => {},
    }
    Ok(())
}

/// Whether `n` may differ from the number that was sent. JSON numbers with a
/// decimal point or an exponent, and integers past 64 bits, are read as `f64`,
/// which cannot tell whole numbers apart from 2^53 on.
fn may_be_rounded(n: &serde_json::Number) -> bool {
    n.is_f64() && n.as_f64().is_some_and(|f| f.abs() >= TWO_TO_THE_53)
}

/// A list item's number as text. `5.0` becomes `5`, so a sender cannot hide a
/// JSON number from `contains` and `in` by the way it is written. An item that is
/// sent as text, such as `"05"`, stays as it is.
#[allow(
    clippy::cast_possible_truncation,
    reason = "`f` is whole and inside the i64 range, so the cast is exact"
)]
fn number_text(n: &serde_json::Number) -> String {
    match n.as_f64() {
        Some(f) if n.is_f64() && f.fract() == 0.0 && (-I64_END..I64_END).contains(&f) => {
            (f as i64).to_string()
        },
        _ => n.to_string(),
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn present_non_scalars_are_distinct_from_missing_keys() {
        let mut bag = AttributeBag::new();
        extract_args(
            &json!({
                "object": { "nested": 1 },
                "null": null,
                "nested_array": [[1]],
            }),
            &mut bag,
        )
        .unwrap();
        for key in ["args.object", "args.null", "args.nested_array"] {
            assert_eq!(bag.get(key), Some(&AttributeValue::NonScalar), "{key}");
        }
        assert!(bag.get("args.missing").is_none());
        assert_eq!(bag.get_int("args.object.nested"), Some(1));
    }

    #[test]
    fn a_dotted_key_colliding_with_a_nested_path_is_refused() {
        for (args, key) in [
            (
                r#"{"order":{"payment":{"amount":1000000},"payment.amount":5}}"#,
                "args.order.payment.amount",
            ),
            (
                r#"{"order":{"payment.amount":5,"payment":{"amount":1000000}}}"#,
                "args.order.payment.amount",
            ),
            (r#"{"a.b":{"c":1},"a":{"b":{"d":2}}}"#, "args.a.b"),
            (r#"{"a":{"b":{"c":1}},"a.b":5}"#, "args.a.b"),
        ] {
            let result = extract_args(
                &serde_json::from_str(args).unwrap(),
                &mut AttributeBag::new(),
            );
            assert_eq!(
                result,
                Err(FlattenError::AmbiguousKey(AmbiguousKey {
                    key: key.to_owned()
                })),
                "{args} must be refused"
            );
        }
        let result = extract_result(
            &serde_json::from_str(r#"{"a":{"b":"real"},"a.b":"decoy"}"#).unwrap(),
            &mut AttributeBag::new(),
        );
        assert_eq!(
            result,
            Err(FlattenError::AmbiguousKey(AmbiguousKey {
                key: "result.a.b".to_owned()
            })),
            "a result collision must be refused"
        );
    }

    #[test]
    fn a_dotted_key_beneath_a_list_the_bag_cannot_show_is_refused() {
        for (args, key) in [
            (r#"{"o":[{"id":"bad"}],"o.id":"ok"}"#, "args.o.id"),
            (r#"{"o.id":"ok","o":[{"id":"bad"}]}"#, "args.o.id"),
            (r#"{"o":[["bad"]],"o.id":"ok"}"#, "args.o.id"),
            (r#"{"o":["x",{}],"o.id":{}}"#, "args.o.id"),
            (r#"{"o":[{}],"o.a.id":"ok"}"#, "args.o.a.id"),
            (r#"{"a":{"o":[{}],"o.id":"ok"}}"#, "args.a.o.id"),
            (r#"{"a":{"o":[{}]},"a.o.id":"ok"}"#, "args.a.o.id"),
            (r#"{"a.o":[{}],"a":{"o.id":"ok"}}"#, "args.a.o.id"),
            // Neither the other list nor the key that sorts between hides it.
            (r#"{"n":[{}],"o":[{}],"o-":1,"o.id":"ok"}"#, "args.o.id"),
            // Nor does a plain name after it.
            (r#"{"o":[{}],"o.id":"ok","z":1}"#, "args.o.id"),
        ] {
            let args: Value = serde_json::from_str(args).unwrap();
            assert_eq!(
                extract_args(&args, &mut AttributeBag::new()),
                Err(FlattenError::AmbiguousKey(AmbiguousKey {
                    key: key.to_owned()
                })),
                "{args} must be refused"
            );
            assert_eq!(
                extract_result(&args, &mut AttributeBag::new()),
                Err(FlattenError::AmbiguousKey(AmbiguousKey {
                    key: key.replacen("args", "result", 1)
                })),
                "{args} must be refused as a result"
            );
        }
        for args in [
            r#"{"o":[{"id":"bad"}]}"#,
            r#"{"o":[{"a.id":"bad"}]}"#,
            r#"{"o":[{}],"order.id":"ok"}"#,
            r#"{"o":[{}],"p":[1],"p.id":"ok"}"#,
        ] {
            let args: Value = serde_json::from_str(args).unwrap();
            assert_eq!(
                extract_args(&args, &mut AttributeBag::new()),
                Ok(()),
                "{args} must be kept"
            );
        }
    }

    #[test]
    fn the_keys_of_a_payload_have_a_limit() {
        // `key_bytes` counts `args.<name>` and one `args.<name>.<field>` each.
        let payload = |name: usize, fields: usize| {
            let inside: serde_json::Map<_, _> = (0..fields)
                .map(|field| (format!("{field:04}"), json!(1)))
                .collect();
            json!({ "n".repeat(name): inside })
        };
        let name = MAX_KEY_BYTES / 1024 - 10;
        let largest = payload(name, 1023);
        let mut bag = AttributeBag::new();
        extract_args(&largest, &mut bag).unwrap();
        assert_eq!(bag.len(), 1025, "`args`, the object and its fields");

        let too_long = payload(name + 1, 1023);
        let mut bag = AttributeBag::new();
        assert_eq!(
            extract_args(&too_long, &mut bag),
            Err(FlattenError::KeysTooLong)
        );
        assert_eq!(
            extract_result(&too_long, &mut AttributeBag::new()),
            Err(FlattenError::KeysTooLong)
        );
    }

    #[test]
    fn a_small_payload_cannot_fill_the_memory_with_its_keys() {
        let mut payload: Value = (0..20_000)
            .map(|field| (format!("{field}"), json!(1)))
            .collect::<serde_json::Map<_, _>>()
            .into();
        for _ in 0..100 {
            payload = json!({ "n".repeat(2_000): payload });
        }
        assert!(payload.to_string().len() < 500_000);
        let mut bag = AttributeBag::new();
        assert_eq!(
            extract_args(&payload, &mut bag),
            Err(FlattenError::KeysTooLong)
        );
        let held: usize = bag.iter().map(|(key, _)| key.len()).sum();
        assert!(held <= MAX_KEY_BYTES, "{held}");
    }

    #[test]
    fn a_dotted_key_that_collides_with_nothing_is_kept() {
        let mut bag = AttributeBag::new();
        extract_args(
            &json!({"payment.amount": 5, "a": 1, "a.b": 2, "tags": ["x"], "tags.n": 3}),
            &mut bag,
        )
        .unwrap();
        assert_eq!(bag.get_int("args.payment.amount"), Some(5));
        assert_eq!(bag.get_int("args.a"), Some(1));
        assert_eq!(bag.get_int("args.a.b"), Some(2));
        assert_eq!(bag.get_int("args.tags.n"), Some(3));
    }

    #[test]
    fn args_scalars_at_top_level() {
        let args = json!({ "include_ssn": true, "amount": 100, "name": "alice" });
        let mut bag = AttributeBag::new();
        extract_args(&args, &mut bag).unwrap();
        assert_eq!(bag.get_bool("args.include_ssn"), Some(true));
        assert_eq!(bag.get_int("args.amount"), Some(100));
        assert_eq!(bag.get_string("args.name"), Some("alice"));
    }

    #[test]
    fn top_level_scalar_payload_uses_the_bare_prefix() {
        let mut bag = AttributeBag::new();
        extract_args(&json!("hello"), &mut bag).unwrap();
        assert_eq!(bag.get_string("args"), Some("hello"));
        assert_eq!(bag.len(), 1);

        let mut bag = AttributeBag::new();
        extract_args(&json!(true), &mut bag).unwrap();
        assert_eq!(bag.get_bool("args"), Some(true));
        assert_eq!(bag.len(), 1);

        let mut bag = AttributeBag::new();
        extract_result(&json!(42), &mut bag).unwrap();
        assert_eq!(bag.get_int("result"), Some(42));
        assert_eq!(bag.len(), 1);
    }

    #[test]
    fn top_level_scalar_array_payload_uses_the_bare_prefix() {
        let mut bag = AttributeBag::new();
        extract_args(&json!(["a", "b"]), &mut bag).unwrap();
        assert!(bag.set_contains("args", "a"));
        assert!(bag.set_contains("args", "b"));

        let mut bag = AttributeBag::new();
        extract_result(&json!([]), &mut bag).unwrap();
        assert!(bag.contains("result"));
        assert!(!bag.set_contains("result", "anything"));
    }

    #[test]
    fn args_nested_objects_dotted() {
        let args = json!({ "user": { "id": "alice", "profile": { "tier": "gold" } } });
        let mut bag = AttributeBag::new();
        extract_args(&args, &mut bag).unwrap();
        assert_eq!(bag.get_string("args.user.id"), Some("alice"));
        assert_eq!(bag.get_string("args.user.profile.tier"), Some("gold"));
    }

    #[test]
    fn args_string_array_becomes_string_set() {
        let args = json!({ "tags": ["urgent", "audit"] });
        let mut bag = AttributeBag::new();
        extract_args(&args, &mut bag).unwrap();
        assert!(bag.set_contains("args.tags", "urgent"));
        assert!(bag.set_contains("args.tags", "audit"));
        assert!(!bag.set_contains("args.tags", "missing"));
    }

    /// Dropping the key would deny every subject whose `IdP` minted
    /// `"roles": []`, since a missing key is a CEL error. The resolver's
    /// `membership_on_absent_key_denies_but_empty_set_evaluates` pins that.
    #[test]
    fn empty_array_becomes_an_empty_string_set_not_a_missing_key() {
        let args = json!({ "tags": [], "nested": { "roles": [] } });
        let mut bag = AttributeBag::new();
        extract_args(&args, &mut bag).unwrap();
        assert!(
            bag.contains("args.tags"),
            "an empty array must set the key, or membership errors",
        );
        assert!(!bag.set_contains("args.tags", "anything"), "and be empty");
        assert!(
            bag.contains("args.nested.roles"),
            "nested too — this is the Keycloak `realm_access.roles` shape",
        );
    }

    /// Numbers and bools render to their string form rather than costing
    /// the key, matching how the Cedar bridge carries a float claim.
    #[test]
    fn scalar_array_elements_are_coerced_to_strings() {
        let args = json!({ "mixed": ["a", 1, true], "ids": [1, 2], "n": ["a", null] });
        let mut bag = AttributeBag::new();
        extract_args(&args, &mut bag).unwrap();
        assert!(bag.set_contains("args.mixed", "a"));
        assert!(bag.set_contains("args.mixed", "1"));
        assert!(bag.set_contains("args.mixed", "true"));
        assert!(
            bag.set_contains("args.ids", "2"),
            "numeric ids are testable"
        );
        // Null is absent, so it drops out without costing the key.
        assert!(bag.contains("args.n"));
        assert!(!bag.set_contains("args.n", "null"));
    }

    #[test]
    fn a_whole_number_in_a_list_has_one_text() {
        let args = serde_json::from_str(
            r#"{ "ids": [5.0, 7e0, -0.0, -5.0, 5.5, 9007199254740992.0, 18446744073709551615] }"#,
        )
        .unwrap();
        let mut bag = AttributeBag::new();
        extract_args(&args, &mut bag).unwrap();
        let kept = [
            "5",
            "7",
            "0",
            "-5",
            "5.5",
            "9007199254740992",
            "18446744073709551615",
        ];
        assert_eq!(
            bag.get_string_set("args.ids"),
            Some(&kept.map(str::to_owned).into())
        );
    }

    #[test]
    fn a_list_with_a_number_that_may_be_rounded_is_noted() {
        for (number, rounded) in [
            ("9007199254740993.0", true),
            ("-9007199254740993.0", true),
            ("1e19", true),
            ("18446744073709551616", true),
            ("9007199254740991.0", false),
            ("9007199254740993", false),
            ("18446744073709551615", false),
        ] {
            // The number after it does not make up for a rounded one.
            let list = serde_json::from_str(&format!("[\"a\", {number}, 5]")).unwrap();
            let mut bag = AttributeBag::new();
            extract_args(&list, &mut bag).unwrap();
            extract_result(&list, &mut bag).unwrap();
            // A claim comes from a token, not from the caller.
            walk(&list, "claim.ids", &mut bag);
            for (key, rounded) in [("args", rounded), ("result", rounded), ("claim.ids", false)] {
                assert_eq!(bag.is_rounded_list(key), rounded, "{key} {number}");
                // A PDP still reads the list, so a deny there still fires.
                assert!(bag.set_contains(key, "a"), "{key} {number}");
            }
        }
    }

    /// A nested array or object has no scalar bag value, but is present.
    #[test]
    fn array_holding_a_nested_container_is_marked_non_scalar() {
        let args = json!({ "deep": ["a", [1]], "objs": [{ "k": "v" }] });
        let mut bag = AttributeBag::new();
        extract_args(&args, &mut bag).unwrap();
        assert_eq!(bag.get("args.deep"), Some(&AttributeValue::NonScalar));
        assert_eq!(bag.get("args.objs"), Some(&AttributeValue::NonScalar));
    }

    /// A caller picks the type of what they send. If one type counted as missing,
    /// sending it would lift every deny rule that reads the field.
    #[test]
    fn whatever_a_message_holds_is_present() {
        for text in [
            "null",
            "true",
            "false",
            "0",
            "-0",
            "-0.0",
            "1.5",
            "1e-400",
            "1e300",
            "9007199254740993",
            "-9223372036854775808",
            "9223372036854775807",
            "9223372036854775808",
            "18446744073709551615",
            "18446744073709551616",
            "-9223372036854775809",
            "\"\"",
            "\"a\"",
            "[]",
            "[null]",
            "[\"a\", 1, true]",
            "[18446744073709551616]",
            "[[]]",
            "[{}]",
            "{}",
            "{\"a\": null}",
        ] {
            let value: Value = serde_json::from_str(text).unwrap();
            let nested = json!({ "o": { "v": value } });
            let field = json!({ "v": value });
            let unnamed = json!({ "": value });
            let deep = (0..40).fold(value.clone(), |inner, _| json!({ "o": inner }));
            let deep_key = ".o".repeat(40);
            for (message, key) in [
                (&value, ""),
                (&field, ".v"),
                (&nested, ".o.v"),
                (&unnamed, "."),
                (&deep, deep_key.as_str()),
            ] {
                let mut bag = AttributeBag::new();
                extract_args(message, &mut bag).unwrap();
                extract_result(message, &mut bag).unwrap();
                for side in ["args", "result"] {
                    let key = format!("{side}{key}");
                    assert!(bag.contains(&key), "{key}: {text}");
                    assert_eq!(
                        bag.is_rounded_list(&key),
                        text == "[18446744073709551616]",
                        "{key}: {text}"
                    );
                }
            }
        }
    }

    /// Each of these is flattened, so each has to say which names it had.
    #[test]
    fn a_looked_up_value_with_a_dot_reads_only_the_entry_of_that_name() {
        use praxis_policy_core::extensions::{
            AcquiredFacts, ClientExtension, Extensions, FrameworkExtension, MCPExtension,
            MetadataCacheDisposition, PromptMetadata, ResourceMetadata, SubjectExtension,
            ToolMetadata,
        };

        let tree = json!({ "5": { "kid": { "ok": true } }, "acme.com": { "ok": true } });
        let names: std::collections::HashMap<String, Value> =
            serde_json::from_value(tree.clone()).unwrap();
        let mut metadata = Extensions::default();
        // PPE refuses fetched metadata that has a name with a `.`.
        let facts = AcquiredFacts::success(
            json!({ "5": { "kid": { "ok": true } } }),
            chrono::DateTime::UNIX_EPOCH,
            MetadataCacheDisposition::Miss,
        );
        metadata
            .install_metadata("crm", "metadata/http", facts)
            .unwrap();

        let mut bag = AttributeBag::new();
        extract_result(&tree, &mut bag).unwrap();
        extract_data(
            &praxis_policy_apl_core::AttributeTree::new(tree.clone()),
            &mut bag,
        );
        crate::custom::extract_custom(&names, &mut bag);
        crate::metadata::extract_metadata(metadata.metadata.as_deref().unwrap(), &mut bag);
        crate::security::extract_client(
            &ClientExtension {
                claims: names.clone(),
                ..Default::default()
            },
            &mut bag,
        );
        crate::security::extract_security(
            &praxis_policy_core::extensions::SecurityExtension {
                subject: Some(SubjectExtension {
                    claims: names.clone(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            &mut bag,
        );
        crate::framework::extract_framework(
            &FrameworkExtension {
                metadata: names.clone(),
                ..Default::default()
            },
            &mut bag,
        );
        crate::mcp::extract_mcp(
            &MCPExtension {
                tool: Some(ToolMetadata {
                    annotations: names.clone(),
                    ..Default::default()
                }),
                resource: Some(ResourceMetadata {
                    annotations: names.clone(),
                    ..Default::default()
                }),
                prompt: Some(PromptMetadata {
                    annotations: names,
                    ..Default::default()
                }),
            },
            &mut bag,
        );
        extract_args(
            &json!({ "nested": "5.kid", "name": "acme.com", "map": tree }),
            &mut bag,
        )
        .unwrap();

        for source in [
            "args.map",
            "result",
            "data",
            "custom",
            "metadata.crm",
            "claim",
            "client.claim",
            "framework.metadata",
            "mcp.tool.annotations",
            "mcp.resource.annotations",
            "mcp.prompt.annotations",
        ] {
            assert!(bag.contains(&format!("{source}.5.kid.ok")), "{source}");
            assert_eq!(
                bag.resolve_key(&format!("{source}[args.nested].ok")),
                None,
                "{source}"
            );
            let key = format!("{source}[args.name].ok");
            let named = bag.resolve_key(&key);
            let has_the_name = source != "metadata.crm";
            assert_eq!(
                named.is_some_and(|key| bag.contains(&key)),
                has_the_name,
                "{source}"
            );
        }
    }

    /// A value that is not noted beneath its name counts as absent, and that would
    /// lift a deny rule.
    #[test]
    fn a_name_with_a_dot_leads_to_every_type_of_value() {
        for value in [
            json!(null),
            json!(true),
            json!(5),
            json!(1.5),
            json!("a"),
            json!([]),
            json!(["a"]),
            json!(["a", {}]),
            json!([null]),
            json!([[1]]),
            json!({}),
            json!({ "x": 1 }),
            json!({ "x": null }),
        ] {
            let message = json!({
                "id": "acme.com",
                "dotted": { "acme.com": value, "o": { "acme.com": { "v": value } } },
                "plain": value,
            });
            let mut bag = AttributeBag::new();
            extract_args(&message, &mut bag).unwrap();
            extract_result(&message, &mut bag).unwrap();
            for side in ["args", "result"] {
                let plain = bag.get(&format!("{side}.plain"));
                assert!(plain.is_some(), "{side}: {value}");
                for path in ["dotted[args.id]", "dotted.o[args.id].v"] {
                    let path = format!("{side}.{path}");
                    let key = bag.resolve_key(&path).expect(&path);
                    assert_eq!(bag.get(&key), plain, "{path}: {value}");
                }
            }

            // Beside another value with the same key, it must not lend its name to it.
            let shared = json!({
                "5": { "kid": { "open": true } },
                "5.kid": { "open": value },
            });
            if !value.is_object() {
                let mut bag = AttributeBag::new();
                extract_data(
                    &praxis_policy_apl_core::AttributeTree::new(shared),
                    &mut bag,
                );
                bag.set("args.id", "5.kid");
                assert_eq!(bag.resolve_key("data[args.id].open"), None, "{value}");
            }
        }
    }

    /// Nobody who sends a message writes these, so a list that cannot be kept
    /// is missing here instead of refusing every rule that reads it.
    #[test]
    fn a_list_that_was_not_kept_is_marked_only_in_a_message() {
        for list in [json!(["secret", {}]), json!(["secret", []])] {
            let object = json!({ "tags": list });
            let mut bag = AttributeBag::new();
            extract_args(&object, &mut bag).unwrap();
            extract_result(&object, &mut bag).unwrap();
            walk(&object, "claim", &mut bag);
            extract_data(
                &praxis_policy_apl_core::AttributeTree::new(object.clone()),
                &mut bag,
            );
            let custom = std::collections::HashMap::from([("tags".to_owned(), list)]);
            crate::custom::extract_custom(&custom, &mut bag);

            for key in ["args.tags", "result.tags"] {
                assert_eq!(bag.get(key), Some(&AttributeValue::NonScalar), "{key}");
            }
            for key in ["claim.tags", "data.tags", "custom.tags"] {
                assert_eq!(bag.get(key), None, "{key}");
            }
        }
    }

    #[test]
    fn args_null_is_distinct_from_missing() {
        let args = json!({ "maybe": null, "yes": true });
        let mut bag = AttributeBag::new();
        extract_args(&args, &mut bag).unwrap();
        assert_eq!(bag.get("args.maybe"), Some(&AttributeValue::NonScalar));
        assert_eq!(bag.get_bool("args.yes"), Some(true));
    }

    #[test]
    fn result_uses_result_prefix() {
        let result = json!({ "ssn": "123-45-6789", "salary": 50000 });
        let mut bag = AttributeBag::new();
        extract_result(&result, &mut bag).unwrap();
        assert_eq!(bag.get_string("result.ssn"), Some("123-45-6789"));
        assert_eq!(bag.get_int("result.salary"), Some(50000));
        // No args.* keys collected.
        assert!(!bag.contains("args.ssn"));
    }

    #[test]
    fn float_numbers_land_as_float() {
        let args = json!({ "score": 0.92 });
        let mut bag = AttributeBag::new();
        extract_args(&args, &mut bag).unwrap();
        assert_eq!(bag.get_float("args.score"), Some(0.92));
    }

    #[test]
    fn data_tree_flattens_under_data_namespace() {
        let tree = praxis_policy_apl_core::AttributeTree::new(json!({
            "org": { "default_region": "us" },
            "tenants": {
                "acme-eu": { "data_region": "eu", "allowed_models": ["anthropic/*", "vllm/*"] }
            }
        }));
        let mut bag = AttributeBag::new();
        extract_data(&tree, &mut bag);

        assert_eq!(bag.get_string("data.org.default_region"), Some("us"));
        assert_eq!(
            bag.get_string("data.tenants.acme-eu.data_region"),
            Some("eu")
        );
        // String arrays become a StringSet (ready for `contains` /
        // interpolated path lookups).
        assert!(bag.set_contains("data.tenants.acme-eu.allowed_models", "anthropic/*"));
        assert!(bag.set_contains("data.tenants.acme-eu.allowed_models", "vllm/*"));
    }

    #[test]
    fn empty_data_tree_adds_nothing() {
        let mut bag = AttributeBag::new();
        extract_data(&praxis_policy_apl_core::AttributeTree::empty(), &mut bag);
        assert!(bag.is_empty());
    }
}
