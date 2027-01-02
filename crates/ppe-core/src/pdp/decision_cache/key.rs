// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Cache key for a PDP decision.
//
// The stored key is a SHA-256 digest. The preimage is the dialect, the
// call arguments, every attribute in the bag, and the structured request
// input. Nothing readable from the request is retained in the map, and
// mapping iteration order cannot change the digest: YAML maps, JSON
// objects, and the bag are hashed in sorted-key order.

use praxis_policy_apl_core::attributes::{AttributeBag, AttributeValue};
use praxis_policy_apl_core::route::StructuredInput;
use praxis_policy_apl_core::step::{PdpCall, PdpDialect};

#[cfg(verus)]
use vstd::prelude::*;

use crate::crypto::{CryptoError, Sha256};

/// 32-byte digest used as the map key. Copyable, comparable, and opaque.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(crate) struct CacheKey(pub(crate) [u8; 32]);

impl CacheKey {
    /// Digest of one evaluate inputs. Independent of HashMap/YAML map order.
    ///
    /// Structured input is the empty default, matching `evaluate` when the
    /// caller has no request JSON. Test-only: production code goes through
    /// [`Self::for_evaluation`].
    #[cfg(test)]
    #[allow(
        clippy::expect_used,
        reason = "test-only helper uses the selected backend in unit tests"
    )]
    pub(crate) fn for_call(call: &PdpCall, bag: &AttributeBag) -> Self {
        Self::for_evaluation(call, bag, &StructuredInput::default())
            .expect("selected SHA-256 backend is available")
    }

    /// Digest of one `evaluate_structured` inputs. Request JSON is part of
    /// the preimage, so two calls that differ only there cannot share an entry.
    ///
    /// # Errors
    /// Returns an error if the selected SHA-256 provider cannot hash the key.
    pub(crate) fn for_evaluation(
        call: &PdpCall,
        bag: &AttributeBag,
        structured: &StructuredInput,
    ) -> Result<Self, CryptoError> {
        let mut hasher = Sha256::new()?;
        hash_question(&mut hasher, call, bag, structured)?;
        Ok(Self(hasher.finalize()?))
    }
}

/// Every part of the question. Two different questions absorb different bytes:
/// each part starts with its type or its length.
fn hash_question(
    hasher: &mut impl HashSink,
    call: &PdpCall,
    bag: &AttributeBag,
    structured: &StructuredInput,
) -> Result<(), CryptoError> {
    hash_dialect(hasher, &call.dialect)?;
    hash_yaml(hasher, &call.args)?;
    hash_bag(hasher, bag)?;
    hash_structured(hasher, structured)
}

trait HashSink {
    fn absorb(&mut self, bytes: impl AsRef<[u8]>) -> Result<(), CryptoError>;
}

impl HashSink for Sha256 {
    fn absorb(&mut self, bytes: impl AsRef<[u8]>) -> Result<(), CryptoError> {
        Sha256::update(self, bytes)
    }
}

impl HashSink for Vec<u8> {
    fn absorb(&mut self, bytes: impl AsRef<[u8]>) -> Result<(), CryptoError> {
        self.extend_from_slice(bytes.as_ref());
        Ok(())
    }
}

fn hash_dialect(hasher: &mut impl HashSink, dialect: &PdpDialect) -> Result<(), CryptoError> {
    match dialect {
        PdpDialect::Cedar => hasher.absorb([0_u8])?,
        PdpDialect::Opa => hasher.absorb([1_u8])?,
        PdpDialect::AuthZen => hasher.absorb([2_u8])?,
        PdpDialect::NeMo => hasher.absorb([3_u8])?,
        PdpDialect::Cel => hasher.absorb([4_u8])?,
        PdpDialect::Custom(name) => {
            hasher.absorb([5_u8])?;
            hash_bytes(hasher, name.as_bytes())?;
        },
        // `PdpDialect` is `#[non_exhaustive]` in another crate, so this
        // match needs a catch-all. Tag 255 alone would collide if two
        // new variants landed together; `Debug` of a fieldless variant
        // is the variant name, so each unknown dialect gets its own
        // digest. `Custom` is already handled above.
        other => {
            hasher.absorb([255_u8])?;
            hash_bytes(hasher, format!("{other:?}").as_bytes())?;
        },
    }
    Ok(())
}

fn hash_bag(hasher: &mut impl HashSink, bag: &AttributeBag) -> Result<(), CryptoError> {
    let mut entries: Vec<(&str, &AttributeValue)> = bag.iter().collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    hash_len(hasher, entries.len())?;
    for (key, value) in entries {
        hash_bytes(hasher, key.as_bytes())?;
        hash_attr(hasher, value)?;
    }
    // `resolve_key` and `is_rounded_list` answer by more than the values.
    hash_json(hasher, &bag.notes())
}

fn hash_attr(hasher: &mut impl HashSink, value: &AttributeValue) -> Result<(), CryptoError> {
    match value {
        AttributeValue::Bool(v) => {
            hasher.absorb([0_u8])?;
            hasher.absorb([u8::from(*v)])?;
        },
        AttributeValue::Int(v) => {
            hasher.absorb([1_u8])?;
            hasher.absorb(v.to_be_bytes())?;
        },
        AttributeValue::Float(v) => {
            hasher.absorb([2_u8])?;
            hasher.absorb(v.to_bits().to_be_bytes())?;
        },
        AttributeValue::String(v) => {
            hasher.absorb([3_u8])?;
            hash_bytes(hasher, v.as_bytes())?;
        },
        AttributeValue::StringSet(set) => {
            hasher.absorb([4_u8])?;
            let mut members: Vec<&str> = set.iter().map(String::as_str).collect();
            members.sort_unstable();
            hash_len(hasher, members.len())?;
            for member in members {
                hash_bytes(hasher, member.as_bytes())?;
            }
        },
        AttributeValue::NonScalar => hasher.absorb([5_u8])?,
    }
    Ok(())
}

fn hash_yaml(hasher: &mut impl HashSink, value: &serde_yaml::Value) -> Result<(), CryptoError> {
    match value {
        serde_yaml::Value::Null => hasher.absorb([0_u8])?,
        serde_yaml::Value::Bool(v) => {
            hasher.absorb([1_u8])?;
            hasher.absorb([u8::from(*v)])?;
        },
        serde_yaml::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                hasher.absorb([2_u8])?;
                hasher.absorb(i.to_be_bytes())?;
            } else if let Some(u) = n.as_u64() {
                hasher.absorb([3_u8])?;
                hasher.absorb(u.to_be_bytes())?;
            } else if let Some(f) = n.as_f64() {
                hasher.absorb([4_u8])?;
                hasher.absorb(f.to_bits().to_be_bytes())?;
            } else {
                hasher.absorb([5_u8])?;
            }
        },
        serde_yaml::Value::String(s) => {
            hasher.absorb([6_u8])?;
            hash_bytes(hasher, s.as_bytes())?;
        },
        serde_yaml::Value::Sequence(seq) => {
            hasher.absorb([7_u8])?;
            hash_len(hasher, seq.len())?;
            for item in seq {
                hash_yaml(hasher, item)?;
            }
        },
        serde_yaml::Value::Mapping(map) => {
            hasher.absorb([8_u8])?;
            let mut pairs: Vec<(Vec<u8>, &serde_yaml::Value)> = map
                .iter()
                .map(|(k, v)| canonical_yaml_bytes(k).map(|bytes| (bytes, v)))
                .collect::<Result<_, _>>()?;
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            hash_len(hasher, pairs.len())?;
            for (key_bytes, val) in pairs {
                hash_bytes(hasher, &key_bytes)?;
                hash_yaml(hasher, val)?;
            }
        },
        serde_yaml::Value::Tagged(tagged) => {
            hasher.absorb([9_u8])?;
            hash_bytes(hasher, tagged.tag.to_string().as_bytes())?;
            hash_yaml(hasher, &tagged.value)?;
        },
    }
    Ok(())
}

fn canonical_yaml_bytes(value: &serde_yaml::Value) -> Result<Vec<u8>, CryptoError> {
    let mut bytes = Vec::new();
    hash_yaml(&mut bytes, value)?;
    Ok(bytes)
}

fn hash_structured(
    hasher: &mut impl HashSink,
    structured: &StructuredInput,
) -> Result<(), CryptoError> {
    hasher.absorb([u8::from(structured.too_deep())])?;
    hash_optional_json(
        hasher,
        structured.llm_request().map(std::convert::AsRef::as_ref),
    )?;
    hash_optional_json(hasher, structured.args().map(std::convert::AsRef::as_ref))?;
    // The flat bag deliberately collapses string-array order/duplicates and
    // represents mixed or object arrays only as `NonScalar`. Hash all three
    // evaluator projections independently: normal framework construction
    // derives them from one record, but `StructuredInput::with_metadata` is a
    // public API and does not require callers to supply mutually consistent
    // values.
    hash_optional_json(
        hasher,
        structured.metadata().map(std::convert::AsRef::as_ref),
    )?;
    hash_optional_json(
        hasher,
        structured.cedar_metadata().map(std::convert::AsRef::as_ref),
    )?;
    hash_optional_json(
        hasher,
        structured
            .metadata_provenance()
            .map(std::convert::AsRef::as_ref),
    )
}

fn hash_optional_json(
    hasher: &mut impl HashSink,
    value: Option<&serde_json::Value>,
) -> Result<(), CryptoError> {
    match value {
        None => hasher.absorb([0_u8])?,
        Some(value) => {
            hasher.absorb([1_u8])?;
            hash_json(hasher, value)?;
        },
    }
    Ok(())
}

fn hash_json(hasher: &mut impl HashSink, value: &serde_json::Value) -> Result<(), CryptoError> {
    match value {
        serde_json::Value::Null => hasher.absorb([0_u8])?,
        serde_json::Value::Bool(v) => {
            hasher.absorb([1_u8])?;
            hasher.absorb([u8::from(*v)])?;
        },
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                hasher.absorb([2_u8])?;
                hasher.absorb(i.to_be_bytes())?;
            } else if let Some(u) = n.as_u64() {
                hasher.absorb([3_u8])?;
                hasher.absorb(u.to_be_bytes())?;
            } else if let Some(f) = n.as_f64() {
                hasher.absorb([4_u8])?;
                hasher.absorb(f.to_bits().to_be_bytes())?;
            } else {
                hasher.absorb([5_u8])?;
            }
        },
        serde_json::Value::String(s) => {
            hasher.absorb([6_u8])?;
            hash_bytes(hasher, s.as_bytes())?;
        },
        serde_json::Value::Array(items) => {
            hasher.absorb([7_u8])?;
            hash_len(hasher, items.len())?;
            for item in items {
                hash_json(hasher, item)?;
            }
        },
        serde_json::Value::Object(map) => {
            hasher.absorb([8_u8])?;
            let mut pairs: Vec<(&str, &serde_json::Value)> =
                map.iter().map(|(key, val)| (key.as_str(), val)).collect();
            pairs.sort_by(|left, right| left.0.cmp(right.0));
            hash_len(hasher, pairs.len())?;
            for (key, val) in pairs {
                hash_bytes(hasher, key.as_bytes())?;
                hash_json(hasher, val)?;
            }
        },
    }
    Ok(())
}

fn hash_bytes(hasher: &mut impl HashSink, bytes: &[u8]) -> Result<(), CryptoError> {
    hash_len(hasher, bytes.len())?;
    hasher.absorb(bytes)
}

fn hash_len(hasher: &mut impl HashSink, len: usize) -> Result<(), CryptoError> {
    hasher.absorb(u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
    use std::sync::Arc;

    use super::*;

    #[test]
    fn map_iteration_order_does_not_change_the_digest() {
        let bag = AttributeBag::new();
        let a = CacheKey::for_call(&call_with_map(true), &bag);
        let b = CacheKey::for_call(&call_with_map(false), &bag);
        assert_eq!(a, b);
    }

    #[test]
    fn bag_key_order_does_not_change_the_digest() {
        let call = PdpCall {
            dialect: PdpDialect::Cel,
            args: serde_yaml::Value::Null,
        };
        let mut left = AttributeBag::new();
        left.set("z", "1");
        left.set("a", "2");
        let mut right = AttributeBag::new();
        right.set("a", "2");
        right.set("z", "1");
        assert_eq!(
            CacheKey::for_call(&call, &left),
            CacheKey::for_call(&call, &right)
        );
    }

    #[test]
    fn string_set_member_order_does_not_change_the_digest() {
        let call = PdpCall {
            dialect: PdpDialect::Opa,
            args: serde_yaml::Value::Null,
        };
        let mut left = AttributeBag::new();
        left.set(
            "session.labels",
            HashSet::from(["pii".to_owned(), "hr".to_owned()]),
        );
        let mut right = AttributeBag::new();
        right.set(
            "session.labels",
            HashSet::from(["hr".to_owned(), "pii".to_owned()]),
        );
        assert_eq!(
            CacheKey::for_call(&call, &left),
            CacheKey::for_call(&call, &right)
        );
    }

    #[test]
    fn what_a_bag_notes_beside_its_values_changes_the_digest() {
        let call = PdpCall {
            dialect: PdpDialect::Cel,
            args: serde_yaml::Value::Null,
        };
        let key = |change: &dyn Fn(&mut AttributeBag)| {
            let mut bag = AttributeBag::new();
            bag.set("data.a.b", "x");
            bag.set("data.ids", HashSet::from(["1".to_owned(), "2".to_owned()]));
            change(&mut bag);
            CacheKey::for_call(&call, &bag)
        };
        let names = |names: serde_json::Value| {
            move |bag: &mut AttributeBag| bag.note_names("data", names.as_object().unwrap())
        };
        assert_distinct(&[
            key(&|_| {}),
            key(&|bag| {
                let ids = HashSet::from(["1".to_owned(), "2".to_owned()]);
                bag.set_rounded_list("data.ids", ids);
            }),
            key(&|bag| bag.set_ambiguous("http.request_headers.x-env")),
            key(&names(
                serde_json::json!({ "a": { "b": "x" }, "ids": [1, 2] }),
            )),
            key(&names(serde_json::json!({ "a.b": "x", "ids": [1, 2] }))),
        ]);

        let ambiguous =
            |keys: [&str; 3]| key(&|bag| keys.into_iter().for_each(|key| bag.set_ambiguous(key)));
        assert_eq!(ambiguous(["a", "b", "c"]), ambiguous(["c", "a", "b"]));
    }

    /// Claims are a `HashMap`, and each one has an order of its own.
    #[test]
    fn equal_claims_with_dotted_names_give_one_digest() {
        let call = PdpCall {
            dialect: PdpDialect::Cel,
            args: serde_yaml::Value::Null,
        };
        let key = || {
            let claims: std::collections::HashMap<String, serde_json::Value> = [
                "https://app.example/roles",
                "https://app.example/team",
                "email",
                "locale",
                "name",
            ]
            .into_iter()
            .map(|name| (name.to_owned(), serde_json::json!({ "b": 1, "a": 2 })))
            .collect();
            let mut bag = AttributeBag::new();
            bag.note_names("claim", &claims);
            format!("{:?}", CacheKey::for_call(&call, &bag))
        };
        let keys: HashSet<_> = std::iter::repeat_with(key).take(20).collect();
        assert_eq!(keys.len(), 1);
    }

    #[test]
    fn dialect_and_bag_changes_change_the_digest() {
        let args = serde_yaml::Value::Null;
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "alice");
        let cel = PdpCall {
            dialect: PdpDialect::Cel,
            args: args.clone(),
        };
        let opa = PdpCall {
            dialect: PdpDialect::Opa,
            args,
        };
        assert_ne!(
            CacheKey::for_call(&cel, &bag),
            CacheKey::for_call(&opa, &bag)
        );
        let mut other = bag.clone();
        other.set("subject.id", "bob");
        assert_ne!(
            CacheKey::for_call(&cel, &bag),
            CacheKey::for_call(&cel, &other)
        );
    }

    #[test]
    fn custom_dialect_names_change_the_digest() {
        let bag = AttributeBag::new();
        let args = serde_yaml::Value::Null;
        let a = PdpCall {
            dialect: PdpDialect::Custom("workload".into()),
            args: args.clone(),
        };
        let b = PdpCall {
            dialect: PdpDialect::Custom("guard".into()),
            args,
        };
        assert_ne!(CacheKey::for_call(&a, &bag), CacheKey::for_call(&b, &bag));
    }

    #[test]
    fn tagged_yaml_is_part_of_the_digest() {
        let bag = AttributeBag::new();
        let tagged: serde_yaml::Value = serde_yaml::from_str("!note alice\n").unwrap();
        let other_tag: serde_yaml::Value = serde_yaml::from_str("!warn alice\n").unwrap();
        let plain: serde_yaml::Value = serde_yaml::from_str("alice\n").unwrap();
        let keys = [tagged, other_tag, plain].map(|args| {
            let call = PdpCall {
                dialect: PdpDialect::Cel,
                args,
            };
            CacheKey::for_call(&call, &bag)
        });
        assert_distinct(&keys);
    }

    #[test]
    fn structured_json_changes_the_digest_and_object_key_order_does_not() {
        let call = PdpCall {
            dialect: PdpDialect::Cedar,
            args: serde_yaml::Value::Null,
        };
        let bag = AttributeBag::new();
        let empty = CacheKey::for_call(&call, &bag);
        let with_args = CacheKey::for_evaluation(
            &call,
            &bag,
            &StructuredInput::new(None, Some(Arc::new(serde_json::json!({"z": 1, "a": 2})))),
        )
        .unwrap();
        let reordered = CacheKey::for_evaluation(
            &call,
            &bag,
            &StructuredInput::new(None, Some(Arc::new(serde_json::json!({"a": 2, "z": 1})))),
        )
        .unwrap();
        assert_ne!(empty, with_args);
        assert_eq!(with_args, reordered);
    }

    #[test]
    fn every_supported_dialect_has_a_distinct_cache_key() {
        let keys: Vec<CacheKey> = [
            PdpDialect::Cedar,
            PdpDialect::Opa,
            PdpDialect::AuthZen,
            PdpDialect::NeMo,
            PdpDialect::Cel,
            PdpDialect::Custom("custom-a".to_owned()),
            PdpDialect::Custom("custom-b".to_owned()),
        ]
        .into_iter()
        .map(|dialect| {
            CacheKey::for_call(
                &PdpCall {
                    dialect,
                    args: serde_yaml::Value::Null,
                },
                &AttributeBag::new(),
            )
        })
        .collect();
        assert_distinct(&keys);
    }

    #[test]
    fn bag_value_types_and_values_have_distinct_cache_keys() {
        let keys: Vec<CacheKey> = [
            AttributeValue::Bool(false),
            AttributeValue::Bool(true),
            AttributeValue::Int(0),
            AttributeValue::Int(1),
            AttributeValue::Float(0.0),
            AttributeValue::Float(1.0),
            AttributeValue::String("0".to_owned()),
            AttributeValue::String("1".to_owned()),
            AttributeValue::StringSet(HashSet::new()),
            AttributeValue::StringSet(HashSet::from(["1".to_owned()])),
            AttributeValue::NonScalar,
        ]
        .into_iter()
        .map(|value| {
            let mut bag = AttributeBag::new();
            bag.set("value", value);
            CacheKey::for_call(&call_with_map(true), &bag)
        })
        .collect();
        assert_distinct(&keys);
    }

    #[test]
    fn yaml_value_types_and_values_have_distinct_cache_keys() {
        let keys: Vec<CacheKey> = [
            "null",
            "false",
            "true",
            "0",
            "1",
            "18446744073709551615",
            "1.0",
            "1.5",
            "'1'",
            "[]",
            "[1]",
            "{}",
            "{x: 1}",
            "!note 1",
        ]
        .into_iter()
        .map(yaml_key)
        .collect();
        assert_distinct(&keys);
    }

    #[test]
    fn json_value_types_and_values_have_distinct_cache_keys() {
        let keys: Vec<CacheKey> = [
            serde_json::json!(null),
            serde_json::json!(false),
            serde_json::json!(true),
            serde_json::json!(0),
            serde_json::json!(1),
            serde_json::json!(u64::MAX),
            serde_json::json!(1.0),
            serde_json::json!(1.5),
            serde_json::json!("1"),
            serde_json::json!([]),
            serde_json::json!([1]),
            serde_json::json!({}),
            serde_json::json!({"x": 1}),
        ]
        .into_iter()
        .map(json_key)
        .collect();
        assert_distinct(&keys);
    }

    #[test]
    fn structured_input_presence_and_slot_have_distinct_cache_keys() {
        let call = call_with_map(true);
        let bag = AttributeBag::new();
        let null = Arc::new(serde_json::Value::Null);
        let keys: Vec<CacheKey> = [
            StructuredInput::default(),
            StructuredInput::new(None, Some(null.clone())),
            StructuredInput::new(Some(null.clone()), None),
            StructuredInput::new(Some(null.clone()), Some(null)),
        ]
        .into_iter()
        .map(|input| CacheKey::for_evaluation(&call, &bag, &input).unwrap())
        .collect();
        assert_distinct(&keys);
    }

    #[test]
    fn structured_metadata_shape_order_and_duplicates_change_the_cache_key() {
        let call = call_with_map(true);
        let bag = AttributeBag::new();
        let input = |metadata| {
            StructuredInput::default().with_metadata(
                Arc::new(metadata),
                Arc::new(serde_json::json!({})),
                Arc::new(serde_json::json!({})),
            )
        };
        let keys: Vec<CacheKey> = [
            input(serde_json::json!({"account": {"roles": ["reader", "writer"]}})),
            input(serde_json::json!({"account": {"roles": ["writer", "reader"]}})),
            input(serde_json::json!({"account": {"roles": ["reader", "reader", "writer"]}})),
            input(serde_json::json!({"account": {"roles": [{"name": "reader"}]}})),
            input(serde_json::json!({"account": {"roles": [{"name": "writer"}]}})),
        ]
        .into_iter()
        .map(|input| CacheKey::for_evaluation(&call, &bag, &input).unwrap())
        .collect();
        assert_distinct(&keys);
    }

    #[test]
    fn every_structured_metadata_projection_changes_the_cache_key() {
        let call = call_with_map(true);
        let bag = AttributeBag::new();
        let input = |metadata, cedar, provenance| {
            StructuredInput::default().with_metadata(
                Arc::new(metadata),
                Arc::new(cedar),
                Arc::new(provenance),
            )
        };
        let keys: Vec<CacheKey> = [
            input(
                serde_json::json!({}),
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            input(
                serde_json::json!({"account": {"active": true}}),
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            input(
                serde_json::json!({}),
                serde_json::json!({"account": {"active": true}}),
                serde_json::json!({}),
            ),
            input(
                serde_json::json!({}),
                serde_json::json!({}),
                serde_json::json!({"account": {"source": "metadata/http"}}),
            ),
        ]
        .into_iter()
        .map(|input| CacheKey::for_evaluation(&call, &bag, &input).unwrap())
        .collect();
        assert_distinct(&keys);
    }

    #[test]
    fn nested_yaml_map_order_is_ignored_and_sequence_order_matters() {
        let left = yaml_key(
            "? [1, true]\n: {x: [false, 2.5], y: 18446744073709551615}\n? {a: 1, b: 2}\n: other\n",
        );
        let reordered = yaml_key(
            "? {b: 2, a: 1}\n: other\n? [1, true]\n: {y: 18446744073709551615, x: [false, 2.5]}\n",
        );
        let reversed = yaml_key(
            "? [true, 1]\n: {x: [false, 2.5], y: 18446744073709551615}\n? {a: 1, b: 2}\n: other\n",
        );
        assert_eq!(
            left, reordered,
            "mapping order must not affect nested keys or values"
        );
        assert_ne!(left, reversed, "sequence order is part of a mapping key");
        assert_ne!(yaml_key("[1, 2]"), yaml_key("[2, 1]"));
    }

    #[test]
    fn nested_json_object_order_is_ignored_and_array_order_matters() {
        let left =
            json_key(serde_json::json!({"a": {"x": [null, false, 2.5, "one"], "y": 1}, "b": true}));
        let reordered =
            json_key(serde_json::json!({"b": true, "a": {"y": 1, "x": [null, false, 2.5, "one"]}}));
        let reversed =
            json_key(serde_json::json!({"a": {"x": ["one", 2.5, false, null], "y": 1}, "b": true}));
        assert_eq!(left, reordered, "object order must not change nested keys");
        assert_ne!(left, reversed, "array order must change the key");
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    fn assert_distinct(keys: &[CacheKey]) {
        for (index, key) in keys.iter().enumerate() {
            for other in keys.iter().skip(index + 1) {
                assert_ne!(
                    key, other,
                    "distinct input types or values must not share a cache key"
                );
            }
        }
    }

    fn call_with_map(alpha_first: bool) -> PdpCall {
        let yaml = if alpha_first {
            "alpha: 1\nbeta: 2\n"
        } else {
            "beta: 2\nalpha: 1\n"
        };
        PdpCall {
            dialect: PdpDialect::Cel,
            args: serde_yaml::from_str(yaml).unwrap(),
        }
    }

    fn json_key(value: serde_json::Value) -> CacheKey {
        CacheKey::for_evaluation(
            &call_with_map(true),
            &AttributeBag::new(),
            &StructuredInput::new(None, Some(Arc::new(value))),
        )
        .unwrap()
    }

    fn yaml_key(yaml: &str) -> CacheKey {
        CacheKey::for_call(
            &PdpCall {
                dialect: PdpDialect::Cel,
                args: serde_yaml::from_str(yaml).unwrap(),
            },
            &AttributeBag::new(),
        )
    }

    /// One question, with its sets in one order.
    #[derive(Clone, Debug)]
    struct Question {
        dialect: PdpDialect,
        args: serde_json::Value,
        attributes: BTreeMap<&'static str, Attribute>,
        llm_request: Option<serde_json::Value>,
        request_args: Option<serde_json::Value>,
    }

    #[derive(Clone, Debug)]
    enum Attribute {
        One(AttributeValue),
        Set(BTreeSet<&'static str>),
    }

    impl Question {
        fn bytes(&self) -> Vec<u8> {
            let call = PdpCall {
                dialect: self.dialect.clone(),
                args: serde_yaml::to_value(&self.args).unwrap(),
            };
            let mut bag = AttributeBag::new();
            for (key, value) in &self.attributes {
                let value = match value {
                    Attribute::One(value) => value.clone(),
                    Attribute::Set(set) => {
                        AttributeValue::StringSet(set.iter().map(|&it| it.to_owned()).collect())
                    },
                };
                bag.set(*key, value);
            }
            let structured = StructuredInput::new(
                self.llm_request.clone().map(Arc::new),
                self.request_args.clone().map(Arc::new),
            );
            let mut bytes = Vec::new();
            hash_question(&mut bytes, &call, &bag, &structured).unwrap();
            bytes
        }
    }

    /// The last two run together if only a zero byte ends a text.
    const TEXTS: [&str; 5] = ["", "a", "b", "a\0a", "a\0b"];

    /// Some differ only in their higher bytes.
    const INTEGERS: [i64; 6] = [0, 1, -1, 256, 1 << 40, i64::MIN];

    /// The last two are the same number as an `f32`.
    const FLOATS: [f64; 4] = [0.0, -0.0, 1.0, 1.0 + f64::EPSILON];

    /// Every pair of different items, each pair once.
    fn pairs<T: Clone>(items: &[T]) -> Vec<(T, T)> {
        let mut rest = items;
        let mut pairs = Vec::new();
        while let Some((first, others)) = rest.split_first() {
            pairs.extend(others.iter().map(|it| (first.clone(), it.clone())));
            rest = others;
        }
        pairs
    }

    fn json_leaves() -> Vec<serde_json::Value> {
        let mut leaves: Vec<serde_json::Value> = INTEGERS.map(Into::into).into();
        leaves.push(u64::MAX.into());
        leaves.extend(FLOATS.map(serde_json::Value::from));
        leaves.extend([serde_json::Value::Null, true.into(), false.into()]);
        leaves.extend(TEXTS.map(serde_json::Value::from));
        leaves
    }

    fn json_values() -> Vec<serde_json::Value> {
        let leaves = json_leaves();
        let mut values = leaves.clone();
        values.extend([serde_json::json!([]), serde_json::json!({})]);
        for one in &leaves {
            values.extend([serde_json::json!([one]), serde_json::json!([[one]])]);
            values.extend(TEXTS.map(|key| serde_json::json!({ key: one })));
            for other in &leaves {
                values.push(serde_json::json!([one, other]));
                for (left, right) in pairs(&TEXTS) {
                    values.push(serde_json::json!({ left: one, right: other }));
                }
            }
        }
        values
    }

    fn attribute_values() -> Vec<Attribute> {
        let mut values = vec![
            AttributeValue::Bool(false),
            AttributeValue::Bool(true),
            AttributeValue::NonScalar,
        ];
        values.extend(INTEGERS.map(AttributeValue::Int));
        values.extend(FLOATS.map(AttributeValue::Float));
        values.extend(TEXTS.map(|it| AttributeValue::String(it.to_owned())));
        let mut values: Vec<_> = values.into_iter().map(Attribute::One).collect();
        values.push(Attribute::Set(BTreeSet::new()));
        values.extend(TEXTS.map(|it| Attribute::Set(BTreeSet::from([it]))));
        values.extend(
            pairs(&TEXTS)
                .into_iter()
                .map(|(one, other)| Attribute::Set(BTreeSet::from([one, other]))),
        );
        values
    }

    fn attribute_maps() -> Vec<BTreeMap<&'static str, Attribute>> {
        let values = attribute_values();
        let mut maps = vec![BTreeMap::new()];
        for one in &values {
            maps.extend(TEXTS.map(|key| BTreeMap::from([(key, one.clone())])));
            for other in &values {
                maps.extend(
                    pairs(&TEXTS)
                        .into_iter()
                        .map(|(a, b)| BTreeMap::from([(a, one.clone()), (b, other.clone())])),
                );
            }
        }
        maps
    }

    /// Every small question that differs from the plainest one in one part, and
    /// every mix of a few values of each part.
    fn questions() -> Vec<Question> {
        let mut dialects = vec![
            PdpDialect::Cedar,
            PdpDialect::Opa,
            PdpDialect::AuthZen,
            PdpDialect::NeMo,
            PdpDialect::Cel,
        ];
        dialects.extend(TEXTS.map(|it| PdpDialect::Custom(it.to_owned())));
        let plain = Question {
            dialect: PdpDialect::Cedar,
            args: serde_json::Value::Null,
            attributes: BTreeMap::new(),
            llm_request: None,
            request_args: None,
        };

        let mut questions = Vec::new();
        for value in json_values() {
            questions.extend([
                Question {
                    args: value.clone(),
                    ..plain.clone()
                },
                Question {
                    llm_request: Some(value.clone()),
                    ..plain.clone()
                },
                Question {
                    request_args: Some(value),
                    ..plain.clone()
                },
            ]);
        }
        questions.extend(attribute_maps().into_iter().map(|attributes| Question {
            attributes,
            ..plain.clone()
        }));

        let few = [
            serde_json::json!(null),
            serde_json::json!(false),
            serde_json::json!(0),
            serde_json::json!(""),
            serde_json::json!([]),
            serde_json::json!({ "": null }),
        ];
        let mut documents = vec![None];
        documents.extend(few.iter().cloned().map(Some));
        let mut maps = vec![BTreeMap::new()];
        maps.extend(
            attribute_values()
                .into_iter()
                .map(|value| BTreeMap::from([("", value)])),
        );
        for dialect in &dialects {
            for args in &few {
                for attributes in &maps {
                    for llm_request in &documents {
                        for request_args in &documents {
                            questions.push(Question {
                                dialect: dialect.clone(),
                                args: args.clone(),
                                attributes: attributes.clone(),
                                llm_request: llm_request.clone(),
                                request_args: request_args.clone(),
                            });
                        }
                    }
                }
            }
        }
        questions
    }

    #[test]
    fn only_the_same_question_is_hashed_from_the_same_bytes() {
        let mut asked = HashMap::new();
        for question in questions() {
            // `Debug` tells `0.0` from `-0.0`, and `==` does not.
            let text = format!("{question:?}");
            let known = asked
                .entry(question.bytes())
                .or_insert_with(|| text.clone());
            assert_eq!(*known, text);
        }
        assert!(asked.len() > 50_000, "{}", asked.len());
    }
}
