// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// JSON read as its sender wrote it, whatever features `serde_json` is built
// with.
//
// Cargo builds one `serde_json` for a whole program, with the features that
// any crate in it asks for. With `raw_value`, `serde_json::Value` reads an
// object whose only key is `$serde_json::private::RawValue` as the JSON text
// that the key holds, so `{"$serde_json::private::RawValue": "\"/a\""}` is
// read as `"/a"`. PPE does not ask for the feature, but a host's other crates
// may. What PPE reads from a request, a token or a backend goes through the
// readers here, which build every object themselves and so keep such a key as
// an ordinary key.
//
// With `arbitrary_precision`, `serde_json` hands every number to a reader as
// an object under the key `$serde_json::private::Number`. The readers find out
// once whether this build does so, and only then read that key as a number,
// as `serde_json::Value` does.

use std::collections::HashMap;
use std::fmt;
use std::sync::LazyLock;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

/// The key under which a build with `arbitrary_precision` hands a reader the
/// digits of a number.
const NUMBER_KEY: &str = "$serde_json::private::Number";

/// Read `text` as a JSON value, keeping every key as an ordinary key.
///
/// # Errors
///
/// When `text` is not one JSON value.
pub fn from_str(text: &str) -> serde_json::Result<Value> {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let value = Plain.deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

/// Read `bytes` as a JSON value, keeping every key as an ordinary key.
///
/// # Errors
///
/// When `bytes` is not one JSON value.
pub fn from_slice(bytes: &[u8]) -> serde_json::Result<Value> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = Plain.deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

/// Read `bytes` as a JSON object, keeping every key as an ordinary key.
///
/// # Errors
///
/// When `bytes` is not one JSON object.
pub fn object_from_slice(bytes: &[u8]) -> serde_json::Result<HashMap<String, Value>> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let object = object(&mut deserializer)?;
    deserializer.end()?;
    Ok(object)
}

/// A JSON object read with every key as an ordinary key, for a reader that
/// names the type it reads into, such as a JWT library.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PlainObject(#[serde(deserialize_with = "object")] pub HashMap<String, Value>);

/// For `#[serde(deserialize_with)]` on a `Value` field.
///
/// # Errors
///
/// When the input is not a JSON value.
pub fn value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Value, D::Error> {
    Plain.deserialize(deserializer)
}

/// For `#[serde(deserialize_with)]` on an `Option<Value>` field.
///
/// # Errors
///
/// When the input is not a JSON value.
pub fn optional_value<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Value>, D::Error> {
    Plain
        .deserialize(deserializer)
        .map(|value| (!value.is_null()).then_some(value))
}

/// For `#[serde(deserialize_with)]` on an `Option<Vec<Value>>` field.
///
/// # Errors
///
/// When the input is neither `null` nor a JSON array.
pub fn optional_list<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Value>>, D::Error> {
    match Plain.deserialize(deserializer)? {
        Value::Null => Ok(None),
        Value::Array(items) => Ok(Some(items)),
        other => Err(de::Error::invalid_type(unexpected(&other), &"a JSON array")),
    }
}

/// For `#[serde(deserialize_with)]` on a `HashMap<String, Value>` field.
///
/// # Errors
///
/// When the input is not a JSON object.
pub fn object<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<HashMap<String, Value>, D::Error> {
    deserializer.deserialize_map(ObjectVisitor)
}

// -----------------------------------------------------------------------------
// Readers
// -----------------------------------------------------------------------------

/// Whether this build hands numbers to a reader as objects.
static NUMBERS_AS_OBJECTS: LazyLock<bool> = LazyLock::new(|| {
    struct Probe;
    impl<'de> Visitor<'de> for Probe {
        type Value = bool;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a number")
        }
        fn visit_u64<E>(self, _value: u64) -> Result<bool, E> {
            Ok(false)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
            while map
                .next_entry::<de::IgnoredAny, de::IgnoredAny>()?
                .is_some()
            {}
            Ok(true)
        }
    }
    serde_json::Deserializer::from_str("1")
        .deserialize_any(Probe)
        .unwrap_or(false)
});

/// Reads any JSON value, building each object itself.
#[derive(Clone, Copy)]
struct Plain;

impl<'de> DeserializeSeed<'de> for Plain {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Plain {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        // The mapping `serde_json::Value` applies; JSON text cannot spell a
        // number that is not finite.
        Ok(Number::from_f64(value).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        Plain.deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
        while let Some(item) = seq.next_element_seed(Plain)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.is_empty() && key == NUMBER_KEY && *NUMBERS_AS_OBJECTS {
                let digits: String = map.next_value()?;
                let number: Number = serde_json::from_str(&digits).map_err(de::Error::custom)?;
                return Ok(Value::Number(number));
            }
            let value = map.next_value_seed(Plain)?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

/// Reads a JSON object into a map, with [`Plain`] values.
struct ObjectVisitor;

impl<'de> Visitor<'de> for ObjectVisitor {
    type Value = HashMap<String, Value>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut object = HashMap::with_capacity(map.size_hint().unwrap_or(0).min(4096));
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(Plain)?;
            object.insert(key, value);
        }
        Ok(object)
    }
}

/// How a value that is not the one expected is named in an error.
fn unexpected(value: &Value) -> de::Unexpected<'_> {
    match value {
        Value::Null => de::Unexpected::Unit,
        Value::Bool(value) => de::Unexpected::Bool(*value),
        Value::Number(_) => de::Unexpected::Other("a number"),
        Value::String(value) => de::Unexpected::Str(value),
        Value::Array(_) => de::Unexpected::Seq,
        Value::Object(_) => de::Unexpected::Map,
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;

    const RAW: &str = "$serde_json::private::RawValue";

    fn path_with_private_key() -> String {
        format!(r#"{{"path":{{"{RAW}":"\"/safe\""}}}}"#)
    }

    fn the_key_is_kept(value: Option<&Value>) -> bool {
        value
            .and_then(Value::as_object)
            .is_some_and(|object| object.len() == 1 && object.contains_key(RAW))
    }

    #[test]
    fn a_private_key_stays_an_ordinary_key() {
        let text = path_with_private_key();
        let value = from_str(&text).expect("JSON");
        assert!(the_key_is_kept(value.get("path")), "{value}");
        let value = from_slice(text.as_bytes()).expect("JSON");
        assert!(the_key_is_kept(value.get("path")), "{value}");
        let object = object_from_slice(text.as_bytes()).expect("JSON");
        assert!(the_key_is_kept(object.get("path")), "{object:?}");
    }

    #[test]
    fn values_read_as_serde_json_reads_them() {
        for text in [
            r#"{"a":[1,-2,3.5,"x",true,null,{"b":{}}],"c":18446744073709551615}"#,
            "[]",
            "0.1",
            r#""\u00e9""#,
        ] {
            let expected: Value = serde_json::from_str(text).expect("JSON");
            assert_eq!(from_str(text).expect("JSON"), expected, "{text}");
        }
        assert!(from_str("[1] 2").is_err(), "trailing text is refused");
        assert!(object_from_slice(b"[1]").is_err(), "an object is required");
    }
}
