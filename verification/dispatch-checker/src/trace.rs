// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Reads a recorded trace into the form that the proved checker compares.
//!
//! Anything missing, unknown or ambiguous is an error, never an accepted call.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::{Action, Call, Sent};

/// Read the text of one trace file.
pub fn read(text: &str) -> Result<Call, String> {
    let file: Json = serde_json::from_str(text).map_err(|e| e.to_string())?;
    file.has_only(&[
        "version", "scenario", "request", "decision", "steps", "sent",
    ])?;
    file.text("scenario")?;
    if !matches!(file.field("version")?, Json::Integer(1)) {
        return Err("unknown trace version".to_owned());
    }
    let request = file.field("request")?;
    request.has_only(&["id", "method"])?;
    let decision = file.field("decision")?;
    decision.has_only(&[
        "verdict",
        "tool",
        "arguments",
        "backend",
        "credential_sha256",
        "caller_credential_allowed",
    ])?;
    let steps = file.field("steps")?.list("steps")?;
    if steps.is_empty() {
        return Err("no step was recorded, so the trace is incomplete".to_owned());
    }
    Ok(Call {
        id: request_id(request.field("id")?)?,
        method: request.text("method")?,
        allowed: match decision.text("verdict")?.as_str() {
            "allow" => true,
            "deny" => false,
            other => return Err(format!("unknown verdict `{other}`")),
        },
        tool: decision.text("tool")?,
        arguments: decision.field("arguments")?.standard_form(),
        backend: decision.text("backend")?,
        credential: decision.optional_text("credential_sha256")?,
        caller_credential_allowed: decision.flag("caller_credential_allowed")?,
        steps: steps.iter().map(read_step).collect::<Result<_, _>>()?,
        sent: file
            .field("sent")?
            .list("sent")?
            .iter()
            .map(read_sent)
            .collect::<Result<_, _>>()?,
    })
}

fn read_step(step: &Json) -> Result<Action, String> {
    step.has_only(&["plugin", "action"])?;
    step.text("plugin")?;
    match step.text("action")?.as_str() {
        "allowed" => Ok(Action::Allowed),
        "denied" => Ok(Action::Denied),
        "modified_payload" => Ok(Action::ModifiedPayload),
        "modified_extensions" => Ok(Action::ModifiedExtensions),
        "deny_ignored" => Ok(Action::DenyIgnored),
        "aborted" => Ok(Action::Aborted),
        "error" => Ok(Action::Error),
        other => Err(format!("unknown action `{other}`")),
    }
}

/// The body may hold fields that the checker does not compare, so only the ones it
/// needs are required.
fn read_sent(sent: &Json) -> Result<Sent, String> {
    sent.has_only(&["backend", "body", "caller_credential", "credential_sha256"])?;
    let body: Json =
        serde_json::from_str(&sent.text("body")?).map_err(|e| format!("sent body: {e}"))?;
    let params = body.field("params")?;
    Ok(Sent {
        id: request_id(body.field("id")?)?,
        method: body.text("method")?,
        tool: params.text("name")?,
        arguments: params.field("arguments")?.standard_form(),
        backend: sent.text("backend")?,
        credential: sent.optional_text("credential_sha256")?,
        has_caller_credential: sent.flag("caller_credential")?,
    })
}

/// JSON-RPC allows only a string or an integer, and the two never match.
fn request_id(id: &Json) -> Result<String, String> {
    match id {
        Json::Text(_) | Json::Integer(_) => Ok(id.standard_form()),
        _ => Err("request ID is neither text nor an integer".to_owned()),
    }
}

/// A JSON value whose object keys are sorted and unique.
#[derive(Serialize)]
#[serde(untagged)]
enum Json {
    Null,
    Bool(bool),
    Integer(i128),
    Decimal(f64),
    Text(String),
    List(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    /// Text that is equal for two values only when the values are equal.
    fn standard_form(&self) -> String {
        serde_json::to_string(self).expect("every key is text")
    }

    fn field(&self, name: &str) -> Result<&Json, String> {
        match self {
            Self::Object(fields) => fields.get(name).ok_or(format!("`{name}` is missing")),
            _ => Err(format!("no object holds `{name}`")),
        }
    }

    fn has_only(&self, names: &[&str]) -> Result<(), String> {
        match self {
            Self::Object(fields) => match fields.keys().find(|k| !names.contains(&k.as_str())) {
                Some(unknown) => Err(format!("unknown field `{unknown}`")),
                None => Ok(()),
            },
            _ => Err(format!("expected an object with {names:?}")),
        }
    }

    fn text(&self, name: &str) -> Result<String, String> {
        self.optional_text(name)?.ok_or(format!("`{name}` is null"))
    }

    /// `null` means that there is none. A missing field is still an error.
    fn optional_text(&self, name: &str) -> Result<Option<String>, String> {
        match self.field(name)? {
            Self::Text(text) => Ok(Some(text.clone())),
            Self::Null => Ok(None),
            _ => Err(format!("`{name}` is not text")),
        }
    }

    fn flag(&self, name: &str) -> Result<bool, String> {
        match self.field(name)? {
            Self::Bool(flag) => Ok(*flag),
            _ => Err(format!("`{name}` is neither true nor false")),
        }
    }

    fn list(&self, name: &str) -> Result<&[Json], String> {
        match self {
            Self::List(items) => Ok(items),
            _ => Err(format!("`{name}` is not a list")),
        }
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(source: D) -> Result<Self, D::Error> {
        source.deserialize_any(JsonVisitor)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Json;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Json, E> {
        Ok(Json::Bool(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Json, E> {
        Ok(Json::Integer(value.into()))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Json, E> {
        Ok(Json::Integer(value.into()))
    }

    // An integer beyond 64 bits also arrives here, already rounded.
    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Json, E> {
        if value.abs() >= 9_007_199_254_740_992.0 {
            return Err(E::custom("number is too large to compare exactly"));
        }
        Ok(Json::Decimal(value))
    }

    fn visit_str<E>(self, value: &str) -> Result<Json, E> {
        Ok(Json::Text(value.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Json, A::Error> {
        let mut list = Vec::new();
        while let Some(item) = items.next_element()? {
            list.push(item);
        }
        Ok(Json::List(list))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Json, A::Error> {
        let mut fields = BTreeMap::new();
        while let Some((key, value)) = entries.next_entry::<String, Json>()? {
            if fields.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate key `{key}`")));
            }
            fields.insert(key, value);
        }
        Ok(Json::Object(fields))
    }
}
