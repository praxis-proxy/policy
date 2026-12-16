// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::HashSet;

use chrono::Utc;
use praxis_policy_core::extensions::{AcquiredFacts, MetadataCacheDisposition};
use praxis_policy_core::http::HttpResponse;
use praxis_policy_core::metadata_callout::MetadataCalloutErrorCode;
use serde::de::{DeserializeSeed as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{CalloutFailure, ResponseCounts, media_type};

const DEFAULT_MAX_DEPTH: usize = 8;
const HARD_MAX_DEPTH: usize = 16;
const DEFAULT_MAX_NODES: usize = 256;
const HARD_MAX_NODES: usize = 1_024;
const DEFAULT_MAX_KEY_BYTES: usize = 128;
const HARD_MAX_KEY_BYTES: usize = 256;
const DEFAULT_MAX_STRING_BYTES: usize = 4 * 1024;
const HARD_MAX_STRING_BYTES: usize = 16 * 1024;

fn default_max_depth() -> usize {
    DEFAULT_MAX_DEPTH
}

fn default_max_nodes() -> usize {
    DEFAULT_MAX_NODES
}

fn default_max_key_bytes() -> usize {
    DEFAULT_MAX_KEY_BYTES
}

fn default_max_string_bytes() -> usize {
    DEFAULT_MAX_STRING_BYTES
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ResponseType {
    #[default]
    Json,
    Text,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResponseConfig {
    #[serde(default, rename = "type")]
    pub(crate) response_type: ResponseType,
    #[serde(default)]
    pub(crate) accepted_statuses: Vec<u16>,
    #[serde(default)]
    pub(crate) expose_status: bool,
    /// JSON Pointer paths retained in the published value. An empty list
    /// keeps the full response.
    #[serde(default)]
    pub(crate) projection: Vec<String>,
    #[serde(default = "default_max_depth")]
    pub(crate) max_depth: usize,
    #[serde(default = "default_max_nodes")]
    pub(crate) max_nodes: usize,
    #[serde(default = "default_max_key_bytes")]
    pub(crate) max_key_bytes: usize,
    #[serde(default = "default_max_string_bytes")]
    pub(crate) max_string_bytes: usize,
}

impl Default for ResponseConfig {
    fn default() -> Self {
        Self {
            response_type: ResponseType::Json,
            accepted_statuses: Vec::new(),
            expose_status: false,
            projection: Vec::new(),
            max_depth: DEFAULT_MAX_DEPTH,
            max_nodes: DEFAULT_MAX_NODES,
            max_key_bytes: DEFAULT_MAX_KEY_BYTES,
            max_string_bytes: DEFAULT_MAX_STRING_BYTES,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub(crate) struct ParsedResponse {
    pub(crate) counts: ResponseCounts,
    pub(crate) facts: AcquiredFacts,
}

#[derive(Clone, Debug)]
pub(crate) struct ResponseParser {
    config: ResponseConfig,
}

impl ResponseParser {
    pub(crate) fn compile(config: &ResponseConfig) -> Result<Self, String> {
        validate_limit("response.max_depth", config.max_depth, HARD_MAX_DEPTH)?;
        validate_limit("response.max_nodes", config.max_nodes, HARD_MAX_NODES)?;
        validate_limit(
            "response.max_key_bytes",
            config.max_key_bytes,
            HARD_MAX_KEY_BYTES,
        )?;
        validate_limit(
            "response.max_string_bytes",
            config.max_string_bytes,
            HARD_MAX_STRING_BYTES,
        )?;
        if config
            .accepted_statuses
            .iter()
            .any(|status| !(100..=599).contains(status))
        {
            return Err("`response.accepted_statuses` contains an invalid HTTP status".to_owned());
        }
        let unique: HashSet<_> = config.accepted_statuses.iter().copied().collect();
        if unique.len() != config.accepted_statuses.len() {
            return Err("`response.accepted_statuses` contains a duplicate status".to_owned());
        }
        validate_projection(&config.projection)?;
        Ok(Self {
            config: config.clone(),
        })
    }

    pub(crate) fn parse(&self, response: &HttpResponse) -> Result<ParsedResponse, CalloutFailure> {
        self.parse_response(response)
            .map_err(|failure| failure.with_status(response.status))
    }

    fn parse_response(&self, response: &HttpResponse) -> Result<ParsedResponse, CalloutFailure> {
        if !self.accepts_status(response.status) {
            return Err(CalloutFailure::new(match response.status {
                401 | 403 => MetadataCalloutErrorCode::AuthFailed,
                500..=599 => MetadataCalloutErrorCode::UpstreamError,
                _ => MetadataCalloutErrorCode::BadResponse,
            }));
        }
        self.validate_content_type(response)?;
        let mut parsed = match self.config.response_type {
            ResponseType::Json => self.parse_json(&response.body)?,
            ResponseType::Text => self.parse_text(&response.body)?,
        };
        if !self.config.projection.is_empty() {
            let value = parsed.facts.value().ok_or_else(bad_response)?;
            let projected = if value.is_object() {
                project(value, &self.config.projection)
            } else {
                project_non_object_root(value, &self.config.projection)
            }
            .ok_or_else(|| CalloutFailure::new(MetadataCalloutErrorCode::BadResponse))?;
            parsed.facts = parsed
                .facts
                .with_projected_value(projected)
                .map_err(|_error| CalloutFailure::new(MetadataCalloutErrorCode::BadResponse))?;
        }
        if self.config.expose_status {
            parsed.facts = parsed.facts.with_status(response.status);
        }
        Ok(parsed)
    }

    fn accepts_status(&self, status: u16) -> bool {
        (200..300).contains(&status) || self.config.accepted_statuses.contains(&status)
    }

    fn validate_content_type(&self, response: &HttpResponse) -> Result<(), CalloutFailure> {
        let mut content_types = response.headers.get_all("content-type").iter();
        let raw = content_types.next().ok_or_else(bad_response)?;
        if content_types.next().is_some() {
            return Err(bad_response());
        }
        let (kind, subtype) = media_type::parse(raw.as_bytes()).ok_or_else(bad_response)?;
        let subtype = subtype.to_ascii_lowercase();
        let matches = match self.config.response_type {
            ResponseType::Json => {
                kind.eq_ignore_ascii_case("application")
                    && (subtype == "json" || subtype.ends_with("+json"))
            },
            ResponseType::Text => kind.eq_ignore_ascii_case("text") && subtype == "plain",
        };
        if matches { Ok(()) } else { Err(bad_response()) }
    }

    fn parse_json(&self, body: &[u8]) -> Result<ParsedResponse, CalloutFailure> {
        let json = std::str::from_utf8(body).map_err(|_error| bad_response())?;
        if json.trim().is_empty() {
            return Err(bad_response());
        }
        let counts = validate_json_structure(json, &self.config)
            .map_err(|counts| bad_response().with_counts(counts))?;
        AcquiredFacts::success_json(json, Utc::now(), MetadataCacheDisposition::Disabled)
            .map(|facts| ParsedResponse { counts, facts })
            .map_err(|_error| bad_response().with_counts(counts))
    }

    fn parse_text(&self, body: &[u8]) -> Result<ParsedResponse, CalloutFailure> {
        let text = std::str::from_utf8(body).map_err(|_error| bad_response())?;
        if text.len() > self.config.max_string_bytes {
            return Err(bad_response());
        }
        Ok(ParsedResponse {
            counts: ResponseCounts {
                nodes: 1,
                rejected_keys: 0,
            },
            facts: AcquiredFacts::success(
                Value::String(text.to_owned()),
                Utc::now(),
                MetadataCacheDisposition::Disabled,
            ),
        })
    }
}

fn validate_projection(paths: &[String]) -> Result<(), String> {
    let mut unique = HashSet::new();
    for path in paths {
        if !path.starts_with('/')
            || path == "/"
            || path
                .split('/')
                .skip(1)
                .any(|part| part.is_empty() || part.contains('~') && !valid_pointer_escapes(part))
        {
            return Err(format!(
                "`response.projection` path `{path}` must be a nonempty JSON Pointer"
            ));
        }
        if !unique.insert(path) {
            return Err(format!("`response.projection` repeats `{path}`"));
        }
    }
    for path in paths {
        if paths.iter().any(|other| {
            other != path
                && (other.starts_with(&format!("{path}/"))
                    || path.starts_with(&format!("{other}/")))
        }) {
            return Err(format!(
                "`response.projection` paths cannot select both a value and its child: `{path}`"
            ));
        }
    }
    Ok(())
}

fn valid_pointer_escapes(segment: &str) -> bool {
    let mut chars = segment.chars();
    while let Some(character) = chars.next() {
        if character == '~' && !matches!(chars.next(), Some('0' | '1')) {
            return false;
        }
    }
    true
}

fn project(value: &Value, paths: &[String]) -> Option<Value> {
    let mut selected = match value {
        Value::Object(_) => Value::Object(serde_json::Map::new()),
        Value::Array(_) => Value::Array(Vec::new()),
        _ => return None,
    };
    for path in paths {
        let segments: Vec<_> = path
            .split('/')
            .skip(1)
            .map(|segment| segment.replace("~1", "/").replace("~0", "~"))
            .collect();
        if pointer(value, &segments).is_some() {
            insert_projection(value, &segments, &mut selected)?;
        }
    }
    Some(selected)
}

fn project_non_object_root(value: &Value, paths: &[String]) -> Option<Value> {
    let missed = outside_value_root(paths);
    if !missed.is_empty() {
        tracing::warn!(
            target: "praxis_policy::metadata_callout",
            paths = ?missed,
            "metadata response is not an object; projection paths outside `/value` select nothing"
        );
    }
    if paths.iter().any(|path| path == "/value") {
        return Some(value.clone());
    }
    let paths: Vec<_> = paths
        .iter()
        .filter_map(|path| path.strip_prefix("/value/"))
        .map(|path| format!("/{path}"))
        .collect();
    let empty_root = match value {
        Value::Array(_) => Value::Array(Vec::new()),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Value::Null,
        Value::Object(_) => return None,
    };
    if paths.is_empty() {
        return Some(empty_root);
    }
    project(value, &paths).or(Some(empty_root))
}

/// Paths that cannot select anything from an array or scalar response, which
/// is published under `value`.
fn outside_value_root(paths: &[String]) -> Vec<&str> {
    paths
        .iter()
        .filter(|path| *path != "/value" && !path.starts_with("/value/"))
        .map(String::as_str)
        .collect()
}

fn pointer<'a>(mut value: &'a Value, segments: &[String]) -> Option<&'a Value> {
    for segment in segments {
        value = match value {
            Value::Object(fields) => fields.get(segment)?,
            Value::Array(items) => items.get(array_index(segment)?)?,
            _ => return None,
        };
    }
    Some(value)
}

fn insert_projection(source: &Value, segments: &[String], target: &mut Value) -> Option<()> {
    let Some((segment, tail)) = segments.split_first() else {
        *target = source.clone();
        return Some(());
    };
    match source {
        Value::Object(fields) => {
            let child = fields.get(segment)?;
            let target = target.as_object_mut()?;
            let selected = target
                .entry(segment.clone())
                .or_insert_with(|| projection_container(child));
            insert_projection(child, tail, selected)
        },
        Value::Array(items) => {
            let index = array_index(segment)?;
            let child = items.get(index)?;
            let target = target.as_array_mut()?;
            if target.len() <= index {
                target.resize_with(index.saturating_add(1), || Value::Null);
            }
            let selected = target.get_mut(index)?;
            if selected.is_null() && !child.is_null() {
                *selected = projection_container(child);
            }
            insert_projection(child, tail, selected)
        },
        _ => None,
    }
}

fn projection_container(value: &Value) -> Value {
    match value {
        Value::Object(_) => Value::Object(serde_json::Map::new()),
        Value::Array(_) => Value::Array(Vec::new()),
        _ => Value::Null,
    }
}

/// An array index per [RFC 6901 Section 4]: unsigned digits, no leading zero.
///
/// [RFC 6901 Section 4]: https://datatracker.ietf.org/doc/html/rfc6901#section-4
fn array_index(segment: &str) -> Option<usize> {
    if segment.is_empty()
        || !segment.bytes().all(|byte| byte.is_ascii_digit())
        || (segment.len() > 1 && segment.starts_with('0'))
    {
        return None;
    }
    segment.parse().ok()
}

fn validate_limit(name: &str, value: usize, hard: usize) -> Result<(), String> {
    if !(1..=hard).contains(&value) {
        return Err(format!("`{name}` must be between 1 and {hard}"));
    }
    Ok(())
}

fn validate_json_structure(
    json: &str,
    config: &ResponseConfig,
) -> Result<ResponseCounts, ResponseCounts> {
    let mut state = ValidationState {
        config,
        nodes: 0,
        rejected_keys: 0,
    };
    let mut deserializer = serde_json::Deserializer::from_str(json);
    let result = NodeSeed {
        state: &mut state,
        depth: 1,
        root: true,
    }
    .deserialize(&mut deserializer)
    .and_then(|()| deserializer.end());
    let counts = ResponseCounts {
        nodes: u32::try_from(state.nodes).unwrap_or(u32::MAX),
        rejected_keys: state.rejected_keys,
    };
    result.map(|()| counts).map_err(|_error| counts)
}

struct ValidationState<'a> {
    config: &'a ResponseConfig,
    nodes: usize,
    rejected_keys: u32,
}

impl ValidationState<'_> {
    fn enter<E: serde::de::Error>(&mut self, depth: usize) -> Result<(), E> {
        if depth > self.config.max_depth {
            return Err(E::custom("JSON depth limit exceeded"));
        }
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > self.config.max_nodes {
            return Err(E::custom("JSON node limit exceeded"));
        }
        Ok(())
    }
}

struct NodeSeed<'a, 'config> {
    state: &'a mut ValidationState<'config>,
    depth: usize,
    root: bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for NodeSeed<'_, '_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        self.state.enter::<D::Error>(self.depth)?;
        deserializer.deserialize_any(NodeVisitor {
            state: self.state,
            depth: self.depth,
            root: self.root,
        })
    }
}

struct NodeVisitor<'a, 'config> {
    state: &'a mut ValidationState<'config>,
    depth: usize,
    root: bool,
}

impl<'de> Visitor<'de> for NodeVisitor<'_, '_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("bounded JSON")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        if value.len() > self.state.config.max_string_bytes {
            return Err(E::custom("JSON string limit exceeded"));
        }
        Ok(())
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.visit_str(&value)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while sequence
            .next_element_seed(NodeSeed {
                state: self.state,
                depth: self.depth + 1,
                root: false,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if key.is_empty()
                || key.len() > self.state.config.max_key_bytes
                || key.contains('.')
                || key.starts_with('$')
                || (self.root && key == "value")
            {
                self.state.rejected_keys = 1;
                return Err(serde::de::Error::custom("JSON object key is not permitted"));
            }
            if !keys.insert(key) {
                self.state.rejected_keys = 1;
                return Err(serde::de::Error::custom("duplicate JSON object key"));
            }
            map.next_value_seed(NodeSeed {
                state: self.state,
                depth: self.depth + 1,
                root: false,
            })?;
        }
        Ok(())
    }
}

const fn bad_response() -> CalloutFailure {
    CalloutFailure::new(MetadataCalloutErrorCode::BadResponse)
}

#[cfg(test)]
#[expect(
    clippy::assertions_on_result_states,
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use bytes::Bytes;
    use praxis_policy_core::http::HeaderMap;
    use serde_json::json;

    use super::*;

    fn response(content_type: &str, status: u16, body: &str) -> HttpResponse {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", content_type.parse().unwrap());
        HttpResponse::new(status, Bytes::copy_from_slice(body.as_bytes())).with_headers(headers)
    }

    fn parser() -> ResponseParser {
        ResponseParser::compile(&ResponseConfig::default()).expect("default response config")
    }

    #[test]
    fn accepts_every_json_root_and_preserves_nested_value() {
        for (body, expected) in [
            (
                r#"{"active":true,"nested":{"value":"kept"}}"#,
                json!({"active": true, "nested": {"value": "kept"}}),
            ),
            (r#""text""#, json!("text")),
            ("[\"a\",\"b\"]", json!(["a", "b"])),
            ("null", Value::Null),
            ("42", json!(42)),
        ] {
            let facts = parser()
                .parse(&response("Application/JSON; charset=utf-8", 200, body))
                .expect("valid JSON response")
                .facts;
            assert_eq!(facts.value(), Some(&expected));
            assert_eq!(facts.status(), None);
        }
    }

    #[test]
    fn projection_publishes_only_selected_paths_and_skips_missing_paths() {
        let parser = ResponseParser::compile(&ResponseConfig {
            projection: vec![
                "/account/id".to_owned(),
                "/roles".to_owned(),
                "/missing".to_owned(),
            ],
            ..ResponseConfig::default()
        })
        .expect("valid JSON Pointers");
        let parsed = parser
            .parse(&response(
                "application/json",
                200,
                r#"{"account":{"id":"a-17","secret":"hidden"},"roles":["reader"],"other":true}"#,
            ))
            .expect("projected response");
        assert_eq!(
            parsed.facts.value(),
            Some(&json!({"account": {"id": "a-17"}, "roles": ["reader"]})),
            "unselected data never enters the published record"
        );
    }

    #[test]
    fn projection_uses_the_value_leaf_for_non_object_roots() {
        let parser = ResponseParser::compile(&ResponseConfig {
            projection: vec!["/value".to_owned()],
            ..ResponseConfig::default()
        })
        .expect("projection");
        let parsed = parser
            .parse(&response("application/json", 200, r#"["a", "b"]"#))
            .expect("projected array root");
        assert_eq!(parsed.facts.value(), Some(&json!(["a", "b"])));
    }

    #[test]
    fn a_non_object_projection_keeps_the_framework_value_leaf() {
        let parser = ResponseParser::compile(&ResponseConfig {
            projection: vec!["/value/1/name".to_owned()],
            ..ResponseConfig::default()
        })
        .expect("projection");
        let parsed = parser
            .parse(&response(
                "application/json",
                200,
                r#"[{"name":"reader"},{"name":"writer","secret":"hidden"}]"#,
            ))
            .expect("projected array root");
        assert_eq!(
            parsed.facts.value(),
            Some(&json!([null, {"name": "writer"}]))
        );
    }

    #[test]
    fn non_object_roots_report_paths_outside_value() {
        let paths = [
            "/value/1/name".to_owned(),
            "/1/name".to_owned(),
            "/value".to_owned(),
            "/valuex".to_owned(),
        ];
        assert_eq!(
            outside_value_root(&paths),
            ["/1/name", "/valuex"],
            "only paths under `/value` reach an array or scalar response"
        );
        assert_eq!(
            project_non_object_root(&json!([{"name": "a"}]), &["/0/name".to_owned()]),
            Some(json!([])),
            "the missed path still selects nothing"
        );
    }

    #[test]
    fn projection_selects_nested_array_elements_with_json_pointer_indices() {
        let parser = ResponseParser::compile(&ResponseConfig {
            projection: vec!["/roles/1/name".to_owned()],
            ..ResponseConfig::default()
        })
        .expect("array index is a JSON Pointer segment");
        let parsed = parser
            .parse(&response(
                "application/json",
                200,
                r#"{"roles":[{"name":"reader"},{"name":"writer","secret":"hidden"}]}"#,
            ))
            .expect("projected response");
        assert_eq!(
            parsed.facts.value(),
            Some(&json!({"roles": [null, {"name": "writer"}]})),
            "array positions remain stable while unselected fields are removed"
        );
    }

    #[test]
    fn rfc_6901_section_4_array_indices_are_unsigned_digits() {
        let source = json!({"roles": ["reader", "writer"], "flags": {"+1": "kept"}});
        for signed in ["/roles/+1", "/roles/-0", "/roles/ 1"] {
            assert_eq!(
                project(&source, &[signed.to_owned()]),
                Some(json!({})),
                "`{signed}` is not an array index"
            );
        }
        assert_eq!(
            project(&source, &["/flags/+1".to_owned()]),
            Some(json!({"flags": {"+1": "kept"}})),
            "`+1` stays a valid object key"
        );
    }

    #[test]
    fn projection_preserves_the_validated_exact_numeric_token() {
        let parser = ResponseParser::compile(&ResponseConfig {
            projection: vec!["/n".to_owned()],
            ..ResponseConfig::default()
        })
        .expect("projection config");
        let parsed = parser
            .parse(&response(
                "application/json",
                200,
                r#"{"n":0.1000000000000000055511151231257827021181583404541015625}"#,
            ))
            .expect("projection retains the source parser's numeric validation");
        assert_eq!(parsed.facts.value(), Some(&json!({"n": 0.1})));
    }

    #[test]
    fn projection_keeps_higher_array_indices_when_paths_are_out_of_order() {
        let source = json!({"items": [{"name": "zero"}, {"name": "one"}, {"name": "two"}]});
        let projected = project(
            &source,
            &["/items/2/name".to_owned(), "/items/0/name".to_owned()],
        )
        .expect("both selected paths exist");
        assert_eq!(
            projected,
            json!({"items": [{"name": "zero"}, null, {"name": "two"}]})
        );
    }

    #[test]
    fn projection_paths_are_unambiguous_json_pointers() {
        for paths in [
            vec!["/account".to_owned(), "/account/id".to_owned()],
            vec!["/a~2b".to_owned()],
            vec!["/account".to_owned(), "/account".to_owned()],
        ] {
            assert!(
                ResponseParser::compile(&ResponseConfig {
                    projection: paths,
                    ..ResponseConfig::default()
                })
                .is_err(),
                "ambiguous projection paths fail at load"
            );
        }
    }

    #[test]
    fn rejects_duplicate_ambiguous_and_reserved_keys_atomically() {
        for body in [
            r#"{"a":1,"a":2}"#,
            r#"{"a.b":1}"#,
            r#"{"$source":1}"#,
            r#"{"value":1}"#,
            r#"{"":1}"#,
        ] {
            assert_eq!(
                code(parser().parse(&response("application/json", 200, body))),
                Some(MetadataCalloutErrorCode::BadResponse),
                "{body} must be rejected"
            );
        }
    }

    #[test]
    fn validates_original_numeric_tokens_before_rounding() {
        for body in [
            "-9223372036854775808",
            "9223372036854775807",
            "0.5",
            "9007199254740992.0",
        ] {
            assert!(
                parser()
                    .parse(&response("application/json", 200, body))
                    .is_ok(),
                "{body} is in the lossless domain"
            );
        }
        for body in ["9223372036854775808", "0.1", "9007199254740993.0"] {
            assert_eq!(
                code(parser().parse(&response("application/json", 200, body))),
                Some(MetadataCalloutErrorCode::BadResponse),
                "{body} must not be rounded into the accepted domain"
            );
        }
    }

    #[test]
    fn enforces_structural_limits() {
        let cases = [
            (
                ResponseConfig {
                    max_depth: 2,
                    ..ResponseConfig::default()
                },
                r#"{"a":{"b":1}}"#,
            ),
            (
                ResponseConfig {
                    max_nodes: 2,
                    ..ResponseConfig::default()
                },
                "[1,2]",
            ),
            (
                ResponseConfig {
                    max_key_bytes: 2,
                    ..ResponseConfig::default()
                },
                r#"{"abc":1}"#,
            ),
            (
                ResponseConfig {
                    max_string_bytes: 2,
                    ..ResponseConfig::default()
                },
                r#""abc""#,
            ),
        ];
        for (config, body) in cases {
            let parser = ResponseParser::compile(&config).expect("limits are below hard ceilings");
            assert_eq!(
                code(parser.parse(&response("application/json", 200, body))),
                Some(MetadataCalloutErrorCode::BadResponse)
            );
        }
    }

    #[test]
    fn status_media_type_and_empty_body_rules_are_exact() {
        assert!(parser().parse(&response("text/plain", 200, "{}")).is_err());
        assert!(
            parser()
                .parse(&response("application/json", 404, "{}"))
                .is_err()
        );
        assert!(
            parser()
                .parse(&response("application/json", 200, ""))
                .is_err()
        );

        let config = ResponseConfig {
            response_type: ResponseType::Text,
            accepted_statuses: vec![404],
            expose_status: true,
            ..ResponseConfig::default()
        };
        let facts = ResponseParser::compile(&config)
            .expect("text config")
            .parse(&response("text/plain; charset=UTF-8", 404, ""))
            .expect("empty text and configured status are valid")
            .facts;
        assert_eq!(facts.value(), Some(&json!("")));
        assert_eq!(facts.status(), Some(404));
    }

    #[test]
    fn duplicate_content_type_fields_are_rejected() {
        let mut duplicate = response("application/json", 200, "{}");
        duplicate
            .headers
            .append("content-type", "application/json".parse().unwrap());

        assert_eq!(
            code(parser().parse(&duplicate)),
            Some(MetadataCalloutErrorCode::BadResponse)
        );
    }

    #[test]
    fn hard_limit_overrides_are_rejected_at_load() {
        for config in [
            ResponseConfig {
                max_depth: HARD_MAX_DEPTH + 1,
                ..ResponseConfig::default()
            },
            ResponseConfig {
                max_nodes: HARD_MAX_NODES + 1,
                ..ResponseConfig::default()
            },
            ResponseConfig {
                max_key_bytes: HARD_MAX_KEY_BYTES + 1,
                ..ResponseConfig::default()
            },
            ResponseConfig {
                max_string_bytes: HARD_MAX_STRING_BYTES + 1,
                ..ResponseConfig::default()
            },
        ] {
            assert!(ResponseParser::compile(&config).is_err());
        }
    }

    #[test]
    fn counts_response_nodes_and_rejected_keys() {
        for (body, nodes) in [("null", 1), ("[1,2]", 3), (r#"{"a":[1,2,3]}"#, 5)] {
            let parsed = parser()
                .parse(&response("application/json", 200, body))
                .expect("valid JSON response");
            assert_eq!(
                parsed.counts,
                ResponseCounts {
                    nodes,
                    rejected_keys: 0
                },
                "{body}"
            );
        }
        for (body, nodes) in [(r#"{"a":1,"a":2}"#, 2), (r#"{"a":{"b.c":1}}"#, 2)] {
            let failure = parser()
                .parse(&response("application/json", 200, body))
                .expect_err("the key is not permitted");
            assert_eq!(
                failure.counts(),
                ResponseCounts {
                    nodes,
                    rejected_keys: 1
                },
                "{body}"
            );
        }
        let rounded = parser()
            .parse(&response("application/json", 200, "[0.1]"))
            .expect_err("the number would be rounded");
        assert_eq!(
            rounded.counts().nodes,
            2,
            "a response rejected after validation keeps its counts"
        );
    }

    // -----------------------------------------------------------------------------
    // RFC 9110 Section 15.5.2
    // -----------------------------------------------------------------------------

    /// A 401 refuses the credential, per [RFC 9110 Section 15.5.2].
    ///
    /// [RFC 9110 Section 15.5.2]: https://datatracker.ietf.org/doc/html/rfc9110#section-15.5.2
    #[test]
    fn unauthorized_refuses_the_credential() {
        let accepting = ResponseParser::compile(&ResponseConfig {
            accepted_statuses: vec![401],
            ..ResponseConfig::default()
        })
        .expect("response config");
        for (parser, body) in [(parser(), "{}"), (accepting, "not JSON")] {
            let failure = parser
                .parse(&response("application/json", 401, body))
                .expect_err("no facts");
            assert!(failure.credential_refused(), "{failure:?}");
        }
    }

    // -----------------------------------------------------------------------------
    // RFC 9110 Section 15.5.4
    // -----------------------------------------------------------------------------

    /// A 403 does not say the credential is invalid, per
    /// [RFC 9110 Section 15.5.4].
    ///
    /// [RFC 9110 Section 15.5.4]: https://datatracker.ietf.org/doc/html/rfc9110#section-15.5.4
    #[test]
    fn forbidden_does_not_refuse_the_credential() {
        let failure = parser()
            .parse(&response("application/json", 403, "{}"))
            .expect_err("no facts");
        assert_eq!(failure.code(), MetadataCalloutErrorCode::AuthFailed);
        assert!(!failure.credential_refused());
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    fn code(result: Result<ParsedResponse, CalloutFailure>) -> Option<MetadataCalloutErrorCode> {
        result.err().map(|failure| failure.code())
    }
}
