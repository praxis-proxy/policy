// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A key that `serde_json` reserves for itself reads as an ordinary key.
//!
//! With its `raw_value` feature, `serde_json::Value` reads an object whose only
//! key is `$serde_json::private::RawValue` as the JSON text the key holds, so a
//! policy would decide on a value its sender did not write. Any crate in a
//! build can turn the feature on, as `regorus` does in a build with `opa`, so
//! these hold with the feature on and off.

#![allow(missing_docs, clippy::expect_used, reason = "test code")]

use praxis_policy_core::cmf::{PromptRequest, ToolCall};
use serde_json::Value;

const RAW: &str = "$serde_json::private::RawValue";

fn arguments() -> String {
    format!(r#"{{"path":{{"{RAW}":"\"/safe\""}}}}"#)
}

fn kept(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_object)
        .is_some_and(|object| object.len() == 1 && object.contains_key(RAW))
}

#[test]
fn json_read_by_ppe_keeps_the_private_key() {
    let text = arguments();
    let value = praxis_policy_core::json::from_str(&text).expect("JSON");
    assert!(kept(value.get("path")), "{value}");
    let object = praxis_policy_core::json::object_from_slice(text.as_bytes()).expect("JSON");
    assert!(kept(object.get("path")), "{object:?}");
}

#[test]
fn a_tool_call_keeps_the_private_key_in_its_arguments() {
    let call: ToolCall = serde_json::from_str(&format!(
        r#"{{"tool_call_id":"1","name":"read","arguments":{}}}"#,
        arguments()
    ))
    .expect("a tool call");
    assert!(kept(call.arguments.get("path")), "{:?}", call.arguments);
}

#[test]
fn a_prompt_request_keeps_the_private_key_in_its_arguments() {
    let request: PromptRequest = serde_json::from_str(&format!(
        r#"{{"prompt_request_id":"1","name":"greet","arguments":{}}}"#,
        arguments()
    ))
    .expect("a prompt request");
    assert!(
        kept(request.arguments.get("path")),
        "{:?}",
        request.arguments
    );
}
