// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Traces in, verdicts out. Every edited trace starts from a recorded call that
//! the checker accepts, so each test shows that its one edit decides the verdict.

use std::path::Path;
use std::process::Command;
use std::{env, fs};

use dispatch_checker::{check, trace};
use serde_json::{Value, json};

#[test]
fn every_recorded_call_gets_its_expected_verdict() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut traces: Vec<_> = fs::read_dir(folder.join("traces"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "json"))
        .collect();
    traces.sort();
    let run = Command::new(env!("CARGO_BIN_EXE_dispatch-checker"))
        .args(traces)
        .output()
        .unwrap();
    assert!(run.status.success());
    assert_eq!(
        String::from_utf8(run.stdout).unwrap(),
        fs::read_to_string(folder.join("expected.txt")).unwrap()
    );
}

#[test]
fn a_difference_in_any_compared_part_is_named() {
    for (part, edited) in [
        ("RequestId", edit_body(|body| body["id"] = json!("1"))),
        ("RequestId", edit_body(|body| body["id"] = json!(2))),
        (
            "Method",
            edit_body(|body| body["method"] = json!("tools/list")),
        ),
        (
            "Tool",
            edit_body(|body| body["params"]["name"] = json!("delete")),
        ),
        (
            "Arguments",
            edit_body(|body| body["params"]["arguments"]["ssn"] = json!("invented-secret")),
        ),
        (
            "Arguments",
            edit_body(|body| body["params"]["arguments"]["extra"] = Value::Null),
        ),
        (
            "Backend",
            edit(|call| call["sent"][0]["backend"] = json!("other")),
        ),
        (
            "Credential",
            edit(|call| call["sent"][0]["credential_sha256"] = json!("ab")),
        ),
        (
            "Credential",
            edit(|call| call["decision"]["credential_sha256"] = json!("ab")),
        ),
        (
            "CallerCredential",
            edit(|call| call["decision"]["caller_credential_allowed"] = json!(false)),
        ),
    ] {
        assert_eq!(verdict(&edited), part, "{edited}");
    }
}

#[test]
fn an_allowed_call_with_a_failed_step_is_rejected_even_when_the_values_match() {
    for action in ["error", "aborted", "deny_ignored"] {
        let edited = edit(|call| call["steps"][0]["action"] = json!(action));
        assert_eq!(verdict(&edited), "StepFailed", "{action}");
    }
}

#[test]
fn an_allowed_call_is_sent_exactly_once() {
    let unsent = edit(|call| call["sent"] = json!([]));
    let twice = edit(|call| {
        let first = call["sent"][0].clone();
        call["sent"].as_array_mut().unwrap().push(first);
    });
    assert_eq!(verdict(&unsent), "NotSentOnce");
    assert_eq!(verdict(&twice), "NotSentOnce");
}

#[test]
fn a_denied_call_that_was_sent_is_rejected() {
    let edited = edit(|call| call["decision"]["verdict"] = json!("deny"));
    assert_eq!(verdict(&edited), "SentAfterDenial");
}

#[test]
fn key_order_and_spacing_do_not_matter() {
    let body = r#"{"params": {"arguments": {"city": "here", "ssn": "[REDACTED]"}, "name": "echo"},
        "method": "tools/call", "id": 1, "jsonrpc": "2.0"}"#;
    assert_eq!(
        verdict(&edit(|call| call["sent"][0]["body"] = json!(body))),
        "accept"
    );
}

#[test]
fn a_repeated_key_is_an_error_at_any_depth() {
    for (from, to) in [
        (r#""name":"echo""#, r#""name":"echo","name":"echo""#),
        (r#""city":"here""#, r#""city":"elsewhere","city":"here""#),
        (r#""city":"here""#, r#""city":"here","\u0063ity":"here""#),
        (r#""id":1"#, r#""id":2,"id":1"#),
    ] {
        let body = accepted_body().replace(from, to);
        assert_ne!(body, accepted_body());
        let error = verdict(&edit(|call| call["sent"][0]["body"] = json!(body)));
        assert!(error.contains("duplicate key"), "{to}: {error}");
    }
}

#[test]
fn numbers_that_could_be_confused_are_never_accepted() {
    for (authorized, sent) in [
        ("1", "1.0"),
        ("1", "\"1\""),
        ("9007199254740993", "9007199254740992"),
        ("18446744073709551616", "18446744073709551617"),
        ("0", "-0"),
        // Adjacent 64-bit values that a fast decimal parser confuses.
        ("61.39563771945251", "61.395637719452516"),
    ] {
        let call = with_argument(authorized, sent);
        assert_ne!(verdict(&call), "accept", "{authorized} and {sent}");
        assert!(
            authorized.len() > 19 || verdict(&with_argument(authorized, authorized)) == "accept"
        );
    }
}

#[test]
fn a_missing_field_is_an_error() {
    let call: Value = serde_json::from_str(ACCEPTED).unwrap();
    let mut places = vec![("", call.clone())];
    for place in ["/request", "/decision", "/steps/0", "/sent/0"] {
        places.push((place, call.pointer(place).unwrap().clone()));
    }
    for (place, object) in places {
        for field in object.as_object().unwrap().keys() {
            let edited = edit(|call| {
                call.pointer_mut(place)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove(field);
            });
            assert!(
                verdict(&edited).starts_with("error"),
                "{place}/{field}: {}",
                verdict(&edited)
            );
        }
    }
    for place in ["id", "method", "params"] {
        let edited = edit_body(|body| drop(body.as_object_mut().unwrap().remove(place)));
        assert!(verdict(&edited).starts_with("error"), "{place}");
    }
    for place in ["name", "arguments"] {
        let edited = edit_body(|body| drop(body["params"].as_object_mut().unwrap().remove(place)));
        assert!(verdict(&edited).starts_with("error"), "{place}");
    }
}

#[test]
fn an_unknown_or_malformed_trace_is_an_error() {
    for edited in [
        String::new(),
        ACCEPTED.replace("\"version\": 1", "\"version\": 2"),
        edit(|call| call["steps"][0]["action"] = json!("skipped")),
        edit(|call| call["decision"]["verdict"] = json!("maybe")),
        edit(|call| call["surprise"] = json!(true)),
        edit(|call| call["decision"]["verdict"] = json!({"allow": null})),
        edit(|call| call["request"] = json!([1, "tools/call"])),
        edit(|call| call["steps"] = json!([])),
        edit(|call| call["request"]["id"] = Value::Null),
        edit(|call| call["request"]["id"] = json!(1.5)),
        edit(|call| call["sent"][0]["body"] = json!("[]")),
        edit(|call| call["sent"][0]["body"] = json!("")),
        edit(|call| call["sent"][0]["body"] = json!(format!("{}{{}}", accepted_body()))),
    ] {
        assert!(verdict(&edited).starts_with("error"), "{edited}");
    }
}

const ACCEPTED: &str = include_str!("../traces/redaction-read-write.json");

fn verdict(text: &str) -> String {
    match trace::read(text).map(|call| check(&call)) {
        Ok(Ok(())) => "accept".to_owned(),
        Ok(Err(reason)) => format!("{reason:?}"),
        Err(error) => format!("error: {error}"),
    }
}

fn edit(change: impl FnOnce(&mut Value)) -> String {
    assert_eq!(verdict(ACCEPTED), "accept");
    let mut call = serde_json::from_str(ACCEPTED).unwrap();
    change(&mut call);
    call.to_string()
}

fn accepted_body() -> String {
    let call: Value = serde_json::from_str(ACCEPTED).unwrap();
    call["sent"][0]["body"].as_str().unwrap().to_owned()
}

fn edit_body(change: impl FnOnce(&mut Value)) -> String {
    let mut body = serde_json::from_str(&accepted_body()).unwrap();
    change(&mut body);
    edit(|call| call["sent"][0]["body"] = json!(body.to_string()))
}

/// The accepted call, with the raw JSON `authorized` and `sent` as one argument.
fn with_argument(authorized: &str, sent: &str) -> String {
    let body = accepted_body().replace("\"here\"", sent);
    edit(|call| call["sent"][0]["body"] = json!(body))
        .replace("\"city\":\"here\"", &format!("\"city\":{authorized}"))
}
