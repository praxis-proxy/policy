// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Plugins that write a field which the policy also edits.
//!
//! A plugin reads the message without the edits of the policy, so what it
//! writes can hold a value that the policy has hidden.

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};

use praxis_policy_apl_runtime::{AplOptions, DispatchCache, MemorySessionStore, register_apl};
use praxis_policy_core::cmf::enums::Role;
use praxis_policy_core::cmf::{
    CmfHook, ContentPart, Message, MessagePayload, ToolCall, ToolResult,
};
use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::PluginError;
use praxis_policy_core::extensions::MetaExtension;
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::plugin::{Plugin, PluginConfig};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn what_a_rule_hides_stays_hidden_after_a_plugin_in_a_later_rule() {
    let user = json!({"user": {"ssn": "111-22-3333", "name": "Ann"}});
    let users = json!({"users": [{"ssn": "111-22-3333"}, {"ssn": "444-55-6666"}]});
    for (before, rules, expected) in [
        (
            &user,
            ["user.ssn: redact", "user.ssn: run(note)"],
            json!({"user": {"ssn": "[REDACTED]", "name": "Ann!"}}),
        ),
        (
            &user,
            ["user.ssn: mask(4)", "user.ssn: run(note) | mask(2)"],
            // The note adds one character, and both masks apply.
            json!({"user": {"ssn": "**********3!", "name": "Ann!"}}),
        ),
        (
            &user,
            ["user.ssn: redact", "user: run(note)"],
            json!({"user": {"ssn": "[REDACTED]", "name": "Ann!"}}),
        ),
        (
            &user,
            ["'**.SSN': redact", "user: run(note)"],
            json!({"user": {"ssn": "[REDACTED]", "name": "Ann!"}}),
        ),
        (
            &user,
            ["user.ssn: omit", "user: run(note)"],
            json!({"user": {"name": "Ann!"}}),
        ),
        (
            &users,
            ["users.ssn: redact", "users: run(note)"],
            json!({"users": [{"ssn": "[REDACTED]"}, {"ssn": "[REDACTED]"}]}),
        ),
        (
            &users,
            ["users.0: omit", "users: run(note)"],
            json!({"users": [{"ssn": "444-55-6666!"}]}),
        ),
        // A value that `mask` cannot take is redacted.
        (
            &user,
            ["user.ssn: mask(4)", "user.ssn: run(count)"],
            json!({"user": {"ssn": "[REDACTED]", "name": 3}}),
        ),
        // Conditions count as they did when the rule ran.
        (
            &user,
            [
                "user.ssn: \"redact(!exists(args.none))\"",
                "user: run(note)",
            ],
            json!({"user": {"ssn": "[REDACTED]", "name": "Ann!"}}),
        ),
        (
            &user,
            [
                "user.ssn: \"redact(exists(args.none))\"",
                "user.ssn: run(note)",
            ],
            json!({"user": {"ssn": "111-22-3333!", "name": "Ann!"}}),
        ),
    ] {
        for place in PLACES {
            if !place.can_hold(&rules) {
                continue;
            }
            assert_eq!(
                Box::pin(run(place, &rules, before)).await,
                Ok(expected.clone()),
                "{place:?} {rules:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_field_that_a_plugin_removes_stays_removed() {
    let fields = json!({"id": " 111-22-3333", "kept": 1});
    for rule in [
        "id: run(drop_id)",
        "id: run(trim) | run(drop_id)",
        "id: mask(4) | run(drop_id)",
        "id: redact | run(drop_id)",
        "id: hash | run(note) | run(drop_id) | mask(2)",
        "id: run(drop_id) | mask(4)",
        "id: run(drop_id) | len(..2)",
        "id: run(drop_id) | run(set_id)",
    ] {
        for place in PLACES {
            assert_eq!(
                Box::pin(run(place, &[rule], &fields)).await,
                Ok(json!({"kept": 1})),
                "{place:?} {rule}"
            );
        }
    }
}

/// A plugin runs once for each value that the rule names, and may write all of
/// them the first time.
#[tokio::test]
async fn a_rule_goes_on_from_what_a_plugin_wrote_elsewhere() {
    let users = json!({"users": [{"id": "111-22-3333"}, {"id": "444-55-6666"}]});
    let hashed = |value: &str| {
        let fields = json!({"users": [{"id": value}, {"id": value}]});
        async move { Box::pin(run(Place::Args, &["users.id: hash"], &fields)).await }
    };
    for (rules, expected) in [
        (
            vec!["users.id: mask(4) | run(token)"],
            Ok(json!({"users": [{"id": "****n-of"}, {"id": "****n-of"}]})),
        ),
        (
            vec!["users.id: run(token) | mask(4)"],
            Ok(json!({"users": [{"id": "****n-of"}, {"id": "****n-of"}]})),
        ),
        // The check sees the token too, and not the longer ID.
        (
            vec!["users.id: run(token) | len(..8)"],
            Ok(json!({"users": [{"id": "token-of"}, {"id": "token-of"}]})),
        ),
        (
            vec!["users.id: run(token) | hash"],
            hashed("token-of").await,
        ),
        // The checks look at each value once more if the plugin changes it later.
        (
            vec!["users.id: run(note) | regex(\"^[0-9-]+!{1,2}$\")"],
            Ok(json!({"users": [{"id": "111-22-3333!!"}, {"id": "444-55-6666!!"}]})),
        ),
        (
            vec!["users.id: run(note) | len(..12)"],
            Err("length 13 outside [None, Some(12)]".to_owned()),
        ),
        (
            vec!["users.id: mask(1) | run(note) | len(..12)"],
            Err("length 13 outside [None, Some(12)]".to_owned()),
        ),
        // Only the first item is wrong, and only once the second has its turn.
        (
            vec!["users.id: run(cut_later) | len(11..)"],
            Err("length 3 outside [Some(11), None]".to_owned()),
        ),
        // Separate rules.
        (
            vec!["users.0.id: run(token)", "users.1.id: mask(4)"],
            Ok(json!({"users": [{"id": "token-of"}, {"id": "****n-of"}]})),
        ),
        // What a rule hid is still hidden for the rule after it.
        (
            vec![
                "users.id: run(token)",
                "users.id: redact",
                "users.id: mask(4)",
            ],
            Ok(json!({"users": [{"id": "******TED]"}, {"id": "******TED]"}]})),
        ),
        (
            vec!["users.id: hash", "run(token)"],
            hashed("token-of").await,
        ),
        // The ID that the plugin removed from the second item does not return.
        (
            vec!["users.id: mask(4) | run(drop_ids)"],
            Ok(json!({"users": [{}, {}]})),
        ),
        // A field that the plugin added is found by the next rule.
        (
            vec!["users.0.id: run(copy)", "copy: mask(4)"],
            Ok(json!({
                "users": [{"id": "111-22-3333"}, {"id": "444-55-6666"}],
                "copy": "*******3333",
            })),
        ),
    ] {
        for place in PLACES {
            if !place.can_hold(&rules) {
                continue;
            }
            assert_eq!(
                Box::pin(run(place, &rules, &users)).await,
                expected,
                "{place:?} {rules:?}"
            );
        }
    }
}

/// In a block, as in steps, a rule sees what the plugins before it wrote.
#[tokio::test]
async fn the_rules_of_a_block_run_as_written() {
    let fields = json!({"users": [{"id": "111-22-3333"}, {"id": "444-55-6666"}], "last": "z"});
    let copy = "users.0.id: run(copy)";
    let hide = "copy: redact";
    // More rules, so that an order by chance is not the written one.
    let others = ["last: str", "users.1.id: str", "a: str", "b: str", "c: str"];
    for (first, second, copied) in [(copy, hide, "[REDACTED]"), (hide, copy, "111-22-3333")] {
        for at in 0..=others.len() {
            let mut rules = others.to_vec();
            rules.insert(at, second);
            rules.insert(0, first);
            let mut expected = fields.clone();
            expected["copy"] = json!(copied);
            for place in PLACES {
                let left = Box::pin(run(place, &rules, &fields)).await;
                assert_eq!(left, Ok(expected.clone()), "{place:?} {rules:?}");
            }
        }
    }
}

/// What a rule reads is what would be sent if the policy ended there.
#[tokio::test]
async fn rules_and_the_message_agree_after_every_plugin() {
    let one = json!({"id": "111-22-3333", "x": "b"});
    let user = json!({"user": {"ssn": "111-22-3333", "name": "Ann"}});
    let users = json!({"users": [{"id": "111-22-3333"}, {"id": "444-55-6666"}]});
    let lists = json!({"m": [["a", "b"], ["c", "d"]]});
    let nested = json!({"m": [[{"id": "a"}], [{"id": "b"}]]});
    let gone = || Ok(json!({"x": "b"}));
    for (before, rules, expected) in [
        // A rule finds no field, so none may leave.
        (
            &one,
            vec!["id: run(note)", "run(drop_id)", "id: redact"],
            Ok(json!({"x": "b!"})),
        ),
        (
            &one,
            vec!["id: run(note)", "x: run(drop_id)", "id: omit"],
            Ok(json!({"x": "b!"})),
        ),
        (
            &user,
            vec!["user: run(note)", "run(drop_ssn)", "'**.ssn': redact"],
            Ok(json!({"user": {"name": "Ann!"}})),
        ),
        // What a check accepts is what is sent.
        (
            &one,
            vec!["id: run(note)", "run(token)", "id: enum(token-of)"],
            Ok(json!({"id": "token-of", "x": "token-of"})),
        ),
        (
            &one,
            vec!["id: mask(4)", "run(token)", "id: len(..8)"],
            Ok(json!({"id": "****n-of", "x": "token-of"})),
        ),
        (
            &one,
            vec!["id: run(token)", "run(note)", "id: enum(token-of)"],
            Err("value not in enum".to_owned()),
        ),
        // A field stays removed for all rules, and also after the last one.
        (&one, vec!["id: mask(4)", "x: run(drop_id)"], gone()),
        (&one, vec!["id: mask(4)", "run(drop_id)"], gone()),
        (
            &one,
            vec!["id: mask(4)", "x: run(drop_id)", "id: mask(2)"],
            gone(),
        ),
        // Every stage that hides applies to the last value, once and in order.
        (
            &one,
            vec!["id: mask(4)", "run(token)", "id: mask(2)", "run(note)"],
            Ok(json!({"id": "*******f!", "x": "token-of!"})),
        ),
        (
            &one,
            vec!["id: \"pii.redact\"", "x: run(note)", "id: mask(4)"],
            Ok(json!({"id": "******TED]", "x": "b!"})),
        ),
        (
            &users,
            vec!["users.id: mask(4)", "users.id: run(token)"],
            Ok(json!({"users": [{"id": "****n-of"}, {"id": "****n-of"}]})),
        ),
        (
            &one,
            vec!["id: redact", "x: mask(1)", "run(note)"],
            Ok(json!({"id": "[REDACTED]", "x": "*!"})),
        ),
        // The later stages of a rule see the hidden value too, in each item.
        (
            &one,
            vec!["id: redact", "id: run(note) | len(..10)"],
            Ok(json!({"id": "[REDACTED]", "x": "b!"})),
        ),
        (
            &users,
            vec!["users.id: redact", "users.id: run(token) | len(10..)"],
            Ok(json!({"users": [{"id": "[REDACTED]"}, {"id": "[REDACTED]"}]})),
        ),
        // There is nothing to hide in `null`.
        (
            &one,
            vec!["id: mask(4)", "run(null_id)"],
            Ok(json!({"id": null, "x": "b"})),
        ),
        // Omitted values can hold others that the rule found.
        (
            &user,
            vec!["'**': redact | omit", "run(note)"],
            Ok(json!({})),
        ),
        (
            &users,
            vec!["'users.0.**': redact | omit", "run(note)"],
            Ok(json!({"users": [{"id": "444-55-6666!"}]})),
        ),
        (
            &lists,
            vec!["'m.0.**': redact(exists(args.none)) | omit", "run(note)"],
            Ok(json!({"m": [["c!", "d!"]]})),
        ),
        // Later rules count the items that are left.
        (
            &users,
            vec!["users.0: omit", "users.0.id: mask(4)", "run(note)"],
            Ok(json!({"users": [{"id": "********666!"}]})),
        ),
        (
            &users,
            vec!["users.1.id: redact", "users.0: omit", "run(note)"],
            Ok(json!({"users": [{"id": "[REDACTED]"}]})),
        ),
        // A plugin puts another value before one that the rule has checked.
        (
            &nested,
            vec!["m.id: run(grow_later) | enum(a, b)"],
            Err("around a field that a rule had handled".to_owned()),
        ),
        // PPE cannot tell where a hidden value went.
        (
            &users,
            vec!["users.0.id: redact", "run(add_first)"],
            Err("disagree on parent structure".to_owned()),
        ),
        (
            &users,
            vec![
                "users.0.id: mask(9)",
                "run(token)",
                // The mask leaves a token as it is, but it was hidden before.
                "users.1.id: len(..9)",
                "run(add_first)",
            ],
            Err("around a field that a rule had handled".to_owned()),
        ),
    ] {
        for in_result in [false, true] {
            let place = if in_result {
                Place::ResultSteps
            } else {
                Place::Steps
            };
            let left = Box::pin(run(place, &rules, before)).await;
            match (&left, &expected) {
                (Err(reason), Err(part)) => assert!(reason.contains(part), "{reason}: {rules:?}"),
                _ => assert_eq!(left, expected, "{place:?} {rules:?}"),
            }
        }
    }
}

/// A check holds for the value that leaves, also one that a later plugin writes.
/// It then denies as it would have if the value had come with the request.
#[tokio::test]
async fn what_a_rule_checked_is_checked_again_after_a_later_plugin() {
    let fields = json!({"priority": "high", "kept": "x"});
    let items = json!({"items": [{"priority": "high"}, {"priority": "low"}], "kept": "x"});
    let code = json!({"code": "abcdef"});
    let check = "priority: enum(low, high)";
    let items_check = "items.priority: enum(low, high)";
    let code_check = "code: regex(\"^[*]+[a-z]{2}$\")";
    let mut urgent = fields.clone();
    urgent["priority"] = json!("urgent");
    let mut urgent_items = items.clone();
    urgent_items["items"][0]["priority"] = json!("urgent");
    urgent_items["items"][1]["priority"] = json!("urgent");
    // The check sees what the earlier `mask` left, as it did when it ran.
    let masked_code = json!({"code": "****z1"});
    let mut low = fields.clone();
    low["priority"] = json!("low");
    for (before, rules, expected) in [
        // In another rule, in a list, and as a step.
        (
            &fields,
            vec![check, "kept: run(urgent)"],
            Err((&urgent, check)),
        ),
        (
            &items,
            vec![items_check, "kept: run(urgent)"],
            Err((&urgent_items, items_check)),
        ),
        (&fields, vec![check, "run(urgent)"], Err((&urgent, check))),
        (
            &items,
            vec![items_check, "run(urgent)"],
            Err((&urgent_items, items_check)),
        ),
        // The checks after the last plugin of a rule hold on.
        (
            &fields,
            vec!["priority: run(low) | enum(low, high)", "kept: run(urgent)"],
            Err((&urgent, check)),
        ),
        // Of two plugins in a rule, only the checks after the last one hold on.
        (
            &fields,
            vec![
                "priority: run(low) | enum(low, high) | run(low) | len(..10)",
                "kept: run(urgent)",
            ],
            Ok(urgent.clone()),
        ),
        (
            &fields,
            vec![
                "priority: run(low) | enum(low, high) | run(low) | len(..4)",
                "kept: run(urgent)",
            ],
            Err((&urgent, "priority: len(..4)")),
        ),
        // The plugin of the rule changed the value that came, so the checks look
        // again when a later plugin writes that value back.
        (
            &urgent,
            vec!["priority: run(low) | enum(low, high)", "kept: run(urgent)"],
            Err((&urgent, check)),
        ),
        // A check before the plugin of its rule is for what the plugin reads.
        (
            &fields,
            vec!["priority: enum(low, high) | run(urgent)"],
            Ok(urgent.clone()),
        ),
        (&fields, vec![check, "kept: run(low)"], Ok(low.clone())),
        (
            &fields,
            vec![check, "kept: run(set_kept)"],
            Ok(json!({"priority": "high", "kept": "token-of"})),
        ),
        (&fields, vec![check], Ok(fields.clone())),
        (&urgent, vec![check], Err((&urgent, check))),
        // A check sees the value before the rules after it hid it, and after the
        // rules before it did.
        (
            &fields,
            vec![check, "priority: redact", "run(urgent)"],
            Err((&urgent, check)),
        ),
        (
            &fields,
            vec![check, "priority: redact", "run(low)"],
            Ok(json!({"priority": "[REDACTED]", "kept": "x"})),
        ),
        (
            &code,
            vec!["code: mask(2)", code_check, "run(set_code)"],
            Ok(json!({"code": "****zz"})),
        ),
        (
            &code,
            vec!["code: mask(2)", code_check, "run(set_code_digit)"],
            Err((&masked_code, code_check)),
        ),
        // The same in one rule that hides and checks.
        (
            &code,
            vec!["code: mask(2) | regex(\"^[*]+[a-z]{2}$\")", "run(set_code)"],
            Ok(json!({"code": "****zz"})),
        ),
        (
            &code,
            vec![
                "code: mask(2) | regex(\"^[*]+[a-z]{2}$\")",
                "run(set_code_digit)",
            ],
            Err((&masked_code, code_check)),
        ),
        // A new value is checked again even if the rule hides it the same.
        (
            &fields,
            vec!["priority: enum(low, high) | redact", "kept: run(urgent)"],
            Err((&urgent, check)),
        ),
        (
            &fields,
            vec!["priority: enum(low, high) | redact", "kept: run(set_kept)"],
            Ok(json!({"priority": "[REDACTED]", "kept": "token-of"})),
        ),
    ] {
        for place in PLACES {
            if !place.can_hold(&rules) {
                continue;
            }
            let expected = match &expected {
                Ok(fields) => Ok(fields.clone()),
                Err((fields, rule)) => {
                    let in_place = Box::pin(leaves(place, &[*rule], &[*fields])).await;
                    Err(in_place.expect_err("the check denies in place"))
                },
            };
            let left = Box::pin(leaves(place, &rules, &[before])).await;
            assert_eq!(left, expected, "{place:?} {rules:?}");
        }
    }
    // As for a hidden value, PPE cannot tell which item a check was for.
    for place in [Place::Steps, Place::ResultSteps] {
        let left = Box::pin(run(place, &[items_check, "run(add_item)"], &items)).await;
        let reason = left.expect_err("the list changed");
        assert!(reason.contains("a rule had handled"), "{place:?} {reason}");
    }
}

/// A part of a condition can settle it when another part has no answer: `kept` is
/// text, and not a Boolean.
#[tokio::test]
async fn a_condition_counts_the_same_after_a_plugin() {
    let fields = json!({"id": "111-22-3333", "kept": "x"});
    let missing = "exists(args.none)";
    for (condition, hides) in [
        (format!("{missing} & args.kept"), Some(false)),
        (format!("args.kept & {missing}"), Some(false)),
        (format!("!(args.kept | !{missing})"), Some(false)),
        (format!("args.kept | !{missing}"), Some(true)),
        (format!("args.kept & !{missing}"), None),
        ("args.kept".to_owned(), None),
    ] {
        let expected = hides.map(|hides| {
            json!({"id": if hides { "[REDACTED]" } else { "111-22-3333" }, "kept": "token-of"})
        });
        let rule = format!("id: \"redact({condition})\"");
        for place in [Place::Args, Place::Steps] {
            let rules = [rule.as_str(), "kept: run(set_kept)"];
            let left = Box::pin(run(place, &rules, &fields)).await;
            assert_eq!(left.ok(), expected, "{place:?} {condition}");
        }
        let rules = [format!("id: \"redact({condition}) | run(set_kept)\"")];
        let left = Box::pin(run(Place::Args, &[rules[0].as_str()], &fields)).await;
        assert_eq!(left.ok(), expected, "{condition}");
    }
}

/// `**` also names the whole value, and the arguments of a call are an object.
#[tokio::test]
async fn a_redacted_whole_is_not_taken_for_a_removed_field() {
    let rules = ["'**': redact | run(note)"];
    let fields = json!({"id": "111-22-3333"});
    let left = Box::pin(run(Place::Result, &rules, &fields)).await;
    assert_eq!(left, Ok(json!("[REDACTED]")));
    let left = Box::pin(run(Place::Args, &rules, &fields)).await;
    assert!(left.is_err(), "{left:?}");
}

/// A rule can leave a value as it was, and still have hidden it.
#[tokio::test]
async fn what_a_plugin_writes_over_an_omitted_empty_value_is_hidden() {
    for rule in [
        "'**': redact | omit",
        "'**': redact(exists(args.none)) | omit",
        "'**': omit | redact",
    ] {
        for before in [json!(null), json!(""), json!({}), json!([])] {
            for (edit, after) in [
                ("run(set_text)", json!("[REDACTED]")),
                ("run(set_fields)", json!({})),
                ("run(set_items)", json!([])),
                ("run(set_number)", json!("[REDACTED]")),
                ("run(set_flag)", json!("[REDACTED]")),
                // The value stays as it was.
                ("run(trim)", before.clone()),
            ] {
                let left = Box::pin(run(Place::ResultSteps, &[rule, edit], &before)).await;
                assert_eq!(left, Ok(after), "{rule} {before} {edit}");
            }
        }
        let left = Box::pin(run(Place::Steps, &[rule, "run(set_fields)"], &json!({}))).await;
        assert_eq!(left, Ok(json!({})), "{rule}");
        // The rule omits all fields, so also one that is new.
        let fields = json!({"id": "111-22-3333"});
        let left = Box::pin(run(Place::Steps, &[rule, "run(set_fields)"], &fields)).await;
        assert_eq!(left, Ok(json!({})), "{rule}");
    }
}

/// After a plugin edit, PPE cannot tell which of two equal calls a rule means.
#[tokio::test]
async fn a_rule_after_a_plugin_needs_to_find_its_call() {
    let parts = [json!({"id": "a"}), json!({"id": "a"})];
    for place in [Place::Steps, Place::ResultSteps] {
        for rule in ["id: enum(a)", "id: redact"] {
            let left = Box::pin(run_on(place, &["run(note)", rule], &parts)).await;
            assert!(left.is_err(), "{place:?} {rule} {left:?}");
            let left = Box::pin(run_on(place, &[rule], &parts)).await;
            assert!(left.is_ok(), "{place:?} {rule} {left:?}");
        }
        // A check before the plugin has to find the call too, since it holds for
        // the value that leaves.
        let left = Box::pin(run_on(place, &["id: enum(a)", "run(trim)"], &parts)).await;
        assert!(left.is_err(), "{place:?} {left:?}");
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Where the rules stand.
#[derive(Clone, Copy, Debug)]
enum Place {
    Args,
    Result,
    /// In a `do:` before the call.
    Steps,
    /// In a `do:` after the call.
    ResultSteps,
}

const PLACES: [Place; 4] = [Place::Args, Place::Result, Place::Steps, Place::ResultSteps];

impl Place {
    /// Whether `rules` can stand here. A block names a field once, and has no
    /// steps.
    fn can_hold(self, rules: &[&str]) -> bool {
        let fields: Vec<_> = rules.iter().map(|rule| rule.split_once(": ")).collect();
        let is_new = |n: usize| {
            fields[n].is_some_and(|(field, _)| {
                fields[..n]
                    .iter()
                    .flatten()
                    .all(|(other, _)| *other != field)
            })
        };
        matches!(self, Self::Steps | Self::ResultSteps) || (0..fields.len()).all(is_new)
    }
}

/// The plugins by name, with what each does to the fields of the message.
const PLUGINS: [(&str, fn(&mut Value)); 24] = [
    ("add_item", |fields| {
        let items = fields["items"].as_array_mut().expect("a list");
        items.push(json!({"priority": "low"}));
    }),
    ("urgent", |fields| each_priority(fields, "urgent")),
    ("low", |fields| each_priority(fields, "low")),
    ("set_code", |fields| fields["code"] = json!("zzzzzz")),
    ("set_code_digit", |fields| fields["code"] = json!("zzzzz1")),
    ("set_kept", |fields| fields["kept"] = json!("token-of")),
    ("set_text", |fields| *fields = json!("111-22-3333")),
    ("set_number", |fields| *fields = json!(5)),
    ("set_flag", |fields| *fields = json!(false)),
    ("set_items", |fields| *fields = json!(["111-22-3333"])),
    ("set_fields", |fields| {
        *fields = json!({"ssn": "111-22-3333", "more": ["a"]});
    }),
    // From the second call on.
    ("cut_later", |fields| {
        if fields.get("called").is_some() {
            fields["users"][0]["id"] = json!("cut");
        }
        fields["called"] = json!(true);
    }),
    // From the second call on.
    ("grow_later", |fields| {
        if fields.get("called").is_some() {
            let first = fields["m"][0].as_array_mut().expect("a list");
            first.insert(0, json!({"id": "bad"}));
        }
        fields["called"] = json!(true);
    }),
    ("set_id", |fields| fields["id"] = json!("set")),
    ("null_id", |fields| fields["id"] = Value::Null),
    ("drop_ssn", |fields| {
        fields["user"]
            .as_object_mut()
            .expect("an object")
            .remove("ssn");
    }),
    ("add_first", |fields| {
        let users = fields["users"].as_array_mut().expect("a list");
        users.insert(0, json!({"id": "777"}));
    }),
    ("note", |fields| {
        each_text(fields, &|text| json!(format!("{text}!")));
    }),
    ("count", |fields| {
        each_text(fields, &|text| json!(text.len()));
    }),
    ("trim", |fields| {
        each_text(fields, &|text| json!(text.trim()));
    }),
    ("token", |fields| each_text(fields, &|_| json!("token-of"))),
    ("drop_id", |fields| {
        fields.as_object_mut().expect("an object").remove("id");
    }),
    ("drop_ids", |fields| {
        for user in fields["users"].as_array_mut().expect("a list") {
            user.as_object_mut().expect("an object").remove("id");
        }
    }),
    ("copy", |fields| {
        fields["copy"] = fields["users"][0]["id"].clone();
    }),
];

fn each_priority(value: &mut Value, priority: &str) {
    match value {
        Value::Object(fields) => {
            for (name, field) in fields {
                match name.as_str() {
                    "priority" => *field = json!(priority),
                    _ => each_priority(field, priority),
                }
            }
        },
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| each_priority(item, priority)),
        _ => {},
    }
}

fn each_text(value: &mut Value, edit: &dyn Fn(&str) -> Value) {
    match value {
        Value::Object(fields) => fields.values_mut().for_each(|field| each_text(field, edit)),
        Value::Array(items) => items.iter_mut().for_each(|item| each_text(item, edit)),
        Value::String(text) => *value = edit(text),
        _ => {},
    }
}

/// The fields of the message that leaves, or why it was denied.
async fn run(place: Place, rules: &[&str], fields: &Value) -> Result<Value, String> {
    run_on(place, rules, std::slice::from_ref(fields)).await
}

/// The same for a message with several calls or results, which share their ID.
/// Rules and plugins work on the first.
async fn run_on(place: Place, rules: &[&str], parts: &[Value]) -> Result<Value, String> {
    let parts: Vec<&Value> = parts.iter().collect();
    let left = Box::pin(leaves(place, rules, &parts)).await;
    left.map_err(|(_, reason)| reason)
}

/// The same, with the code of a denial before its reason.
async fn leaves(place: Place, rules: &[&str], parts: &[&Value]) -> Result<Value, (String, String)> {
    let hook = match place {
        Place::Args | Place::Steps => "cmf.tool_pre_invoke",
        Place::Result | Place::ResultSteps => "cmf.tool_post_invoke",
    };
    let engine = Arc::new(PolicyEngine::default());
    let mut plugins = String::new();
    let named = rules.join(" ");
    for (name, edit) in PLUGINS {
        if !named.contains(&format!("run({name})")) {
            continue;
        }
        engine.register_factory(name, Box::new(EditFactory { hook, edit }));
        plugins += &format!("  - {{name: {name}, kind: {name}, hooks: [{hook}]}}\n");
    }
    register_apl(
        &engine,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: Arc::new(MemorySessionStore::new()),
            pdps: Vec::new(),
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: None,
        },
    );
    let policy = match place {
        Place::Args => format!("    args:\n      {}\n", rules.join("\n      ")),
        Place::Result => {
            format!("    result:\n      {}\n", rules.join("\n      ")).replace("args.", "result.")
        },
        Place::Steps | Place::ResultSteps => {
            let (side, phase) = match place {
                Place::ResultSteps => ("result", "post_invocation"),
                _ => ("args", "pre_invocation"),
            };
            let steps: Vec<String> = rules
                .iter()
                .map(|rule| match rule.split_once(": ") {
                    Some((field, stages)) => format!(
                        "'{side}.{} | {}'",
                        field.trim_matches('\''),
                        stages.trim_matches('"')
                    ),
                    None => format!("'{rule}'"),
                })
                .collect();
            format!(
                "    authorization:\n      {phase}:\n        - when: \"!exists(args.none)\"\n          do: [{}]\n",
                steps.join(", ")
            )
        },
    };
    engine
        .load_config_yaml(&format!(
            "engine_settings:\n  dispatch: policy\nplugins:\n{plugins}routes:\n  - tool: t\n{policy}"
        ))
        .unwrap_or_else(|error| panic!("{policy}: {error}"));
    engine.initialize().await.expect("initialize");

    let mut message = Message::text(Role::User, "");
    let part = |fields: &Value| match place {
        Place::Args | Place::Steps => ContentPart::ToolCall {
            content: ToolCall {
                tool_call_id: "1".to_owned(),
                name: "t".to_owned(),
                arguments: serde_json::from_value(fields.clone()).expect("an object"),
                namespace: None,
            },
        },
        Place::Result | Place::ResultSteps => ContentPart::ToolResult {
            content: ToolResult {
                tool_call_id: "1".to_owned(),
                tool_name: "t".to_owned(),
                content: fields.clone(),
                is_error: false,
            },
        },
    };
    message.content = parts.iter().copied().map(part).collect();
    let extensions = Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("tool".to_owned()),
            entity_name: Some("t".to_owned()),
            ..Default::default()
        })),
        ..Default::default()
    };
    let (result, _) = engine
        .invoke_named::<CmfHook>(hook, MessagePayload { message }, extensions, None)
        .await;
    if !result.continue_processing {
        let violation = result.violation.expect("a violation");
        return Err((violation.code, violation.reason));
    }
    let payload = result.modified_payload.expect("the final payload");
    let payload = payload
        .as_any()
        .downcast_ref::<MessagePayload>()
        .expect("a message");
    Ok(fields_of(&payload.message.content[0]))
}

fn fields_of(part: &ContentPart) -> Value {
    match part {
        ContentPart::ToolCall { content } => json!(content.arguments),
        ContentPart::ToolResult { content } => content.content.clone(),
        other => panic!("{other:?}"),
    }
}

struct EditPlugin {
    config: PluginConfig,
    edit: fn(&mut Value),
}

#[async_trait]
impl Plugin for EditPlugin {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

impl HookHandler<CmfHook> for EditPlugin {
    async fn handle(
        &self,
        payload: &MessagePayload,
        _extensions: &Extensions,
        _context: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let mut payload = payload.clone();
        let part = &mut payload.message.content[0];
        let mut fields = fields_of(part);
        (self.edit)(&mut fields);
        match part {
            ContentPart::ToolCall { content } => {
                content.arguments =
                    serde_json::from_value::<HashMap<_, _>>(fields).expect("an object");
            },
            ContentPart::ToolResult { content } => content.content = fields,
            other => panic!("{other:?}"),
        }
        PluginResult::modify_payload(payload)
    }
}

struct EditFactory {
    hook: &'static str,
    edit: fn(&mut Value),
}

impl PluginFactory for EditFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(EditPlugin {
            config: config.clone(),
            edit: self.edit,
        });
        let handler = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![(self.hook, handler)],
        })
    }
}
