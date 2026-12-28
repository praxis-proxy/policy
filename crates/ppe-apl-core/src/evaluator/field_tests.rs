// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Random field rules over random messages, compared with the documented
//! meaning of their stages.
//!
//! The expected message is worked out here from the rules alone. A value that
//! a stage hid is also searched for in everything that leaves.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use serde_json::{Value, json};

use super::{Decision, FieldOutcome, evaluate_pipeline};
use crate::attributes::AttributeBag;
use crate::pipeline::{FieldRule, Pipeline, ScanKind, Stage, TaintScope, TypeCheck};
use crate::route::{RoutePayload, evaluate_route};
use crate::rules::{CompiledRoute, Effect};
use crate::step::{
    AddedPart, DelegationInvoker, DispatchPhase, FieldAfterPlugins, FieldLocation, FieldParent,
    NoopDelegationInvoker, NoopElicitationInvoker, PdpCall, PdpDecision, PdpDialect, PdpError,
    PdpResolver, PluginError, PluginInvocation, PluginInvoker, PluginOutcome,
};

/// What a stage does, as the documentation puts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Does {
    Mask(usize),
    Redact,
    /// `redact` with a condition that holds, does not, or has no answer.
    RedactIf(Option<bool>),
    Omit,
    Hash,
    RedactPii,
    Taint,
    WantsText,
    AsksPlugin(Reply),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    Allows,
    Edits,
    Denies,
    Fails,
}

/// Where a rule stands in the policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// Under `args:` or `result:`.
    Field,
    /// In a `do:` before or after the call.
    Before,
    After,
}

#[derive(Clone, Debug)]
struct RuleCase {
    place: Place,
    of_result: bool,
    path: &'static str,
    does: Vec<Does>,
}

const PATHS: [&str; 11] = [
    "**", "a", "b", "a.in", "b.in", "B.IN", "a.0", "b.0.in", "**.in", "**.0", "missing",
];

fn does() -> impl Strategy<Value = Does> {
    prop_oneof![
        3 => (0..4_usize).prop_map(Does::Mask),
        3 => Just(Does::Redact),
        2 => proptest::sample::select(vec![Some(true), Some(true), Some(false), None])
            .prop_map(Does::RedactIf),
        2 => Just(Does::Omit),
        2 => Just(Does::Hash),
        2 => Just(Does::RedactPii),
        2 => Just(Does::Taint),
        1 => Just(Does::WantsText),
        3 => proptest::sample::select(vec![
            Reply::Allows, Reply::Allows, Reply::Edits, Reply::Edits, Reply::Denies, Reply::Fails,
        ])
        .prop_map(Does::AsksPlugin),
    ]
}

fn rules() -> impl Strategy<Value = Vec<RuleCase>> {
    let rule = (
        proptest::sample::select(vec![Place::Field, Place::Before, Place::After]),
        any::<bool>(),
        proptest::sample::select(PATHS.to_vec()),
        proptest::collection::vec(does(), 1..4),
    )
        .prop_map(|(place, of_result, path, does)| RuleCase {
            place,
            of_result,
            path,
            does,
        });
    proptest::collection::vec(rule, 1..5)
}

/// A message whose every leaf is different from all others.
fn message(shapes: [u8; 2], first: &mut u32) -> Value {
    let mut leaf = |as_number: bool| {
        *first += 1;
        if as_number {
            json!(9_000_000 + *first)
        } else {
            json!(format!("sécret-{first}-🦀"))
        }
    };
    let mut field = |shape| match shape {
        0 => leaf(false),
        1 => leaf(true),
        2 => json!({"in": leaf(false), "other": leaf(false)}),
        3 => json!([{"in": leaf(false)}, {"other": leaf(false)}, {"in": leaf(true)}]),
        4 => json!([leaf(false), leaf(false)]),
        _ => json!([[leaf(false), leaf(false)], [leaf(false), leaf(false)]]),
    };
    match shapes {
        // The message is one value.
        [0, b @ (0 | 1)] => field(b),
        [a, b] => json!({"a": field(a), "b": field(b), "kept": field(0)}),
    }
}

fn condition(answer: Option<bool>) -> crate::rules::Expression {
    let source = match answer {
        Some(true) => "two > 1",
        Some(false) => "two > 5",
        None => "many > 1",
    };
    crate::parser::parse_predicate(source).expect("it parses")
}

fn stage(does: Does) -> Stage {
    match does {
        Does::Mask(keep_last) => Stage::Mask { keep_last },
        Does::Redact => Stage::Redact { condition: None },
        Does::RedactIf(answer) => Stage::Redact {
            condition: Some(condition(answer)),
        },
        Does::Omit => Stage::Omit,
        Does::Hash => Stage::Hash,
        Does::RedactPii => Stage::Scan {
            kind: ScanKind::PiiRedact,
        },
        Does::Taint => Stage::Taint {
            label: "seen".to_owned(),
            scopes: vec![TaintScope::Session],
        },
        Does::WantsText => Stage::Type(TypeCheck::Str),
        Does::AsksPlugin(reply) => Stage::Plugin {
            name: format!("{reply:?}"),
        },
    }
}

fn compile(rules: &[RuleCase]) -> CompiledRoute {
    let mut route = CompiledRoute::new("route");
    for rule in rules {
        let stages: Vec<Stage> = rule.does.iter().copied().map(stage).collect();
        let side = if rule.of_result { "result" } else { "args" };
        let op = || Effect::FieldOp {
            path: format!("{side}.{}", rule.path),
            stages: stages.clone(),
        };
        match rule.place {
            Place::Before => route.pre_invocation.push(op()),
            Place::After => route.post_invocation.push(op()),
            Place::Field => {
                let fields = if rule.of_result {
                    &mut route.result
                } else {
                    &mut route.args
                };
                fields.push(FieldRule {
                    field: rule.path.to_owned(),
                    pipeline: Pipeline {
                        stages: stages.clone(),
                    },
                    source: "rule".to_owned(),
                });
            },
        }
    }
    route
}

/// Answers as the plugin's name says, and keeps what it was shown and told.
#[derive(Default)]
struct Plugins {
    shown: Mutex<Vec<Value>>,
    writes: Mutex<Vec<(DispatchPhase, Vec<String>, Option<Value>)>>,
}

#[async_trait]
impl PluginInvoker for Plugins {
    async fn invoke(
        &self,
        name: &str,
        _bag: &AttributeBag,
        invocation: PluginInvocation<'_>,
    ) -> Result<PluginOutcome, PluginError> {
        if let PluginInvocation::Field { value, .. } = invocation {
            self.shown.lock().expect("not poisoned").push(value.clone());
        }
        match name {
            "Allows" => Ok(PluginOutcome::allow()),
            "Edits" => Ok(PluginOutcome {
                modified_value: Some(json!("edited")),
                ..PluginOutcome::allow()
            }),
            "Denies" => Ok(PluginOutcome {
                decision: Decision::Deny {
                    reason: None,
                    rule_source: String::new(),
                },
                ..PluginOutcome::allow()
            }),
            _ => Err(PluginError::Dispatch(String::new())),
        }
    }

    async fn record_field_write(
        &self,
        path: &[String],
        phase: DispatchPhase,
        value: Option<&Value>,
        _parents: &[FieldParent],
    ) {
        self.writes
            .lock()
            .expect("not poisoned")
            .push((phase, path.to_vec(), value.cloned()));
    }

    async fn take_plugin_edits(
        &self,
        _phase: DispatchPhase,
        _added: AddedPart,
    ) -> Result<Option<Value>, Decision> {
        Ok(None)
    }

    async fn field_after_plugins(
        &self,
        _phase: DispatchPhase,
        _location: FieldLocation<'_>,
    ) -> FieldAfterPlugins {
        FieldAfterPlugins::Unknown
    }
}

/// No rule here asks for a policy decision.
struct NoPolicies;

#[async_trait]
impl PdpResolver for NoPolicies {
    fn dialect(&self) -> PdpDialect {
        PdpDialect::Cedar
    }

    async fn evaluate(
        &self,
        _call: &PdpCall,
        _bag: &AttributeBag,
    ) -> Result<PdpDecision, PdpError> {
        unreachable!("no rule asks")
    }
}

/// The places in `value` that a path names. Only a rule that redacts reads
/// names in any case and `**` as any depth.
fn places(value: &Value, path: &[&str], redacts: bool) -> BTreeSet<Vec<String>> {
    let Some((name, rest)) = path.split_first() else {
        return BTreeSet::from([Vec::new()]);
    };
    let children: Vec<(String, &Value)> = match value {
        Value::Object(fields) => fields.iter().map(|(k, v)| (k.clone(), v)).collect(),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(i, v)| (i.to_string(), v))
            .collect(),
        _ => Vec::new(),
    };
    let any_depth = redacts && *name == "**";
    let mut found = if any_depth {
        places(value, rest, redacts)
    } else {
        BTreeSet::new()
    };
    let is_index = name.parse::<usize>().is_ok();
    for (key, child) in children {
        let next = if any_depth || (value.is_array() && !is_index) {
            path
        } else if key == *name || (redacts && key.eq_ignore_ascii_case(name)) {
            rest
        } else {
            continue;
        };
        found.extend(places(child, next, redacts).into_iter().map(|mut below| {
            below.insert(0, key.clone());
            below
        }));
    }
    found
}

fn at<'a>(root: &'a mut Value, path: &[String]) -> Option<&'a mut Value> {
    path.iter().try_fold(root, |value, name| match value {
        Value::Array(items) => items.get_mut(name.parse::<usize>().ok()?),
        _ => value.get_mut(name),
    })
}

fn put(root: &mut Value, path: &[String], value: Option<Value>) {
    let Some((last, above)) = path.split_last() else {
        *root = value.expect("a whole message is not removed");
        return;
    };
    match (at(root, above), value) {
        (Some(Value::Array(items)), Some(value)) => {
            items[last.parse::<usize>().expect("an index")] = value;
        },
        (Some(Value::Array(items)), None) => {
            items.remove(last.parse().expect("an index"));
        },
        (Some(parent), Some(value)) => parent[last.as_str()] = value,
        (Some(parent), None) => {
            parent.as_object_mut().expect("an object").remove(last);
        },
        (None, _) => unreachable!("{path:?} is not in {root}"),
    }
}

/// Whether a stage changes what it finds. A condition without an answer denies.
fn hides(does: &Does) -> bool {
    !matches!(
        does,
        Does::RedactIf(Some(false)) | Does::Taint | Does::WantsText | Does::AsksPlugin(_)
    )
}

/// Whether a value that a later plugin writes must pass the checks of the rule
/// again, so that the rule keeps where it found its values: it checks after its
/// last plugin, or has no plugin, and does not omit.
fn checks_again(does: &[Does]) -> bool {
    !does.contains(&Does::Omit)
        && does
            .iter()
            .rev()
            .take_while(|does| !matches!(does, Does::AsksPlugin(_)))
            .any(|does| *does == Does::WantsText)
}

fn redacts(does: &[Does]) -> bool {
    does.iter()
        .any(|does| matches!(does, Does::Redact | Does::RedactIf(_)))
}

/// Every text and number in a value.
fn leaves(value: &Value) -> Vec<String> {
    match value {
        Value::Object(fields) => fields.values().flat_map(leaves).collect(),
        Value::Array(items) => items.iter().flat_map(leaves).collect(),
        Value::String(text) => vec![text.clone()],
        other => vec![other.to_string()],
    }
}

/// What the rules should make of a message.
struct Expected<'a> {
    digest: &'a dyn Fn(&Value) -> Value,
    shown: Vec<Value>,
    /// What stood in a field when a stage hid it.
    hidden: BTreeSet<String>,
    /// Where rules hid or checked a value in the result (`true`) or the
    /// arguments, and how they hid it.
    places: Vec<(bool, Vec<String>, Vec<Does>)>,
}

impl Expected<'_> {
    /// Apply one rule. `Err` if it denies.
    fn apply(&mut self, rule: &RuleCase, message: &mut Value) -> Result<(), ()> {
        let path: Vec<&str> = rule.path.split('.').collect();
        let named = places(message, &path, redacts(&rule.does));
        let is_one_value = !message.is_object() && !message.is_array();
        if is_one_value && named.contains(&Vec::new()) && rule.does.contains(&Does::Omit) {
            return Err(());
        }
        let hides: Vec<Does> = rule.does.iter().copied().filter(hides).collect();
        let checks = checks_again(&rule.does);
        let mut found = Vec::new();
        let mut omitted = Vec::new();
        for place in named {
            let Some(value) = at(message, &place).cloned() else {
                continue;
            };
            if !hides.is_empty() || checks {
                found.push((rule.of_result, place.clone(), hides.clone()));
            }
            let before = self.hidden_at(rule.of_result, &place);
            match self.stages(&rule.does, before.as_deref(), value)? {
                Some(value) => put(message, &place, Some(value)),
                None => match place.split_last() {
                    // Its members are named too, and each is dropped.
                    None => {},
                    Some((_, above))
                        if at(message, above).is_some_and(|parent| parent.is_array()) =>
                    {
                        omitted.push(place);
                    },
                    Some(_) => put(message, &place, None),
                },
            }
        }
        // From the last item to the first, so that no index moves.
        self.places.extend(found);
        for place in omitted.iter().rev() {
            put(message, place, None);
            self.close_gap(rule.of_result, place);
        }
        Ok(())
    }

    /// How the rules so far hid the value at `place`, or `None` if they hid or
    /// checked one below it, which a plugin cannot replace by a text.
    fn hidden_at(&self, of_result: bool, place: &[String]) -> Option<Vec<Does>> {
        let mut here = Vec::new();
        for (side, hidden, does) in &self.places {
            if *side == of_result && hidden.starts_with(place) {
                if hidden.len() > place.len() {
                    return None;
                }
                here.extend(does);
            }
        }
        Some(here)
    }

    /// Follow the items that move up when the one at `place` is omitted. The
    /// place itself now stands for its list, which has lost an item.
    fn close_gap(&mut self, of_result: bool, place: &[String]) {
        let (last, list) = place.split_last().expect("an item");
        let gap: usize = last.parse().expect("an index");
        for (side, hidden, _) in &mut self.places {
            if *side != of_result || !hidden.starts_with(list) || hidden.len() == list.len() {
                continue;
            }
            let item = &mut hidden[list.len()];
            match item.parse::<usize>().map(|index| index.cmp(&gap)) {
                Ok(Ordering::Greater) => {
                    let index: usize = item.parse().expect("an index");
                    *item = (index - 1).to_string();
                },
                Ok(Ordering::Equal) => {
                    hidden.truncate(list.len());
                    hidden.push("omitted".to_owned());
                },
                _ => {},
            }
        }
    }

    /// The value that the stages leave, or `None` if they drop the field.
    fn stages(
        &mut self,
        does: &[Does],
        before: Option<&[Does]>,
        mut value: Value,
    ) -> Result<Option<Value>, ()> {
        for (number, stage) in does.iter().enumerate() {
            let hides = match stage {
                Does::Mask(keep) => {
                    let text = value.as_str().ok_or(())?;
                    let length = text.chars().count();
                    let shown: String = text.chars().skip(length.saturating_sub(*keep)).collect();
                    let stars = "*".repeat(length - shown.chars().count());
                    (length > *keep).then(|| Some(json!(format!("{stars}{shown}"))))
                },
                Does::Redact | Does::RedactPii | Does::RedactIf(Some(true)) => {
                    Some(Some(json!("[REDACTED]")))
                },
                Does::RedactIf(None) => return Err(()),
                Does::Omit => Some(None),
                Does::Hash => Some(Some((self.digest)(&value))),
                Does::WantsText if !value.is_string() => return Err(()),
                Does::RedactIf(Some(false)) | Does::Taint | Does::WantsText => None,
                Does::AsksPlugin(reply) => {
                    self.shown.push(value.clone());
                    match reply {
                        Reply::Allows => {},
                        // Hidden once more, by the stages that hide.
                        Reply::Edits => {
                            let earlier: Vec<Does> = [before.ok_or(())?, &does[..number]]
                                .concat()
                                .iter()
                                .copied()
                                .filter(hides)
                                .collect();
                            let edited = self.stages(&earlier, Some(&[]), json!("edited"))?;
                            value = edited.expect("no plugin runs after an omit");
                        },
                        Reply::Denies | Reply::Fails => return Err(()),
                    }
                    None
                },
            };
            if let Some(left) = hides {
                self.hidden.extend(leaves(&value));
                match left {
                    Some(left) => value = left,
                    None => return Ok(None),
                }
            }
        }
        Ok(Some(value))
    }
}

#[test]
fn a_hidden_value_does_not_leave() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("the runtime starts");
    let reached = RefCell::new(BTreeMap::<&str, u32>::new());
    let count = |outcome| *reached.borrow_mut().entry(outcome).or_default() += 1;
    let mut bag = AttributeBag::new();
    bag.set("two", 2_i64);
    bag.set("many", "many");
    // What a digest looks like is not checked here, only where one stands.
    let digest = |value: &Value| {
        let pipeline = Pipeline {
            stages: vec![Stage::Hash],
        };
        let plugins: Arc<dyn PluginInvoker> = Arc::new(Plugins::default());
        let hashed = runtime.block_on(evaluate_pipeline(
            &pipeline,
            value,
            &AttributeBag::new(),
            &plugins,
            "field",
            DispatchPhase::Pre,
        ));
        match hashed.outcome {
            FieldOutcome::Replace(digest) => digest,
            other => unreachable!("{other:?}"),
        }
    };
    TestRunner::new(Config {
        cases: 8192,
        source_file: Some(file!()),
        ..Config::default()
    })
    .run(
        &(rules(), [0..6_u8, 0..6_u8], [0..6_u8, 0..6_u8]),
        |(rules, of_args, of_result)| {
            let mut leaf = 0;
            let args = message(of_args, &mut leaf);
            let result = message(of_result, &mut leaf);
            let plugins = Arc::new(Plugins::default());
            let mut payload = RoutePayload::with_result(args.clone(), result.clone());
            let seen = runtime.block_on(evaluate_route(
                &compile(&rules),
                &mut bag.clone(),
                &mut payload,
                &(Arc::new(NoPolicies) as Arc<dyn PdpResolver>),
                &(Arc::clone(&plugins) as Arc<dyn PluginInvoker>),
                &(Arc::new(NoopDelegationInvoker) as Arc<dyn DelegationInvoker>),
                &(Arc::new(NoopElicitationInvoker) as _),
            ));

            let mut expected = Expected {
                digest: &digest,
                shown: Vec::new(),
                hidden: BTreeSet::new(),
                places: Vec::new(),
            };
            let (mut args_left, mut result_left) = (args.clone(), result.clone());
            let in_order = [
                (Place::Field, false),
                (Place::Before, false),
                (Place::Field, true),
                (Place::After, true),
            ];
            let denies = in_order
                .iter()
                .flat_map(|turn| {
                    rules
                        .iter()
                        .filter(|rule| (rule.place, rule.of_result) == *turn)
                })
                .try_for_each(|rule| {
                    let message = if rule.of_result {
                        &mut result_left
                    } else {
                        &mut args_left
                    };
                    expected.apply(rule, message)
                })
                .is_err();

            prop_assert_eq!(
                &*plugins.shown.lock().expect("not poisoned"),
                &expected.shown
            );
            if denies {
                count("denied");
                prop_assert!(
                    matches!(seen.decision, Decision::Deny { .. }),
                    "{:?}",
                    seen.decision
                );
                return Ok(());
            }
            prop_assert_eq!(&seen.decision, &Decision::Allow);
            prop_assert_eq!(&payload.args, &args_left);
            prop_assert_eq!(payload.result.as_ref(), Some(&result_left));
            prop_assert_eq!(seen.args_modified || args_left == args, true);
            prop_assert_eq!(seen.result_modified || result_left == result, true);
            let left: BTreeSet<String> = [&payload.args, &result_left]
                .into_iter()
                .flat_map(leaves)
                .collect();
            for hidden in &expected.hidden {
                // Hiding a value twice, or one that a plugin wrote, may leave
                // the same text again.
                let of_message = hidden.starts_with("sécret-") || hidden.starts_with("9000");
                prop_assert!(!of_message || !left.contains(hidden), "{hidden} left");
            }

            // A plugin that runs later sees the message that these writes make.
            let (mut args_told, mut result_told) = (args.clone(), result.clone());
            for (phase, path, value) in plugins.writes.lock().expect("not poisoned").drain(..) {
                let told = match phase {
                    DispatchPhase::Pre => &mut args_told,
                    DispatchPhase::Post => &mut result_told,
                };
                put(told, &path, value);
            }
            prop_assert_eq!(&args_told, &payload.args);
            prop_assert_eq!(&result_told, &result_left);

            count(if expected.hidden.is_empty() {
                "nothing hidden"
            } else {
                "hidden"
            });
            Ok(())
        },
    )
    .expect("the stages do as documented");

    let reached = reached.into_inner();
    for outcome in ["denied", "nothing hidden", "hidden"] {
        assert!(
            reached.get(outcome).copied().unwrap_or_default() > 500,
            "too few cases reach `{outcome}`: {reached:?}"
        );
    }
}
