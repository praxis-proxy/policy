// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Random policies, compared with the documented meaning of their steps.
//!
//! The expectation is worked out here from the policy alone, so that a change
//! to how the evaluator combines steps cannot change it too.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};

use super::Decision;
use crate::attributes::AttributeBag;
use crate::constraint::{RestrictSpec, StringSetSpec};
use crate::pipeline::{Stage, TaintScope};
use crate::route::{RoutePayload, StructuredInput, evaluate_route};
use crate::rules::{CompiledRoute, Effect, Expression};
use crate::step::{
    AddedPart, DelegateStep, DelegationError, DelegationInvoker, DelegationOutcome, DispatchPhase,
    ElicitKind, ElicitStep, ElicitationDispatch, ElicitationError, ElicitationInvoker,
    ElicitationOutcome, ElicitationStatus, ElicitationValidation, FetchStep, FieldAfterPlugins,
    FieldLocation, MetadataFetchError, MetadataFetchOutcome, PdpCall, PdpDecision, PdpDialect,
    PdpError, PdpResolver, PluginError, PluginInvocation, PluginInvoker, PluginOutcome,
};

/// What a call out of the evaluator does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    Yes,
    No,
    Fails,
    /// Nothing is registered that could answer.
    IsMissing,
    Panics,
    NeverEnds,
}

/// What becomes of a request for approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Approval {
    Granted,
    Refused,
    Waits,
    Expires,
    /// The answer does not prove to be the approver's.
    IsForged,
    /// The channel does not know the request.
    IsUnknown,
    CannotBeSent,
    CannotBeChecked,
    CannotBeProved,
}

/// One step of a policy. Its name is unique, and the calls it makes show it.
#[derive(Clone, Debug)]
enum Step {
    Allow,
    Taint,
    /// Whether the policy gives the reason as a code.
    Deny(String, bool),
    /// Whether the field can be redacted.
    Field(String, bool),
    /// Whether the models that it excludes are known.
    Restrict(String, bool),
    Fetch(String, Reply),
    Plugin(String, Reply),
    Delegate(String, Reply, OnError),
    Approve(String, Approval, OnError),
    When(String, Option<bool>, Vec<Step>),
    WhenPdp(String, Reply, Vec<Step>),
    Pdp {
        name: String,
        reply: Reply,
        on_allow: Vec<Step>,
        on_deny: Vec<Step>,
    },
    Sequential(Vec<Step>),
    Parallel(Vec<Step>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OnError {
    Deny,
    Continue,
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let on_error = || proptest::sample::select(&[OnError::Deny, OnError::Continue][..]);
    let reply = || {
        prop_oneof![
            16 => Just(Reply::Yes),
            2 => Just(Reply::No),
            1 => Just(Reply::Fails),
            1 => Just(Reply::IsMissing),
            1 => Just(Reply::Panics),
            1 => Just(Reply::NeverEnds),
        ]
    };
    let approval = prop_oneof![
        8 => Just(Approval::Granted),
        4 => Just(Approval::Waits),
        1 => Just(Approval::Refused),
        1 => Just(Approval::Expires),
        1 => Just(Approval::IsForged),
        1 => Just(Approval::IsUnknown),
        1 => Just(Approval::CannotBeSent),
        1 => Just(Approval::CannotBeChecked),
        1 => Just(Approval::CannotBeProved),
    ];
    let condition = prop_oneof![
        6 => Just(Some(true)),
        2 => Just(Some(false)),
        1 => Just(None),
    ];
    let name = String::new;
    let mostly = || proptest::bool::weighted(0.9);
    let leaf = prop_oneof![
        1 => Just(Step::Allow),
        1 => Just(Step::Taint),
        1 => any::<bool>().prop_map(move |code| Step::Deny(name(), code)),
        2 => mostly().prop_map(move |redacts| Step::Field(name(), redacts)),
        2 => mostly().prop_map(move |known| Step::Restrict(name(), known)),
        2 => reply().prop_map(move |reply| Step::Fetch(name(), reply)),
        6 => reply().prop_map(move |reply| Step::Plugin(name(), reply)),
        2 => (reply(), on_error()).prop_map(move |(r, e)| Step::Delegate(name(), r, e)),
        4 => (approval, on_error()).prop_map(move |(a, e)| Step::Approve(name(), a, e)),
    ];
    let step = leaf.prop_recursive(3, 24, 4, move |step| {
        let steps = || proptest::collection::vec(step.clone(), 0..4);
        prop_oneof![
            (condition.clone(), steps()).prop_map(move |(c, body)| Step::When(name(), c, body)),
            (reply(), steps()).prop_map(move |(r, body)| Step::WhenPdp(name(), r, body)),
            (reply(), steps(), steps()).prop_map(move |(reply, on_allow, on_deny)| Step::Pdp {
                name: name(),
                reply,
                on_allow,
                on_deny,
            }),
            steps().prop_map(Step::Sequential),
            steps().prop_map(Step::Parallel),
        ]
    });
    proptest::collection::vec(step, 0..6)
}

/// Name each step, and leave out what the evaluator never meets.
///
/// The parser refuses more than this, such as a `when` inside `sequential`.
/// The evaluator does not rely on that, so such policies stay.
fn settle(steps: &mut [Step], in_parallel: bool, count: &mut usize) {
    for step in steps {
        // The evaluator relies on the parser to refuse these in `parallel:`.
        if in_parallel && matches!(step, Step::Field(..) | Step::Fetch(..) | Step::Delegate(..)) {
            *step = Step::Allow;
        }
        *count += 1;
        let next = format!("s{count}");
        match step {
            Step::Allow | Step::Taint => {},
            Step::Deny(name, _)
            | Step::Field(name, _)
            | Step::Restrict(name, _)
            | Step::Approve(name, ..) => *name = next,
            Step::Fetch(name, reply) => {
                *name = next;
                // A source cannot refuse, and the invoker contains the rest.
                if !matches!(reply, Reply::Yes | Reply::IsMissing) {
                    *reply = Reply::Fails;
                }
            },
            Step::Plugin(name, reply) | Step::Delegate(name, reply, _) => {
                *name = next;
                // The invoker contains a plugin that panics or never ends. A
                // panic here stands for one of the invoker itself, which only
                // `parallel:` contains.
                if *reply == Reply::NeverEnds || (*reply == Reply::Panics && !in_parallel) {
                    *reply = Reply::Fails;
                }
            },
            Step::When(name, _, body) | Step::WhenPdp(name, _, body) => {
                *name = next;
                settle(body, in_parallel, count);
            },
            Step::Pdp {
                name,
                on_allow,
                on_deny,
                ..
            } => {
                *name = next;
                settle(on_allow, in_parallel, count);
                settle(on_deny, in_parallel, count);
            },
            Step::Sequential(steps) => settle(steps, in_parallel, count),
            Step::Parallel(steps) => settle(steps, true, count),
        }
    }
}

/// Answers every call out of the evaluator as the policy's steps say, and notes
/// each one.
#[derive(Default)]
struct World {
    replies: BTreeMap<String, Reply>,
    approvals: BTreeMap<String, Approval>,
    called: Mutex<Vec<String>>,
}

impl World {
    fn learn(&mut self, steps: &[Step]) {
        for step in steps {
            match step {
                Step::Allow
                | Step::Taint
                | Step::Deny(..)
                | Step::Field(..)
                | Step::Restrict(..) => {},
                Step::Fetch(name, reply)
                | Step::Plugin(name, reply)
                | Step::Delegate(name, reply, _) => {
                    self.replies.insert(name.clone(), *reply);
                },
                Step::Approve(name, approval, _) => {
                    self.approvals.insert(name.clone(), *approval);
                },
                Step::When(_, _, steps) | Step::Sequential(steps) | Step::Parallel(steps) => {
                    self.learn(steps);
                },
                Step::WhenPdp(name, reply, body) => {
                    self.replies.insert(name.clone(), *reply);
                    self.learn(body);
                },
                Step::Pdp {
                    name,
                    reply,
                    on_allow,
                    on_deny,
                } => {
                    self.replies.insert(name.clone(), *reply);
                    self.learn(on_allow);
                    self.learn(on_deny);
                },
            }
        }
    }

    fn note(&self, call: String) {
        self.called
            .lock()
            .expect("no call panics while it holds the lock")
            .push(call);
    }

    async fn reply(&self, name: &str) -> Reply {
        self.note(name.to_owned());
        match self.replies[name] {
            Reply::Panics => panic!("{name} panics"),
            Reply::NeverEnds => std::future::pending().await,
            reply => reply,
        }
    }

    fn denial(name: &str) -> Decision {
        Decision::Deny {
            reason: Some(name.to_owned()),
            rule_source: String::new(),
        }
    }
}

#[async_trait]
impl PluginInvoker for World {
    async fn invoke(
        &self,
        name: &str,
        _bag: &AttributeBag,
        _invocation: PluginInvocation<'_>,
    ) -> Result<PluginOutcome, PluginError> {
        let decision = match self.reply(name).await {
            Reply::Yes => Decision::Allow,
            Reply::No => Self::denial(name),
            Reply::IsMissing => return Err(PluginError::NotFound(String::new())),
            _ => return Err(PluginError::Dispatch(String::new())),
        };
        Ok(PluginOutcome {
            decision,
            ..PluginOutcome::allow()
        })
    }

    async fn take_plugin_edits(
        &self,
        _phase: DispatchPhase,
        _added: AddedPart,
    ) -> Result<Option<serde_json::Value>, Decision> {
        Ok(None)
    }

    async fn field_after_plugins(
        &self,
        _phase: DispatchPhase,
        _location: FieldLocation<'_>,
    ) -> FieldAfterPlugins {
        FieldAfterPlugins::Unknown
    }

    async fn fetch_metadata(
        &self,
        step: &FetchStep,
    ) -> Result<MetadataFetchOutcome, MetadataFetchError> {
        match self.reply(&step.plugin_name).await {
            Reply::Yes => Ok(MetadataFetchOutcome::default()),
            Reply::IsMissing => Err(PluginError::NotFound(String::new()).into()),
            _ => Err(PluginError::Dispatch(String::new()).into()),
        }
    }
}

#[async_trait]
impl DelegationInvoker for World {
    async fn delegate(&self, step: &DelegateStep) -> Result<DelegationOutcome, DelegationError> {
        let name = &step.plugin_name;
        let decision = match self.reply(name).await {
            Reply::Yes => Decision::Allow,
            Reply::No => Self::denial(name),
            Reply::IsMissing => return Err(DelegationError::NotFound(String::new())),
            _ => return Err(DelegationError::Dispatch(String::new())),
        };
        Ok(DelegationOutcome {
            granted_audience: Some("api".to_owned()),
            ..DelegationOutcome::deny(decision)
        })
    }
}

#[async_trait]
impl ElicitationInvoker for World {
    async fn dispatch(
        &self,
        step: &ElicitStep,
        _resolved_from: &str,
    ) -> Result<ElicitationDispatch, ElicitationError> {
        let name = &step.plugin_name;
        self.note(format!("send {name}"));
        if self.approvals[name] == Approval::CannotBeSent {
            return Err(ElicitationError::Handler(String::new()));
        }
        Ok(ElicitationDispatch {
            id: name.clone(),
            approver: None,
            intent_id: None,
            expires_at: None,
        })
    }

    async fn check(
        &self,
        step: &ElicitStep,
        _id: &str,
        _resolved_from: &str,
    ) -> Result<ElicitationStatus, ElicitationError> {
        let name = &step.plugin_name;
        self.note(format!("check {name}"));
        let outcome = match self.approvals[name] {
            Approval::Waits => return Ok(ElicitationStatus::Pending),
            Approval::Expires => return Ok(ElicitationStatus::Expired),
            Approval::CannotBeChecked => return Err(ElicitationError::Handler(String::new())),
            Approval::IsUnknown => {
                return Err(ElicitationError::Rejected {
                    code: String::new(),
                    reason: name.clone(),
                });
            },
            Approval::Refused => ElicitationOutcome::Denied,
            _ => ElicitationOutcome::Approved,
        };
        Ok(ElicitationStatus::Resolved { outcome })
    }

    async fn validate(
        &self,
        step: &ElicitStep,
        _id: &str,
        resolved_from: &str,
    ) -> Result<ElicitationValidation, ElicitationError> {
        let name = &step.plugin_name;
        self.note(format!("prove {name}"));
        if self.approvals[name] == Approval::CannotBeProved {
            return Err(ElicitationError::Handler(String::new()));
        }
        Ok(ElicitationValidation {
            valid: self.approvals[name] != Approval::IsForged,
            approver: Some(resolved_from.to_owned()),
            intent_id: None,
            reason: Some(name.clone()),
        })
    }
}

#[async_trait]
impl PdpResolver for World {
    fn dialect(&self) -> PdpDialect {
        PdpDialect::Cedar
    }

    async fn evaluate(&self, call: &PdpCall, _bag: &AttributeBag) -> Result<PdpDecision, PdpError> {
        let name = call.args.as_str().unwrap_or_default();
        let decision = match self.reply(name).await {
            Reply::Yes => Decision::Allow,
            Reply::No => Self::denial(name),
            Reply::IsMissing => return Err(PdpError::NoResolver(PdpDialect::Cedar)),
            _ => return Err(PdpError::Dispatch(name.to_owned())),
        };
        Ok(PdpDecision {
            cacheable: false,
            decision,
            diagnostics: Vec::new(),
        })
    }

    async fn evaluate_condition(
        &self,
        call: &PdpCall,
        _bag: &AttributeBag,
        _structured: &StructuredInput,
    ) -> Result<bool, PdpError> {
        match self.reply(call.args.as_str().unwrap_or_default()).await {
            Reply::Yes => Ok(true),
            Reply::No => Ok(false),
            Reply::IsMissing => Err(PdpError::NoResolver(PdpDialect::Cedar)),
            _ => Err(PdpError::Dispatch(String::new())),
        }
    }
}

/// A condition on this attribute, which is a text.
fn unanswerable(name: &str) -> Expression {
    crate::parser::parse_predicate(&format!("{name} > 1")).expect("it parses")
}

fn compile(steps: &[Step], phase: &str) -> Vec<Effect> {
    steps.iter().map(|step| effect(step, phase)).collect()
}

fn effect(step: &Step, phase: &str) -> Effect {
    let call = |name: &String| PdpCall {
        dialect: PdpDialect::Cedar,
        args: name.clone().into(),
    };
    let setting = |on_error: &OnError| match on_error {
        OnError::Deny => None,
        OnError::Continue => Some("continue".to_owned()),
    };
    match step {
        Step::Allow => Effect::Allow,
        Step::Taint => Effect::Taint {
            label: "seen".to_owned(),
            scopes: vec![TaintScope::Session],
        },
        Step::Deny(name, code) => Effect::Deny {
            reason: (!code).then(|| name.clone()),
            code: code.then(|| name.clone()),
        },
        Step::Field(name, redacts) => Effect::FieldOp {
            path: format!("{phase}.{name}"),
            stages: vec![Stage::Redact {
                condition: (!redacts).then(|| unanswerable(name)),
            }],
        },
        Step::Restrict(name, known) => Effect::Restrict {
            spec: RestrictSpec {
                deny_models: Some(if *known {
                    StringSetSpec::Literal(vec![name.clone()])
                } else {
                    StringSetSpec::Ref(format!("data.{name}"))
                }),
                ..RestrictSpec::default()
            },
        },
        Step::Fetch(name, _) => Effect::Fetch(FetchStep {
            plugin_name: name.clone(),
            source: name.clone(),
        }),
        Step::Plugin(name, _) => Effect::Plugin { name: name.clone() },
        Step::Delegate(name, _, on_error) => Effect::Delegate(DelegateStep {
            plugin_name: name.clone(),
            config_override: None,
            on_error: setting(on_error),
            source: name.clone(),
        }),
        Step::Approve(name, _, on_error) => Effect::Elicit(ElicitStep {
            kind: ElicitKind::Approval,
            plugin_name: name.clone(),
            channel: None,
            from: "alice@corp.com".to_owned(),
            purpose: None,
            scope: None,
            timeout: None,
            config_override: None,
            on_error: setting(on_error),
            source: name.clone(),
        }),
        Step::When(name, holds, body) => Effect::When {
            condition: match holds {
                Some(true) => Expression::Always,
                Some(false) => Expression::Not(Box::new(Expression::Always)),
                None => unanswerable(name),
            },
            body: compile(body, phase),
            source: name.clone(),
        },
        Step::WhenPdp(name, _, body) => Effect::WhenPdp {
            call: call(name),
            body: compile(body, phase),
            source: name.clone(),
        },
        Step::Pdp {
            name,
            on_allow,
            on_deny,
            ..
        } => Effect::Pdp {
            call: call(name),
            on_allow: compile(on_allow, phase),
            on_deny: compile(on_deny, phase),
        },
        Step::Sequential(steps) => Effect::Sequential(compile(steps, phase)),
        Step::Parallel(steps) => Effect::Parallel(compile(steps, phase)),
    }
}

/// How a policy, or a part of one, ends.
#[derive(Debug, PartialEq, Eq)]
enum End {
    GoesOn,
    Waits(String),
    /// The steps of which one is named as the reason, if the reason names any.
    Denies(Option<BTreeSet<String>>),
}

/// The calls that a policy makes.
#[derive(Default)]
struct Calls {
    certain: BTreeSet<String>,
    /// Beside a branch that denies, when these end is up to the scheduler.
    possible: BTreeSet<String>,
    /// Whether an approval was asked for. A later step asks about that one.
    approval_sent: bool,
}

fn expected(steps: &[Step], calls: &mut Calls) -> End {
    for step in steps {
        let end = expected_step(step, calls);
        if end != End::GoesOn {
            return end;
        }
    }
    End::GoesOn
}

fn expected_step(step: &Step, calls: &mut Calls) -> End {
    let denies = |name: &String| End::Denies(Some(BTreeSet::from([name.clone()])));
    if let Step::Plugin(name, _)
    | Step::Fetch(name, _)
    | Step::Delegate(name, ..)
    | Step::WhenPdp(name, ..)
    | Step::Pdp { name, .. } = step
    {
        calls.certain.insert(name.clone());
    }
    match step {
        Step::Allow
        | Step::Taint
        | Step::Field(_, true)
        | Step::Restrict(_, true)
        | Step::Fetch(_, Reply::Yes)
        | Step::Plugin(_, Reply::Yes)
        | Step::Delegate(_, Reply::Yes, _)
        | Step::When(_, Some(false), _)
        | Step::WhenPdp(_, Reply::No, _)
        | Step::Delegate(_, _, OnError::Continue) => End::GoesOn,
        Step::Approve(name, approval, on_error) => {
            expected_approval(name, *approval, *on_error, calls)
        },
        Step::Plugin(_, Reply::Panics) => End::Denies(None),
        Step::Deny(name, _)
        | Step::Field(name, _)
        | Step::Restrict(name, _)
        | Step::Fetch(name, _)
        | Step::Plugin(name, _)
        | Step::Delegate(name, ..)
        | Step::When(name, None, _) => denies(name),
        Step::When(_, Some(true), body) | Step::WhenPdp(_, Reply::Yes, body) => {
            expected(body, calls)
        },
        Step::WhenPdp(name, ..) => denies(name),
        Step::Pdp {
            reply: Reply::Yes,
            on_allow,
            ..
        } => expected(on_allow, calls),
        Step::Pdp {
            name,
            reply: Reply::No,
            on_deny,
            ..
        } => match expected(on_deny, calls) {
            End::GoesOn => denies(name),
            end => end,
        },
        Step::Pdp {
            name,
            reply: Reply::Fails,
            ..
        } => denies(name),
        Step::Pdp { .. } => End::Denies(None),
        Step::Sequential(steps) => expected(steps, calls),
        Step::Parallel(steps) => {
            let mut inside = Calls::default();
            let mut denied = false;
            let mut names = Some(BTreeSet::new());
            for step in steps {
                // Each branch has its own copy of the attributes, so it asks
                // for its own approval unless one was asked for before.
                inside.approval_sent = calls.approval_sent;
                let by = match expected_step(step, &mut inside) {
                    End::GoesOn => continue,
                    End::Denies(by) => by,
                    // A parallel step cannot suspend the request.
                    End::Waits(name) => Some(BTreeSet::from([name])),
                };
                denied = true;
                names = names.zip(by).map(|(names, by)| &names | &by);
            }
            calls.possible.append(&mut inside.possible);
            if denied {
                calls.possible.append(&mut inside.certain);
                End::Denies(names)
            } else {
                calls.certain.append(&mut inside.certain);
                End::GoesOn
            }
        },
    }
}

fn expected_approval(name: &str, approval: Approval, on_error: OnError, calls: &mut Calls) -> End {
    let denies = || End::Denies(Some(BTreeSet::from([name.to_owned()])));
    let channel_fails = || match on_error {
        OnError::Deny => denies(),
        OnError::Continue => End::GoesOn,
    };
    if !calls.approval_sent {
        calls.certain.insert(format!("send {name}"));
        if approval == Approval::CannotBeSent {
            return channel_fails();
        }
        calls.approval_sent = true;
    }
    calls.certain.insert(format!("check {name}"));
    match approval {
        Approval::Waits => return End::Waits(name.to_owned()),
        Approval::Refused | Approval::IsUnknown => return denies(),
        Approval::Expires => return End::Denies(None),
        Approval::CannotBeChecked => return channel_fails(),
        _ => {},
    }
    calls.certain.insert(format!("prove {name}"));
    match approval {
        Approval::IsForged => denies(),
        Approval::CannotBeProved => channel_fails(),
        _ => End::GoesOn,
    }
}

#[test]
fn a_policy_decides_as_its_steps_say() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("the runtime starts");
    let reached = RefCell::new(BTreeMap::<&str, u32>::new());
    let count = |outcome| *reached.borrow_mut().entry(outcome).or_default() += 1;
    TestRunner::new(Config {
        cases: 8192,
        source_file: Some(file!()),
        ..Config::default()
    })
    .run(&(steps(), steps()), |(mut before, mut after)| {
        let mut count_steps = 0;
        settle(&mut before, false, &mut count_steps);
        settle(&mut after, false, &mut count_steps);
        let mut route = CompiledRoute::new("route");
        route.pre_invocation = compile(&before, "args");
        route.post_invocation = compile(&after, "result");
        let mut world = World::default();
        world.learn(&before);
        world.learn(&after);
        let world = Arc::new(world);
        let mut bag = AttributeBag::new();
        let mut fields = serde_json::Map::new();
        for step in 1..=count_steps {
            bag.set(format!("s{step}"), "many");
            fields.insert(format!("s{step}"), "many".into());
        }
        let seen = runtime.block_on(evaluate_route(
            &route,
            &mut bag,
            &mut RoutePayload::with_result(fields.clone().into(), fields.into()),
            &(world.clone() as Arc<dyn PdpResolver>),
            &(world.clone() as Arc<dyn PluginInvoker>),
            &(world.clone() as Arc<dyn DelegationInvoker>),
            &(world.clone() as Arc<dyn ElicitationInvoker>),
        ));

        let mut calls = Calls::default();
        let mut end = expected(&before, &mut calls);
        if end == End::GoesOn {
            end = expected(&after, &mut calls);
        }
        let waits = seen.pending.map(|pending| pending.source);
        match (&end, &seen.decision) {
            (End::GoesOn, Decision::Allow) => {
                count("goes on");
                prop_assert_eq!(waits, None);
            },
            (End::Waits(name), Decision::Allow) => {
                count("waits");
                prop_assert_eq!(waits.as_ref(), Some(name));
            },
            (
                End::Denies(by),
                Decision::Deny {
                    reason,
                    rule_source,
                },
            ) => {
                count("denies");
                prop_assert_eq!(waits, None);
                let text = format!("{} {rule_source}", reason.as_deref().unwrap_or_default());
                let named = text
                    .split(|c: char| !c.is_alphanumeric())
                    .any(|word| by.as_ref().is_some_and(|by| by.contains(word)));
                prop_assert!(named || by.is_none(), "{text}: {by:?}");
            },
            (_, decision) => prop_assert!(false, "{decision:?} instead of {end:?}"),
        }
        let called = world
            .called
            .lock()
            .expect("no call panics while it holds the lock");
        let once: BTreeSet<_> = called.iter().cloned().collect();
        prop_assert_eq!(once.len(), called.len(), "called twice: {:?}", called);
        prop_assert!(calls.certain.is_subset(&once), "{called:?}");
        let allowed = &calls.certain | &calls.possible;
        prop_assert!(once.is_subset(&allowed), "{called:?}, not {allowed:?}");
        Ok(())
    })
    .expect("the evaluator combines steps as documented");

    let reached = reached.into_inner();
    for outcome in ["goes on", "waits", "denies"] {
        assert!(
            reached.get(outcome).copied().unwrap_or_default() > 200,
            "too few cases reach `{outcome}`: {reached:?}"
        );
    }
}
