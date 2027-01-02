// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The entries of an `authentication:` block, and their parser.
//!
//! An entry runs identity resolvers. It is a resolver on its own, a
//! `when:`/`do:` step that runs its resolvers when a condition holds, or a
//! `first_applicable:` group that runs the first branch whose condition holds.
//! The `when:`/`do:` shape is the one `authorization:` takes, so a step that
//! runs resolvers with `run(name)` reads the same in both blocks.
//!
//! A condition is an APL predicate string, or a map naming the decision point
//! that evaluates it, such as `{ cel: "<expr>" }`.
//! Conditions run before identity is resolved, so they may read only the HTTP
//! request attributes [`condition_key_allowed`] names. An APL condition is
//! checked against them here and evaluated with
//! [`evaluate_condition`](crate::evaluate_condition), which never lets `&`,
//! `|` or `!` hide an error. A decision point checks and evaluates its own
//! conditions, so this module passes them through as written.
//!
//! The engine that runs these entries lives in praxis-policy-core. This module
//! owns only their syntax, so a step parses the same way wherever it appears.

use serde::ser::SerializeMap as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::parser::{parse_pdp_condition, parse_predicate};
use crate::rules::{Condition, Expression};
use crate::step::{PdpCall, Step};

/// The keys of the HTTP bag a condition may read, besides the request headers
/// under [`REQUEST_HEADERS_PREFIX`].
const CONDITION_KEYS: [&str; 6] = [
    "http.authorization.scheme",
    "http.authorization.credentials",
    "http.authorization.unverified_jwt_issuer",
    "http.path",
    "http.method",
    "http.host",
];

/// The prefix of the request header keys a condition may read.
const REQUEST_HEADERS_PREFIX: &str = "http.request_headers.";

/// The prefix of the parsed `Authorization` keys.
const AUTHORIZATION_PREFIX: &str = "http.authorization.";

/// What an entry may be, named by every rejection of something else.
const ENTRY_FORMS: &str = "an authentication entry is a resolver name, `run(name)`, a \
                           `name:`/`config:` map, a `when:`/`do:` step, or a \
                           `first_applicable:` group";

/// Whether a condition may read `key`.
///
/// Conditions run before identity is resolved, so only request attributes are
/// in scope: request headers, the parsed `Authorization` header, and the
/// request's path, method and host. The bag also carries `http.query`,
/// `http.scheme` and `http.client_address`; conditions cannot read them.
pub fn condition_key_allowed(key: &str) -> bool {
    CONDITION_KEYS.contains(&key)
        || key
            .strip_prefix(REQUEST_HEADERS_PREFIX)
            .is_some_and(|name| !name.is_empty() && !name.contains(['[', ']']))
}

/// An identity slot a resolver fills.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdentitySlot {
    /// The user or caller the request acts for.
    Subject,
    /// The OAuth client presenting the request.
    Client,
    /// The workload that sent the request.
    CallerWorkload,
}

impl IdentitySlot {
    /// The slot's name, as `fills:` spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Subject => "subject",
            Self::Client => "client",
            Self::CallerWorkload => "caller_workload",
        }
    }

    /// The slot `name` spells, if any.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "subject" => Some(Self::Subject),
            "client" => Some(Self::Client),
            "caller_workload" => Some(Self::CallerWorkload),
            _ => None,
        }
    }
}

/// One identity resolver an entry runs, with an optional `config:` override
/// for this step only.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResolverStep {
    /// The plugin, as named in the top-level `plugins:` block.
    pub name: String,

    /// The step's `config:`, merged over the plugin's own config into an
    /// override instance. `None` runs the plugin as declared.
    pub config_override: Option<serde_json::Value>,
}

impl ResolverStep {
    /// A step naming `name` with no override.
    pub fn bare(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            config_override: None,
        }
    }
}

/// A parsed `when:` condition.
#[derive(Debug, Clone, PartialEq)]
pub enum AuthenticationCondition {
    /// An APL predicate, written as a string.
    Apl {
        /// The predicate as written.
        source: String,
        /// The parsed predicate.
        expression: Expression,
    },

    /// A condition a decision point evaluates through
    /// [`PdpResolver::evaluate_condition`](crate::step::PdpResolver::evaluate_condition),
    /// written as a map from its dialect to the condition, such as
    /// `{ cel: "<expr>" }`.
    Pdp(PdpCall),
}

impl AuthenticationCondition {
    /// The request headers the condition reads, lowercased, each once. The
    /// parsed `Authorization` keys read the `authorization` header. `None` for
    /// a decision point's condition, which may read any header.
    ///
    /// A header the request carries under two spellings is ambiguous, and a
    /// condition reading one is an error to evaluate: the bag would hold
    /// whichever value it wrote last, which is not a value a resolver reads.
    pub fn request_headers_read(&self) -> Option<Vec<&str>> {
        let Self::Apl { expression, .. } = self else {
            return None;
        };
        let mut headers: Vec<&str> = Vec::new();
        for key in expression_keys(expression) {
            let header = if key.starts_with(AUTHORIZATION_PREFIX) {
                "authorization"
            } else if let Some(name) = key.strip_prefix(REQUEST_HEADERS_PREFIX) {
                name
            } else {
                continue;
            };
            if !headers.contains(&header) {
                headers.push(header);
            }
        }
        Some(headers)
    }

    /// Why an APL condition cannot run before identity is resolved: the first
    /// key it reads that [`condition_key_allowed`] refuses. `None` when it
    /// reads only request attributes, and for a decision point's condition,
    /// which its decision point checks.
    ///
    /// Parsing checks it, and so does every load, for a condition a host built
    /// in code.
    pub fn unavailable_key_error(&self) -> Option<String> {
        let Self::Apl { source, expression } = self else {
            return None;
        };
        let key = expression_keys(expression)
            .into_iter()
            .find(|key| !condition_key_allowed(key))?;
        Some(format!(
            "`when: {source}` reads `{key}`; authentication conditions run before identity is \
             resolved, so they read only `http.request_headers.*`, `http.authorization.scheme`, \
             `http.authorization.credentials`, `http.authorization.unverified_jwt_issuer`, \
             `http.path`, `http.method` and `http.host`"
        ))
    }
}

/// One entry of an `authentication:` block.
#[derive(Debug, Clone, PartialEq)]
pub enum AuthenticationEntry {
    /// A resolver that always runs.
    Resolver(ResolverStep),

    /// Resolvers that run, in order, when the condition holds.
    When {
        /// The step's `id:`, if it has one.
        id: Option<String>,
        /// The condition gating the resolvers.
        condition: AuthenticationCondition,
        /// The resolvers, in the order they run.
        run: Vec<ResolverStep>,
    },

    /// A group that runs only its first branch whose condition holds.
    FirstApplicable(FirstApplicable),
}

impl AuthenticationEntry {
    /// Every resolver the entry can run, in declaration order, including
    /// resolvers in branches that may never be chosen.
    pub fn resolver_steps(&self) -> Box<dyn Iterator<Item = &ResolverStep> + '_> {
        match self {
            Self::Resolver(step) => Box::new(std::iter::once(step)),
            Self::When { run, .. } => Box::new(run.iter()),
            Self::FirstApplicable(group) => {
                Box::new(group.branches.iter().flat_map(|branch| branch.run.iter()))
            },
        }
    }

    /// Whether the entry runs its resolvers on every request.
    pub fn is_unconditional(&self) -> bool {
        matches!(self, Self::Resolver(_))
    }
}

/// A `first_applicable:` group.
#[derive(Debug, Clone, PartialEq)]
pub struct FirstApplicable {
    /// The slot the group is declared to fill, as `fills:` names it. It labels
    /// diagnostics and is checked against the resolvers' slots; it does not
    /// choose a branch.
    pub fills: Option<IdentitySlot>,

    /// Whether every conditional branch is evaluated, so that a request on
    /// which more than one holds is refused as ambiguous rather than handed to
    /// the first. An unconditional branch is then the fallback, and comes last.
    pub exclusive: bool,

    /// The branches, in the order they are tried.
    pub branches: Vec<Branch>,
}

impl FirstApplicable {
    /// Why the group's shape is refused: a branch that names no resolver, or an
    /// `exclusive: true` group with fewer than two conditions, or with its
    /// unconditional branch anywhere but last. `None` for any other group.
    ///
    /// Parsing checks it, and so does every load, for a group a host built in
    /// code.
    pub fn structure_error(&self) -> Option<String> {
        // Chosen, it would let the request on without a resolver.
        if let Some(position) = self.branches.iter().position(|b| b.run.is_empty()) {
            return Some(format!(
                "branch [{position}] of the `first_applicable:` group names no resolver"
            ));
        }
        if self.exclusive {
            check_exclusive(&self.branches).err()
        } else {
            None
        }
    }

    /// The branches that can never run because an unconditional branch comes
    /// before them, with their positions.
    pub fn unreachable_branches(&self) -> impl Iterator<Item = (usize, &Branch)> {
        let first_unconditional = self
            .branches
            .iter()
            .position(|branch| branch.condition.is_none());
        self.branches
            .iter()
            .enumerate()
            .skip(first_unconditional.map_or(self.branches.len(), |i| i + 1))
    }
}

/// One branch of a `first_applicable:` group.
#[derive(Debug, Clone, PartialEq)]
pub struct Branch {
    /// The branch's `id:`, if it has one.
    pub id: Option<String>,

    /// The condition choosing the branch. `None` always chooses it.
    pub condition: Option<AuthenticationCondition>,

    /// The resolvers the branch runs, in order.
    pub run: Vec<ResolverStep>,
}

/// An `authentication:` entry that does not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{at}: {msg}")]
pub struct AuthenticationParseError {
    /// Where the entry is, such as `authentication step [2]`.
    pub at: String,
    /// What is wrong with it.
    pub msg: String,
}

/// Parse one `authentication:` entry. `at` names it in errors, such as
/// `authentication step [2]`.
///
/// # Errors
///
/// Returns [`AuthenticationParseError`] for a shape that is not an entry, a
/// step that cannot run before identity (naming it), a condition that does not
/// parse or reads a key outside [`condition_key_allowed`], an empty `do:` list
/// or group, a nested group, or an unknown `fills:` slot.
pub fn parse_authentication_entry(
    value: &serde_yaml::Value,
    at: &str,
) -> Result<AuthenticationEntry, AuthenticationParseError> {
    let err = |msg: String| AuthenticationParseError {
        at: at.to_owned(),
        msg,
    };
    match value {
        serde_yaml::Value::String(s) => parse_resolver_string(s)
            .map(AuthenticationEntry::Resolver)
            .map_err(err),
        serde_yaml::Value::Mapping(map) => {
            if map_has(map, "first_applicable") {
                if map.len() != 1 {
                    return Err(err(
                        "`first_applicable:` takes no sibling keys; put `fills:` and `steps:` \
                         under it"
                            .to_owned(),
                    ));
                }
                let body = map_get(map, "first_applicable").unwrap_or(&serde_yaml::Value::Null);
                return parse_group(body, at).map(AuthenticationEntry::FirstApplicable);
            }
            if map_has(map, "when") || map_has(map, "do") {
                let step = parse_when_do(map).map_err(err)?;
                let Some(condition) = step.condition else {
                    return Err(err(
                        "`do:` without `when:` is a `first_applicable:` branch; at the top level, \
                         list the resolvers as entries of their own"
                            .to_owned(),
                    ));
                };
                return Ok(AuthenticationEntry::When {
                    id: step.id,
                    condition,
                    run: step.run,
                });
            }
            parse_resolver_map(map)
                .map(AuthenticationEntry::Resolver)
                .map_err(err)
        },
        _ => Err(err(ENTRY_FORMS.to_owned())),
    }
}

/// Parse the body of a `first_applicable:` group.
fn parse_group(
    body: &serde_yaml::Value,
    at: &str,
) -> Result<FirstApplicable, AuthenticationParseError> {
    let err = |msg: String| AuthenticationParseError {
        at: at.to_owned(),
        msg,
    };
    let map = body.as_mapping().ok_or_else(|| {
        err(
            "`first_applicable:` takes a map with `steps:` and optional `fills:` and `exclusive:`"
                .to_owned(),
        )
    })?;
    for key in map.keys() {
        let key = key.as_str().unwrap_or("");
        if !matches!(key, "steps" | "fills" | "exclusive") {
            return Err(err(format!(
                "`first_applicable:` has unknown key `{key}` (allowed: `steps`, `fills`, \
                 `exclusive`)"
            )));
        }
    }
    let exclusive = match map_get(map, "exclusive") {
        None => false,
        Some(serde_yaml::Value::Bool(exclusive)) => *exclusive,
        Some(value) => {
            return Err(err(format!(
                "`exclusive:` is `true` or `false`, not `{}`",
                yaml_text(value)
            )));
        },
    };
    let fills = match map_get(map, "fills") {
        None => None,
        Some(value) => {
            let name = value.as_str().unwrap_or("");
            Some(IdentitySlot::from_name(name).ok_or_else(|| {
                err(format!(
                    "`fills:` names a slot, one of `subject`, `client` or `caller_workload`, not \
                     `{}`",
                    yaml_text(value)
                ))
            })?)
        },
    };
    let steps = map_get(map, "steps")
        .ok_or_else(|| err("`first_applicable:` needs `steps:`, a list of branches".to_owned()))?
        .as_sequence()
        .ok_or_else(|| err("`first_applicable.steps` must be a list of branches".to_owned()))?;
    if steps.is_empty() {
        return Err(err(
            "`first_applicable.steps` is empty; a group needs a branch".to_owned(),
        ));
    }
    let mut branches = Vec::with_capacity(steps.len());
    for (i, raw) in steps.iter().enumerate() {
        let branch_err = |msg: String| AuthenticationParseError {
            at: format!("{at} branch [{i}]"),
            msg,
        };
        let branch = match raw {
            serde_yaml::Value::String(s) => Branch {
                id: None,
                condition: None,
                run: vec![parse_resolver_string(s).map_err(branch_err)?],
            },
            serde_yaml::Value::Mapping(m) if map_has(m, "first_applicable") => {
                return Err(branch_err(
                    "groups do not nest; a branch runs resolvers".to_owned(),
                ));
            },
            serde_yaml::Value::Mapping(m) if map_has(m, "when") || map_has(m, "do") => {
                let step = parse_when_do(m).map_err(branch_err)?;
                Branch {
                    id: step.id,
                    condition: step.condition,
                    run: step.run,
                }
            },
            serde_yaml::Value::Mapping(m) => Branch {
                id: None,
                condition: None,
                run: vec![parse_resolver_map(m).map_err(branch_err)?],
            },
            _ => {
                return Err(branch_err(
                    "a branch is a resolver name, `run(name)`, a `name:`/`config:` map, or a \
                     `when:`/`do:` step"
                        .to_owned(),
                ));
            },
        };
        branches.push(branch);
    }
    let group = FirstApplicable {
        fills,
        exclusive,
        branches,
    };
    if let Some(error) = group.structure_error() {
        return Err(err(error));
    }
    Ok(group)
}

/// An exclusive group compares at least two conditions, and its one
/// unconditional branch, if any, is the last: the fallback when none holds.
fn check_exclusive(branches: &[Branch]) -> Result<(), String> {
    let conditional = branches.iter().filter(|b| b.condition.is_some()).count();
    if conditional < 2 {
        return Err(
            "`exclusive: true` needs at least two branches with `when:`, since it refuses a \
             request on which more than one holds"
                .to_owned(),
        );
    }
    let last = branches.len() - 1;
    if let Some(position) = branches
        .iter()
        .take(last)
        .position(|b| b.condition.is_none())
    {
        return Err(format!(
            "in an `exclusive: true` group, branch [{position}] has no `when:`, so it must be the \
             last branch: it runs only when no other branch holds"
        ));
    }
    Ok(())
}

/// A parsed `when:`/`do:` map, where `when:` may be absent.
struct WhenDo {
    id: Option<String>,
    condition: Option<AuthenticationCondition>,
    run: Vec<ResolverStep>,
}

/// Parse a `when:`/`do:` map. The keys are the ones `authorization:` accepts.
fn parse_when_do(map: &serde_yaml::Mapping) -> Result<WhenDo, String> {
    for key in map.keys() {
        let key = key.as_str().unwrap_or("");
        if !matches!(key, "when" | "do" | "id") {
            return Err(format!(
                "unexpected key `{key}` in a when/do step (allowed: `when`, `do`, `id`)"
            ));
        }
    }
    let id = match map_get(map, "id") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or_else(|| "`id:` must be a string".to_owned())?
                .to_owned(),
        ),
    };
    let condition = match map_get(map, "when") {
        None => None,
        Some(serde_yaml::Value::String(source)) => Some(parse_condition(source)?),
        Some(serde_yaml::Value::Mapping(map)) => {
            Some(AuthenticationCondition::Pdp(parse_pdp_condition(map)?))
        },
        Some(_) => {
            return Err(
                "`when:` must be an APL predicate string or a map such as `{ cel: \"<expr>\" }`"
                    .to_owned(),
            );
        },
    };
    let body =
        map_get(map, "do").ok_or_else(|| "`when:` needs `do:`, the resolvers to run".to_owned())?;
    let items: Vec<&serde_yaml::Value> = match body {
        serde_yaml::Value::Sequence(items) => items.iter().collect(),
        single => vec![single],
    };
    if items.is_empty() {
        return Err("`do:` is empty; it lists the resolvers to run".to_owned());
    }
    let mut run = Vec::with_capacity(items.len());
    for item in items {
        run.push(match item {
            serde_yaml::Value::String(s) => parse_resolver_string(s)?,
            serde_yaml::Value::Mapping(m) => parse_resolver_map(m)?,
            _ => {
                return Err(
                    "a `do:` item is a resolver name, `run(name)`, or a `name:`/`config:` map"
                        .to_owned(),
                );
            },
        });
    }
    Ok(WhenDo { id, condition, run })
}

/// Parse an APL condition and check that it reads only request attributes.
fn parse_condition(source: &str) -> Result<AuthenticationCondition, String> {
    let expression = parse_predicate(source).map_err(|e| format!("`when:` {e}"))?;
    let condition = AuthenticationCondition::Apl {
        source: source.to_owned(),
        expression,
    };
    match condition.unavailable_key_error() {
        Some(error) => Err(error),
        None => Ok(condition),
    }
}

/// Parse a string entry: a bare resolver name or `run(name)`.
///
/// A string that is not a bare name goes through the step parser, so a step
/// that cannot run before identity is refused by name rather than read as a
/// plugin that does not exist.
fn parse_resolver_string(s: &str) -> Result<ResolverStep, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("a resolver name cannot be empty".to_owned());
    }
    if is_bare_name(trimmed) {
        return Ok(ResolverStep::bare(trimmed));
    }
    match crate::parser::parse_step(
        &serde_yaml::Value::String(trimmed.to_owned()),
        "authentication",
    ) {
        Ok(Step::Plugin { name }) => Ok(ResolverStep::bare(name)),
        Ok(step) => Err(format!(
            "`{trimmed}` is {}, which cannot run in authentication; {ENTRY_FORMS}",
            step_kind(&step)
        )),
        Err(e) => Err(format!(
            "`{trimmed}` is not a resolver name or `run(name)`: {e}"
        )),
    }
}

/// Parse a map entry, which must be the `name:`/`config:` resolver form.
fn parse_resolver_map(map: &serde_yaml::Mapping) -> Result<ResolverStep, String> {
    if !map_has(map, "name") {
        let key = map.keys().next().map(yaml_text).unwrap_or_default();
        return Err(format!(
            "`{key}:` cannot run in authentication; {ENTRY_FORMS}"
        ));
    }
    for key in map.keys() {
        let key = key.as_str().unwrap_or("");
        if !matches!(key, "name" | "config") {
            return Err(format!(
                "a resolver map has unknown key `{key}` (allowed: `name`, `config`)"
            ));
        }
    }
    let name = map_get(map, "name")
        .and_then(serde_yaml::Value::as_str)
        .ok_or_else(|| "`name:` must be a string".to_owned())?;
    if name.is_empty() {
        return Err("`name:` cannot be empty".to_owned());
    }
    let config_override = match map_get(map, "config") {
        None | Some(serde_yaml::Value::Null) => None,
        Some(value) => Some(
            serde_json::to_value(value)
                .map_err(|e| format!("`config:` is not valid config: {e}"))?,
        ),
    };
    Ok(ResolverStep {
        name: name.to_owned(),
        config_override,
    })
}

/// Whether `s` reads as a plugin name rather than an APL step: no whitespace,
/// and none of the characters a call, a rule or a predicate needs.
fn is_bare_name(s: &str) -> bool {
    !s.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '(' | ')' | '[' | ']' | ':' | '\'' | '"' | '!' | '&' | '|' | '=' | '<' | '>' | ','
            )
    })
}

/// Name a step kind for an error.
fn step_kind(step: &Step) -> &'static str {
    match step {
        Step::Rule(_) | Step::WhenPdp { .. } => "a rule",
        Step::Pdp { .. } => "a PDP step",
        Step::Plugin { .. } => "a plugin step",
        Step::Fetch(_) => "`fetch`",
        Step::Delegate(_) => "`delegate`",
        Step::Taint { .. } => "`taint`",
        Step::Restrict { .. } => "`restrict`",
        Step::Elicit(_) => "an elicitation step",
    }
}

/// Every attribute key an expression reads.
fn expression_keys(expression: &Expression) -> Vec<&str> {
    let mut keys = Vec::new();
    collect_keys(expression, &mut keys);
    keys
}

fn collect_keys<'e>(expression: &'e Expression, keys: &mut Vec<&'e str>) {
    match expression {
        Expression::Condition(condition) => match condition {
            Condition::Comparison { key, .. }
            | Condition::IsTrue { key }
            | Condition::IsFalse { key }
            | Condition::Exists { key } => keys.push(key),
            Condition::InSet {
                value_key, set_key, ..
            } => {
                keys.push(value_key);
                keys.push(set_key);
            },
        },
        Expression::And(parts) | Expression::Or(parts) => {
            for part in parts {
                collect_keys(part, keys);
            }
        },
        Expression::Not(inner) => collect_keys(inner, keys),
        Expression::Always => {},
    }
}

fn map_get<'m>(map: &'m serde_yaml::Mapping, key: &str) -> Option<&'m serde_yaml::Value> {
    map.get(serde_yaml::Value::String(key.to_owned()))
}

fn map_has(map: &serde_yaml::Mapping, key: &str) -> bool {
    map.contains_key(serde_yaml::Value::String(key.to_owned()))
}

/// A YAML scalar as an error names it.
fn yaml_text(value: &serde_yaml::Value) -> String {
    match value {
        serde_yaml::Value::String(s) => s.clone(),
        other => serde_yaml::to_string(other)
            .map(|s| s.trim().to_owned())
            .unwrap_or_default(),
    }
}

// Serialization writes the form the parser reads, so a config round-trips.

impl Serialize for ResolverStep {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.config_override {
            None => serializer.serialize_str(&self.name),
            Some(config) => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("name", &self.name)?;
                map.serialize_entry("config", config)?;
                map.end()
            },
        }
    }
}

impl Serialize for AuthenticationCondition {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Apl { source, .. } => serializer.serialize_str(source),
            Self::Pdp(call) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry(call.dialect.key(), &call.args)?;
                map.end()
            },
        }
    }
}

impl Serialize for AuthenticationEntry {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Resolver(step) => step.serialize(serializer),
            Self::When { id, condition, run } => {
                serialize_when_do(serializer, id.as_deref(), Some(condition), run)
            },
            Self::FirstApplicable(group) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("first_applicable", group)?;
                map.end()
            },
        }
    }
}

impl Serialize for FirstApplicable {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let Some(fills) = self.fills {
            map.serialize_entry("fills", fills.as_str())?;
        }
        if self.exclusive {
            map.serialize_entry("exclusive", &true)?;
        }
        map.serialize_entry("steps", &self.branches)?;
        map.end()
    }
}

impl Serialize for Branch {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_when_do(
            serializer,
            self.id.as_deref(),
            self.condition.as_ref(),
            &self.run,
        )
    }
}

fn serialize_when_do<S: Serializer>(
    serializer: S,
    id: Option<&str>,
    condition: Option<&AuthenticationCondition>,
    run: &[ResolverStep],
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(None)?;
    if let Some(id) = id {
        map.serialize_entry("id", id)?;
    }
    if let Some(condition) = condition {
        map.serialize_entry("when", condition)?;
    }
    map.serialize_entry("do", run)?;
    map.end()
}

impl<'de> Deserialize<'de> for AuthenticationEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_yaml::Value::deserialize(deserializer)?;
        parse_authentication_entry(&value, "authentication step").map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;
    use crate::step::PdpDialect;

    fn parse(yaml: &str) -> Result<AuthenticationEntry, AuthenticationParseError> {
        let value: serde_yaml::Value = serde_yaml::from_str(yaml).expect("test YAML parses");
        parse_authentication_entry(&value, "authentication step [0]")
    }

    fn parse_err(yaml: &str) -> String {
        parse(yaml)
            .expect_err("this entry must be rejected")
            .to_string()
    }

    #[test]
    fn a_name_and_run_name_are_the_same_resolver() {
        assert_eq!(
            parse("corp-jwt").unwrap(),
            AuthenticationEntry::Resolver(ResolverStep::bare("corp-jwt")),
            "a bare name is a resolver step"
        );
        assert_eq!(
            parse("run(corp-jwt)").unwrap(),
            AuthenticationEntry::Resolver(ResolverStep::bare("corp-jwt")),
            "a run(name) item names the same resolver as a bare name"
        );
    }

    #[test]
    fn the_map_form_carries_a_config_override() {
        let entry = parse("{ name: corp-jwt, config: { audience: api } }").unwrap();
        let AuthenticationEntry::Resolver(step) = entry else {
            panic!("a resolver map is a resolver");
        };
        assert_eq!(
            step.name, "corp-jwt",
            "the map's `name:` names the resolver"
        );
        assert_eq!(
            step.config_override,
            Some(serde_json::json!({ "audience": "api" })),
            "the map's `config:` becomes the config override"
        );
    }

    #[test]
    fn a_when_do_step_runs_its_resolvers_on_a_condition() {
        let entry = parse(
            "{ id: keys, when: \"exists(http.request_headers['x-api-key'])\", do: [run(maas-key), \
             { name: audit-key, config: { a: 1 } }] }",
        )
        .unwrap();
        let AuthenticationEntry::When { id, condition, run } = entry else {
            panic!("a when/do map is a conditional entry");
        };
        assert_eq!(id.as_deref(), Some("keys"), "the step keeps its `id:`");
        let AuthenticationCondition::Apl { source, .. } = condition else {
            panic!("a string condition is APL");
        };
        assert_eq!(
            source, "exists(http.request_headers['x-api-key'])",
            "the condition keeps its source text"
        );
        assert_eq!(run.len(), 2, "`do:` lists two resolvers");
        assert_eq!(
            run[0],
            ResolverStep::bare("maas-key"),
            "a run(name) item in `do:` is a bare resolver"
        );
        assert_eq!(
            run[1].name, "audit-key",
            "a map item in `do:` names its resolver"
        );
    }

    #[test]
    fn a_map_condition_is_a_call_to_the_decision_point_it_names() {
        let expr = "'x-api-key' in http.request_headers";
        let when = format!("{{ when: {{ cel: \"{expr}\" }}, do: [a] }}");

        for yaml in [
            when.clone(),
            format!("first_applicable: {{ steps: [ {when} ] }}"),
        ] {
            let condition = match parse(&yaml).unwrap() {
                AuthenticationEntry::When { condition, .. } => condition,
                AuthenticationEntry::FirstApplicable(mut group) => {
                    group.branches.remove(0).condition.unwrap()
                },
                other => panic!("not a conditional entry: {other:?}"),
            };
            assert_eq!(
                condition.request_headers_read(),
                None,
                "a decision point's condition may read any header"
            );
            assert_eq!(
                condition,
                AuthenticationCondition::Pdp(PdpCall {
                    dialect: PdpDialect::Cel,
                    args: expr.into(),
                }),
                "a `cel:` map condition is a call to the CEL decision point: {yaml}"
            );
        }
    }

    #[test]
    fn a_when_do_step_with_run_copies_from_authorization_unchanged() {
        let yaml = "{ when: \"exists(http.request_headers['x-api-key'])\", do: [run(maas-key)] }";
        let value: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();

        let Ok(Step::Rule(rule)) = crate::parser::parse_step(&value, "authorization") else {
            panic!("authorization reads the step as a rule");
        };
        let AuthenticationEntry::When { condition, run, .. } =
            parse_authentication_entry(&value, "authentication step [0]").unwrap()
        else {
            panic!("authentication reads the step as a conditional entry");
        };

        let AuthenticationCondition::Apl { expression, .. } = condition else {
            panic!("a string condition is APL");
        };
        assert_eq!(
            expression, rule.condition,
            "authentication parses the condition as authorization does"
        );
        let plugins: Vec<&str> = rule
            .effects
            .iter()
            .map(|effect| match effect {
                crate::rules::Effect::Plugin { name } => name.as_str(),
                other => panic!("not a plugin effect: {other:?}"),
            })
            .collect();
        let resolvers: Vec<&str> = run.iter().map(|step| step.name.as_str()).collect();
        assert_eq!(
            resolvers, plugins,
            "authentication runs the resolvers authorization would run as plugins"
        );
    }

    #[test]
    fn a_group_keeps_its_branches_in_order() {
        let entry = parse(
            "first_applicable:\n  fills: subject\n  steps:\n    - when: \"http.authorization.scheme \
             == 'bearer'\"\n      do: [a]\n    - do: [b, c]\n    - d\n",
        )
        .unwrap();
        let AuthenticationEntry::FirstApplicable(group) = entry else {
            panic!("a first_applicable map is a group");
        };
        assert_eq!(
            group.fills,
            Some(IdentitySlot::Subject),
            "the group keeps its `fills:` slot"
        );
        assert_eq!(group.branches.len(), 3, "each step is one branch");
        assert!(
            group.branches[0].condition.is_some(),
            "the first branch keeps its `when:`"
        );
        assert!(
            group.branches[1].condition.is_none(),
            "a `do:` without `when:` is an unconditional branch"
        );
        assert_eq!(
            group.branches[2].run,
            vec![ResolverStep::bare("d")],
            "a bare name is a branch that runs that resolver"
        );
        let unreachable: Vec<usize> = group.unreachable_branches().map(|(i, _)| i).collect();
        assert_eq!(
            unreachable,
            vec![2],
            "the branch after an unconditional one is reported unreachable"
        );
    }

    #[test]
    fn steps_that_cannot_run_before_identity_are_refused_by_name() {
        for (yaml, named) in [
            ("taint(pii)", "`taint`"),
            ("\"authenticated: deny\"", "a rule"),
            ("{ delegate: { plugin: x } }", "`delegate:`"),
            ("{ sequential: [a] }", "`sequential:`"),
            ("{ parallel: [a] }", "`parallel:`"),
            ("{ cedar: { action: read } }", "`cedar:`"),
        ] {
            let message = parse_err(yaml);
            assert!(message.contains(named), "{yaml}: {message}");
            assert!(
                message.contains("cannot run in authentication"),
                "{yaml}: {message}"
            );
        }
        let in_do = parse_err("{ when: \"http.method == 'GET'\", do: [taint(pii)] }");
        assert!(in_do.contains("`taint`"), "{in_do}");
    }

    #[test]
    fn a_condition_reads_only_request_attributes() {
        for key in [
            "subject.id",
            "http.query",
            "http.client_address",
            "authenticated",
        ] {
            let message = parse_err(&format!("{{ when: \"exists({key})\", do: [a] }}"));
            assert!(message.contains(&format!("reads `{key}`")), "{message}");
        }
        for allowed in [
            "exists(http.request_headers['x-api-key'])",
            "http.authorization.scheme == 'bearer'",
            "http.authorization.credentials starts_with 'sk-'",
            "http.path == '/v1' & http.method == 'POST' & http.host == 'a'",
        ] {
            parse(&format!("{{ when: \"{allowed}\", do: [a] }}")).expect(allowed);
        }
    }

    #[test]
    fn an_exclusive_group_compares_two_conditions_and_ends_with_its_fallback() {
        const KEY: &str = "{ when: \"exists(http.request_headers['x-api-key'])\", do: [k] }";
        const JWT: &str = "{ when: \"http.authorization.scheme == 'bearer'\", do: [j] }";

        let entry = parse(&format!(
            "first_applicable: {{ fills: subject, exclusive: true, steps: [{KEY}, {JWT}, c] }}"
        ))
        .unwrap();
        let AuthenticationEntry::FirstApplicable(group) = &entry else {
            panic!("a group");
        };
        assert!(
            group.exclusive,
            "`exclusive: true` marks the group exclusive"
        );
        let yaml = serde_yaml::to_string(&entry).unwrap();
        assert!(yaml.contains("exclusive: true"), "{yaml}");

        let plain = parse(&format!("first_applicable: {{ steps: [{KEY}, {JWT}] }}")).unwrap();
        let AuthenticationEntry::FirstApplicable(plain) = plain else {
            panic!("a group");
        };
        assert!(!plain.exclusive, "`exclusive` defaults to false");

        for (steps, says) in [
            (
                format!("[{KEY}, c]"),
                "needs at least two branches with `when:`",
            ),
            (
                format!("[{KEY}, c, {JWT}]"),
                "branch [1] has no `when:`, so it must be the last",
            ),
        ] {
            let message = parse_err(&format!(
                "first_applicable: {{ exclusive: true, steps: {steps} }}"
            ));
            assert!(message.contains(says), "{message}");
        }
        let message = parse_err(&format!(
            "first_applicable: {{ exclusive: yes please, steps: [{KEY}, {JWT}] }}"
        ));
        assert!(
            message.contains("`exclusive:` is `true` or `false`"),
            "{message}"
        );
    }

    #[test]
    fn a_header_subscript_cannot_interpolate() {
        let message = parse_err("{ when: \"exists(http.request_headers[http.method])\", do: [a] }");
        assert!(
            message.contains("reads `http.request_headers[http.method]`"),
            "{message}"
        );
    }

    #[test]
    fn empty_and_malformed_shapes_are_refused() {
        for (yaml, says) in [
            (
                "{ when: \"http.method == 'GET'\", do: [] }",
                "`do:` is empty",
            ),
            ("{ when: \"http.method == 'GET'\" }", "`when:` needs `do:`"),
            ("{ do: [a] }", "`do:` without `when:`"),
            ("first_applicable: { steps: [] }", "is empty"),
            ("first_applicable: { fills: subject }", "needs `steps:`"),
            (
                "first_applicable: { fills: user, steps: [a] }",
                "`fills:` names a slot",
            ),
            (
                "first_applicable: { steps: [a], other: 1 }",
                "unknown key `other`",
            ),
            (
                "first_applicable: { steps: [ { first_applicable: { steps: [a] } } ] }",
                "groups do not nest",
            ),
            (
                "{ when: \"http.method == 'GET'\", do: [a], on_error: deny }",
                "`on_error`",
            ),
            ("{ name: a, on_error: deny }", "unknown key `on_error`"),
            ("{ when: 3, do: [a] }", "APL predicate string or a map"),
            ("{ when: {}, do: [a] }", "has one key"),
            (
                "{ when: { cel: \"true\", on_error: allow }, do: [a] }",
                "has one key",
            ),
            (
                "{ when: { cell: \"true\" }, do: [a] }",
                "unknown key `cell`",
            ),
            ("\"\"", "cannot be empty"),
        ] {
            let message = parse_err(yaml);
            assert!(message.contains(says), "{yaml}: {message}");
        }
    }

    #[test]
    fn a_branch_error_names_the_branch() {
        let message = parse_err("first_applicable: { steps: [a, taint(x)] }");
        assert!(
            message.starts_with("authentication step [0] branch [1]:"),
            "{message}"
        );
    }

    #[test]
    fn an_entry_round_trips_through_serialization() {
        for yaml in [
            "corp-jwt",
            "{ name: corp-jwt, config: { audience: api } }",
            "{ id: keys, when: \"exists(http.request_headers['x-api-key'])\", do: [a, b] }",
            "first_applicable: { fills: caller_workload, steps: [ { when: \"http.method == \
             'GET'\", do: [a] }, b ] }",
            "{ when: { cel: \"'x-api-key' in http.request_headers\" }, do: [a] }",
            "{ when: { authzen: { action: read } }, do: [a] }",
        ] {
            let entry = parse(yaml).unwrap();
            let written = serde_yaml::to_value(&entry).unwrap();
            let reread = parse_authentication_entry(&written, "authentication step [0]").unwrap();
            assert_eq!(reread, entry, "{yaml}");
        }
    }

    #[test]
    fn request_headers_read_names_each_header_once() {
        let reads = |yaml: &str| match parse(yaml).unwrap() {
            AuthenticationEntry::When { condition, .. } => condition
                .request_headers_read()
                .expect("an APL condition names the headers it reads")
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
            other => panic!("not a when/do entry: {other:?}"),
        };
        assert_eq!(
            reads(
                "{ when: \"http.authorization.scheme == 'bearer' & \
                 exists(http.authorization.credentials)\", do: [a] }"
            ),
            ["authorization"],
            "two reads of the authorization header name it once"
        );
        assert_eq!(
            reads(
                "{ when: \"exists(http.request_headers['x-api-key']) | http.method == 'GET'\", \
                 do: [a] }"
            ),
            ["x-api-key"],
            "a subscripted header is named, and http.method reads no header"
        );
        assert!(
            reads("{ when: \"http.path == '/healthz'\", do: [a] }").is_empty(),
            "a condition on the path reads no header"
        );
    }
}
