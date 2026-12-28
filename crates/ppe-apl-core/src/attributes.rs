// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// AttributeBag — flat namespace for policy evaluation.
//
// The DSL evaluates predicates against a flat bag of named, typed values.
// Each attribute source (praxis-policy-core extensions, route args, session context,
// custom plugin namespaces) drops keys into the bag through the
// `AttributeExtractor` trait.
//
// A flat bag (rather than nested object access) means the evaluator never
// has to know which extension a key came from — it just queries by name.
// New attribute sources are additive: implement `AttributeExtractor` for
// them and the evaluator picks them up unchanged.
//
// Mapping from praxis-policy-core extensions into the bag lives in `praxis-policy-apl-cmf`, not
// here.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::iter::Peekable;
use std::ops::Range;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// From here on, an `f64` cannot tell whole numbers apart.
const TWO_TO_THE_53: f64 = 9_007_199_254_740_992.0; // 2^53

/// A single attribute value the evaluator can compare against.
///
/// The variants cover every shape the DSL needs:
/// `Bool` for `authenticated` / `role.*` / `perm.*`,
/// `Int` for counts and depths,
/// `Float` for confidences and ages,
/// `String` for identifiers,
/// `StringSet` for set-membership operators (`contains`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AttributeValue {
    /// A boolean.
    Bool(bool),
    /// A signed integer.
    Int(i64),
    /// A floating-point number.
    Float(f64),
    /// A string.
    String(String),
    /// A set of strings, for `contains` and `in` tests.
    StringSet(HashSet<String>),
    /// Present JSON object, null, or array that has no scalar bag value.
    /// Order comparisons, `contains`, `in` and `not in` on this value fail closed.
    NonScalar,
}

impl From<bool> for AttributeValue {
    fn from(v: bool) -> Self {
        AttributeValue::Bool(v)
    }
}
impl From<i64> for AttributeValue {
    fn from(v: i64) -> Self {
        AttributeValue::Int(v)
    }
}
impl From<f64> for AttributeValue {
    fn from(v: f64) -> Self {
        AttributeValue::Float(v)
    }
}
impl From<&str> for AttributeValue {
    fn from(v: &str) -> Self {
        AttributeValue::String(v.to_owned())
    }
}
impl From<String> for AttributeValue {
    fn from(v: String) -> Self {
        AttributeValue::String(v)
    }
}
impl From<HashSet<String>> for AttributeValue {
    fn from(v: HashSet<String>) -> Self {
        AttributeValue::StringSet(v)
    }
}

/// Flat key→value namespace consumed by the evaluator.
///
/// Populate via `set()` and/or `AttributeExtractor::extract()`; query via
/// the typed `get_*` methods. Once handed to the evaluator the bag is
/// read-only by convention (not enforced — `&mut` borrows are how you
/// build it up in the first place).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttributeBag {
    attrs: HashMap<String, AttributeValue>,
    /// Keys of lists that hold a number that may have been rounded. Kept apart
    /// from the list, which a PDP still reads as it is.
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    rounded: HashSet<String>,
    /// Keys that the request gives more than one value. They hold none.
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    ambiguous: HashSet<String>,
    /// The paths given to [`AttributeBag::note_names`], with the names beneath
    /// them. A key alone does not tell the name `5.kid` from `kid` inside `5`.
    /// `None` if no name holds a `.`: a key then says it all.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    noted: HashMap<String, Option<Names>>,
}

impl AttributeBag {
    /// An empty bag.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace the value at `key`.
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<AttributeValue>) {
        let key = key.into();
        self.rounded.remove(&key);
        self.ambiguous.remove(&key);
        self.attrs.insert(key, value.into());
    }

    /// Insert or replace the list at `key`, noting that it holds a number that
    /// may have been rounded. The DSL's `contains`, `in` and `not in` have no
    /// answer for it.
    pub fn set_rounded_list(&mut self, key: impl Into<String>, list: HashSet<String>) {
        let key = key.into();
        self.ambiguous.remove(&key);
        self.rounded.insert(key.clone());
        self.attrs.insert(key, list.into());
    }

    /// Whether the value at `key` was set by [`Self::set_rounded_list`].
    pub fn is_rounded_list(&self, key: &str) -> bool {
        self.rounded.contains(key)
    }

    /// Note that the request gives `key` more than one value, and remove any
    /// value it holds. The key reads as absent, but a DSL predicate that reads
    /// it has no answer, and no PDP is asked about the bag.
    pub fn set_ambiguous(&mut self, key: impl Into<String>) {
        let key = key.into();
        self.remove(&key);
        self.ambiguous.insert(key);
    }

    /// Whether `key` was noted by [`Self::set_ambiguous`].
    pub fn is_ambiguous(&self, key: &str) -> bool {
        self.ambiguous.contains(key)
    }

    /// Whether any key was noted by [`Self::set_ambiguous`].
    pub fn has_ambiguous(&self) -> bool {
        !self.ambiguous.is_empty()
    }

    /// What the bag notes beside its values, always in the same order.
    /// [`Self::is_rounded_list`], [`Self::is_ambiguous`] and
    /// [`Self::resolve_key`] go by it, so whoever keeps an answer about a bag has
    /// to tell apart two bags that differ only here.
    pub fn notes(&self) -> Value {
        let sorted = |keys: &HashSet<String>| -> Value {
            let mut keys: Vec<&str> = keys.iter().map(String::as_str).collect();
            keys.sort_unstable();
            keys.into()
        };
        let names = self.noted.iter().map(|(path, names)| {
            let names = names.clone().map(|names| {
                let listed = Vec::<Listed>::from(names).into_iter();
                listed
                    .map(|(depth, name, is_value)| {
                        Value::Array(vec![
                            depth.into(),
                            String::from(name).into(),
                            is_value.into(),
                        ])
                    })
                    .collect::<Value>()
            });
            (path.clone(), names.unwrap_or_default())
        });
        Value::Array(vec![
            sorted(&self.rounded),
            sorted(&self.ambiguous),
            Value::Object(names.collect()),
        ])
    }

    /// Remove the value at `key`, returning it if present.
    pub fn remove(&mut self, key: &str) -> Option<AttributeValue> {
        self.ambiguous.remove(key);
        self.rounded.remove(key);
        for (path, names) in &mut self.noted {
            if let (Some(names), Some(beneath)) = (names, beneath(key, path)) {
                names.forget(beneath);
            }
        }
        self.attrs.remove(key)
    }

    /// Merge all attributes from `other`, replacing keys already present.
    ///
    /// If both noted the names beneath one path, those of `other` count. A key
    /// beneath it that only `self` has is then no longer checked, so remove such
    /// keys first.
    pub fn extend(&mut self, other: Self) {
        self.ambiguous.retain(|key| !other.attrs.contains_key(key));
        for key in other.ambiguous {
            self.set_ambiguous(key);
        }
        self.rounded.retain(|key| !other.attrs.contains_key(key));
        self.rounded.extend(other.rounded);
        self.attrs.extend(other.attrs);
        self.noted.extend(other.noted);
    }

    /// Note the names in a JSON object. `path` is the key that its `members` are
    /// flattened under. Beneath it, a value between `[` and `]` then reads only an
    /// entry with that very name, not one that is nested deeper or whose name goes
    /// on after a `.`.
    pub fn note_names<'v>(
        &mut self,
        path: &str,
        members: impl IntoIterator<Item = (&'v String, &'v Value), IntoIter: Clone>,
    ) {
        let members = members.into_iter();
        let names = members
            .clone()
            .any(|(name, value)| has_dotted_name(name, value))
            .then(|| Names::of(members));
        self.noted.insert(path.to_owned(), names);
    }

    /// Whether the value at `key` is in the entries whose whole names are what
    /// `key` has at `looked_up`: `None` if one of them goes past its entry, and an
    /// error if one is only a part of a longer name, or if more than one value has
    /// the key. Where no names were noted, the key alone has to do.
    fn is_in_entry(&self, key: &str, looked_up: &[Range<usize>]) -> Option<Result<(), ()>> {
        let has_dot =
            |range: &Range<usize>| key.get(range.clone()).is_some_and(|s| s.contains('.'));
        let Some((path, names)) = self
            .noted
            .iter()
            .filter(|(path, _)| beneath(key, path).is_some())
            .max_by_key(|(path, _)| path.len())
        else {
            return Some(Ok(()));
        };
        let above = looked_up.partition_point(|range| range.start <= path.len());
        let (above, looked_up) = looked_up.split_at_checked(above)?;
        // No name in a noted path holds a `.`, so such a value goes past its entry.
        if above.iter().any(has_dot) {
            return None;
        }
        let mut found = Found::default();
        if let Some(names) = names {
            names.find(key, path.len() + 1, looked_up, Fit::Whole, &mut found);
        }
        // An object counts only where no value has the key.
        match found.value.or(found.object) {
            _ if found.values > 1 => Some(Err(())),
            Some(Fit::Whole) => Some(Ok(())),
            // Whoever wrote the rule may count on such a name, as `accounts.legacy`
            // for `accounts[args.id]`. An absent value would turn off its deny rules.
            Some(Fit::PartOfAName) => Some(Err(())),
            Some(Fit::PastItsEntry) => None,
            // Nothing noted has the key, so it leads nowhere, or to a value that was
            // set apart from the names. A name with a `.` would have been noted.
            None => (!looked_up.iter().any(has_dot)).then_some(Ok(())),
        }
    }

    /// The value at `key`, if present.
    pub fn get(&self, key: &str) -> Option<&AttributeValue> {
        self.attrs.get(key)
    }

    /// Whether `key` is present, whatever its value.
    pub fn contains(&self, key: &str) -> bool {
        self.attrs.contains_key(key)
    }

    /// The value at `key` as a bool, or `None` if absent or another type.
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        match self.get(key) {
            Some(AttributeValue::Bool(v)) => Some(*v),
            _ => None,
        }
    }

    /// The value at `key` as an integer, or `None` if absent or another type.
    pub fn get_int(&self, key: &str) -> Option<i64> {
        match self.get(key) {
            Some(AttributeValue::Int(v)) => Some(*v),
            _ => None,
        }
    }

    #[allow(
        clippy::cast_precision_loss,
        reason = "the caller asked for an f64; an integer past 2^53 cannot be \
                  represented exactly and there is no other common type"
    )]
    /// The value at `key` as an `f64`, promoting an integer if needed.
    pub fn get_float(&self, key: &str) -> Option<f64> {
        match self.get(key) {
            Some(AttributeValue::Float(v)) => Some(*v),
            // Promote int → float so `depth > 2.5`-style predicates work
            // when depth is stored as Int.
            Some(AttributeValue::Int(v)) => Some(*v as f64),
            _ => None,
        }
    }

    /// The value at `key` as a string, or `None` if absent or another type.
    pub fn get_string(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(AttributeValue::String(v)) => Some(v.as_str()),
            _ => None,
        }
    }

    /// The value at `key` as a string set, or `None` if absent or another type.
    pub fn get_string_set(&self, key: &str) -> Option<&HashSet<String>> {
        match self.get(key) {
            Some(AttributeValue::StringSet(v)) => Some(v),
            _ => None,
        }
    }

    /// Whether the set at `key` holds `value`: false if the key is missing or not
    /// a set. The DSL's `contains` has no answer for [`AttributeValue::NonScalar`].
    pub fn set_contains(&self, key: &str, value: &str) -> bool {
        self.get_string_set(key)
            .map(|set| set.contains(value))
            .unwrap_or(false)
    }

    /// Resolve an attribute path to its concrete flat key, expanding any
    /// `[inner]` interpolation groups. Each `[inner]` looks
    /// `inner` up in this bag and substitutes `.` + its scalar value:
    /// `data.tenants[subject.tenant].data_region` with `subject.tenant =
    /// "acme-eu"` → `data.tenants.acme-eu.data_region`. The common
    /// bracket-free key is returned borrowed (no allocation).
    ///
    /// Returns `None` when any `inner` key is missing or its value cannot be
    /// looked up exactly — the caller treats that as an absent attribute, so a
    /// lookup keyed on an unknown request value fails to match rather than
    /// hitting a half-substituted key. `restrict` field references use it;
    /// predicates tell the two cases apart.
    pub fn resolve_key<'a>(&self, key: &'a str) -> Option<Cow<'a, str>> {
        self.lookup_key(key).ok().flatten()
    }

    /// As [`Self::resolve_key`], but a value that cannot be looked up exactly is
    /// an error. Whoever sends the value picks its type, so taking it for an
    /// absent one would let them lift a deny rule.
    pub(crate) fn lookup_key<'a>(
        &self,
        key: &'a str,
    ) -> Result<Option<Cow<'a, str>>, NotAPathSegment<'a>> {
        if !key.contains('[') {
            return Ok(Some(Cow::Borrowed(key)));
        }
        self.expand(key).transpose()
    }

    /// Expand the `[inner]` groups of `key`. `None` is an absent attribute.
    fn expand<'a>(&self, key: &'a str) -> Option<Result<Cow<'a, str>, NotAPathSegment<'a>>> {
        let mut out = String::with_capacity(key.len());
        let mut looked_up = Vec::new();
        let mut last = "";
        let mut rest = key;
        while let Some(open) = rest.find('[') {
            // `open` and `close` come from `find` on ASCII delimiters, so these
            // splits land on char boundaries. The lexer guarantees a matching
            // `]`; a missing one joins the absent-attribute path above, which
            // fails to match rather than half-substituting the key.
            let (before, after_open) = rest.split_at_checked(open)?;
            out.push_str(before);
            let after = after_open.get(1..)?;
            let close = after.find(']')?;
            let inner = after.get(..close)?.trim();
            if self.is_ambiguous(inner) {
                return Some(Err(NotAPathSegment(inner)));
            }
            let Some(segment) = path_segment(self.get(inner)?) else {
                return Some(Err(NotAPathSegment(inner)));
            };
            out.push('.');
            let start = out.len();
            out.push_str(&segment);
            looked_up.push(start..out.len());
            last = inner;
            rest = after.get(close + 1..)?;
        }
        out.push_str(rest);
        match self.is_in_entry(&out, &looked_up)? {
            Ok(()) => Some(Ok(Cow::Owned(out))),
            Err(()) => Some(Err(NotAPathSegment(last))),
        }
    }

    /// How many keys the bag holds.
    pub fn len(&self) -> usize {
        self.attrs.len()
    }

    /// Whether the bag holds no keys.
    pub fn is_empty(&self) -> bool {
        self.attrs.is_empty()
    }

    /// Every key and value, in unspecified order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &AttributeValue)> {
        self.attrs.iter().map(|(k, v)| (k.as_str(), v))
    }
}

/// The `inner` key of an `[inner]` group whose value cannot be looked up exactly.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NotAPathSegment<'a>(pub(crate) &'a str);

/// `value` as a path segment, or `None` if it cannot index a path exactly.
/// Numbers and bools coerce to their text form (a tenant id may be numeric).
/// From 2^53 on a float may stand for a neighbor, and would read its entry.
fn path_segment(value: &AttributeValue) -> Option<Cow<'_, str>> {
    match value {
        AttributeValue::String(s) => Some(Cow::Borrowed(s)),
        AttributeValue::Int(i) => Some(Cow::Owned(i.to_string())),
        AttributeValue::Bool(b) => Some(Cow::Owned(b.to_string())),
        // Adding zero turns `-0`, which would look for an entry `-0`, into `0`.
        AttributeValue::Float(f) if f.abs() < TWO_TO_THE_53 => {
            Some(Cow::Owned((f + 0.0).to_string()))
        },
        AttributeValue::Float(_) | AttributeValue::StringSet(_) | AttributeValue::NonScalar => None,
    }
}

/// Whether `name`, or a name inside `value`, holds a `.`.
fn has_dotted_name(name: &str, value: &Value) -> bool {
    name.contains('.')
        || matches!(value, Value::Object(map) if map.iter().any(|(k, v)| has_dotted_name(k, v)))
}

/// What `key` has beneath `path`, if it is beneath it.
fn beneath<'k>(key: &'k str, path: &str) -> Option<&'k str> {
    key.strip_prefix(path)?.strip_prefix('.')
}

/// The names in a JSON value, without what they hold. This takes memory for each
/// name once, while a flat key repeats every name above it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(from = "Vec<Listed>", into = "Vec<Listed>")]
struct Names {
    /// Whether this is a value. An object is not one.
    is_value: bool,
    inside: Vec<(Box<str>, Names)>,
}

/// A name in [`Names`] as it is serialized: how deep it is, the name, and whether
/// it is a value. A list, since nested names would exceed the depth that a JSON
/// parser accepts.
type Listed = (usize, Box<str>, bool);

impl From<Names> for Vec<Listed> {
    fn from(names: Names) -> Self {
        fn list(names: Names, depth: usize, listed: &mut Vec<Listed>) {
            for (name, names) in names.inside {
                listed.push((depth, name, names.is_value));
                list(names, depth + 1, listed);
            }
        }
        let mut listed = Self::new();
        list(names, 0, &mut listed);
        listed
    }
}

impl From<Vec<Listed>> for Names {
    fn from(listed: Vec<Listed>) -> Self {
        fn inside(
            listed: &mut Peekable<impl Iterator<Item = Listed>>,
            depth: usize,
        ) -> Vec<(Box<str>, Names)> {
            let mut names = Vec::new();
            while let Some((_, name, is_value)) = listed.next_if(|(deep, ..)| *deep >= depth) {
                let inside = inside(listed, depth + 1);
                names.push((name, Names { is_value, inside }));
            }
            names
        }
        Self {
            is_value: false,
            inside: inside(&mut listed.into_iter().peekable(), 0),
        }
    }
}

/// How the looked-up values in a key fit the names on its path. The worst one
/// counts, and the order is from good to bad.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    /// Each is exactly one name.
    Whole,
    /// One is only a part of a longer name.
    PartOfAName,
    /// One goes on past the name it starts in, into what that entry holds.
    PastItsEntry,
}

/// What has one key, for [`AttributeBag::is_in_entry`].
#[derive(Default)]
struct Found {
    values: usize,
    value: Option<Fit>,
    object: Option<Fit>,
}

impl Names {
    /// The names in `members`, sorted: a `HashMap` yields them in another order
    /// each time, and [`AttributeBag::notes`] must not depend on it.
    fn of<'v>(members: impl IntoIterator<Item = (&'v String, &'v Value)>) -> Self {
        let mut inside: Vec<(Box<str>, Self)> = members
            .into_iter()
            .map(|(name, value)| {
                let names = match value {
                    Value::Object(map) => Self::of(map),
                    _ => Self {
                        is_value: true,
                        inside: Vec::new(),
                    },
                };
                (name.as_str().into(), names)
            })
            .collect();
        inside.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        Self {
            is_value: false,
            inside,
        }
    }

    /// Add to `found` all that has `key`, whose names from `at` on are in `self`.
    /// `fit` is for the values looked up before `at`, and `looked_up` holds the
    /// others.
    ///
    /// Each name is compared at most once, however many dots a caller sends.
    fn find(&self, key: &str, at: usize, looked_up: &[Range<usize>], fit: Fit, found: &mut Found) {
        let Some(rest) = key.get(at..) else { return };
        for (name, names) in &self.inside {
            let Some(after) = rest.strip_prefix(&**name) else {
                continue;
            };
            let end = at + name.len();
            let here = looked_up.partition_point(|range| range.start <= end);
            let (here, later) = looked_up.split_at(here);
            let fit = here
                .iter()
                .map(|range| match range.end {
                    _ if *range == (at..end) => Fit::Whole,
                    past if past > end => Fit::PastItsEntry,
                    _ => Fit::PartOfAName,
                })
                .fold(fit, Fit::max);
            if after.starts_with('.') {
                names.find(key, end + 1, later, fit, found);
            } else if after.is_empty() {
                if names.is_value {
                    found.values += 1;
                    found.value = Some(fit);
                } else {
                    found.object = Some(found.object.map_or(fit, |other| other.min(fit)));
                }
            }
        }
    }

    /// Drop every value that has `key`.
    fn forget(&mut self, key: &str) {
        self.inside
            .retain_mut(|(name, names)| match key.strip_prefix(&**name) {
                Some("") => !names.is_value,
                Some(after) => {
                    if let Some(rest) = after.strip_prefix('.') {
                        names.forget(rest);
                    }
                    true
                },
                None => true,
            });
    }
}

/// Source of attributes. Implementors drop keys into the bag under a
/// consistent namespace prefix:
///
/// - praxis-policy-core `SecurityExtension.subject`  → `subject.*`, `role.*`, `perm.*`
/// - praxis-policy-core `SecurityExtension.client`   → `client.*`
/// - praxis-policy-core `DelegationExtension`        → `delegation.*`, `delegated`
/// - Route args                              → `args.*`
/// - Session context                         → `session.*`
///
/// Implementations for the praxis-policy-core extensions live in `praxis-policy-apl-cmf`, not here.
pub trait AttributeExtractor {
    /// Write this source's attributes into the bag.
    fn extract(&self, bag: &mut AttributeBag);
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;

    #[test]
    fn a_bracket_group_takes_a_value_that_can_be_looked_up_exactly() {
        for (value, segment) in [
            (AttributeValue::from("acme"), Some("acme")),
            (AttributeValue::from(5_i64), Some("5")),
            (AttributeValue::from(i64::MAX), Some("9223372036854775807")),
            (AttributeValue::from(true), Some("true")),
            (AttributeValue::from(5.0), Some("5")),
            (AttributeValue::from(-5.5), Some("-5.5")),
            (AttributeValue::from(0.0), Some("0")),
            (AttributeValue::from(-0.0), Some("0")),
            (
                AttributeValue::from(TWO_TO_THE_53 - 1.0),
                Some("9007199254740991"),
            ),
            (AttributeValue::from(TWO_TO_THE_53), None),
            (AttributeValue::from(-TWO_TO_THE_53), None),
            (AttributeValue::from(f64::NAN), None),
            (AttributeValue::from(f64::INFINITY), None),
            (AttributeValue::from(HashSet::from(["5".to_owned()])), None),
            (AttributeValue::NonScalar, None),
        ] {
            let mut bag = AttributeBag::new();
            bag.set("args.id", value.clone());
            let key = "data.acc[args.id].blocked";
            let expanded = segment.map(|s| format!("data.acc.{s}.blocked"));
            assert_eq!(
                bag.resolve_key(key).as_deref(),
                expanded.as_deref(),
                "{value:?}"
            );
            assert_eq!(
                bag.lookup_key(key).map(|k| k.map(Cow::into_owned)),
                expanded.map(Some).ok_or(NotAPathSegment("args.id")),
                "{value:?}"
            );
        }
        assert_eq!(
            AttributeBag::new().lookup_key("data.acc[args.id].blocked"),
            Ok(None),
            "a value that was not sent is an absent attribute"
        );
    }

    #[test]
    fn basic_bag() {
        let mut bag = AttributeBag::new();
        bag.set("authenticated", true);
        bag.set("delegation.depth", 2_i64);
        bag.set("subject.id", "alice@corp.com");
        bag.set("intent.confidence", 0.92_f64);

        assert_eq!(bag.get_bool("authenticated"), Some(true));
        assert_eq!(bag.get_int("delegation.depth"), Some(2));
        assert_eq!(bag.get_string("subject.id"), Some("alice@corp.com"));
        assert_eq!(bag.get_float("intent.confidence"), Some(0.92));
    }

    #[test]
    fn an_ambiguous_key_is_noted_until_it_has_one_value() {
        let ambiguous = || {
            let mut bag = AttributeBag::new();
            bag.set("k", "a");
            bag.set_ambiguous("k");
            bag
        };
        let bag = ambiguous();
        assert!(bag.is_ambiguous("k") && !bag.contains("k") && bag.is_empty());
        assert!(bag.has_ambiguous() && !AttributeBag::new().has_ambiguous());
        assert!(!bag.is_ambiguous("other"));
        assert_eq!(bag.lookup_key("data.t[k].x"), Err(NotAPathSegment("k")));
        assert_eq!(bag.resolve_key("data.t[k].x"), None);

        let mut bag = ambiguous();
        bag.set("k", "b");
        assert!(!bag.is_ambiguous("k") && bag.contains("k"));

        let mut bag = ambiguous();
        bag.set_rounded_list("k", HashSet::new());
        assert!(!bag.is_ambiguous("k") && bag.is_rounded_list("k"));
        bag.set_ambiguous("k");
        assert!(bag.is_ambiguous("k") && !bag.is_rounded_list("k"));

        let mut bag = ambiguous();
        bag.remove("k");
        assert!(!bag.is_ambiguous("k"));

        let mut one_value = AttributeBag::new();
        one_value.set("k", "b");
        let mut bag = ambiguous();
        bag.extend(one_value.clone());
        assert!(!bag.is_ambiguous("k") && bag.contains("k"));
        one_value.extend(ambiguous());
        assert!(one_value.is_ambiguous("k") && !one_value.contains("k"));
    }

    #[test]
    fn a_rounded_list_is_noted_until_its_value_is_replaced() {
        let list = || HashSet::from(["1".to_owned()]);
        let rounded = || {
            let mut bag = AttributeBag::new();
            bag.set_rounded_list("args.ids", list());
            bag
        };
        let with_list = || {
            let mut bag = AttributeBag::new();
            bag.set("args.ids", list());
            bag
        };

        let mut bag = rounded();
        assert!(bag.is_rounded_list("args.ids"));
        assert!(bag.set_contains("args.ids", "1"), "a PDP still reads it");
        bag.extend(AttributeBag::new());
        assert!(bag.is_rounded_list("args.ids"));

        bag.set("args.ids", list());
        assert!(!bag.is_rounded_list("args.ids"));
        bag.extend(rounded());
        assert!(bag.is_rounded_list("args.ids"));
        bag.extend(with_list());
        assert!(!bag.is_rounded_list("args.ids"));

        let mut bag = rounded();
        bag.remove("args.ids");
        assert!(!bag.is_rounded_list("args.ids"));
    }

    #[test]
    fn int_to_float_promotion() {
        let mut bag = AttributeBag::new();
        bag.set("delegation.depth", 2_i64);
        assert_eq!(bag.get_float("delegation.depth"), Some(2.0));
    }

    /// A key does not say whether `5.kid` is a name or `kid` is inside `5`, and a
    /// caller who picks the value could reach an entry that is not theirs.
    #[test]
    fn a_looked_up_value_with_a_dot_reads_only_the_entry_of_that_name() {
        let tree = serde_json::json!({
            "5": { "kid": { "ok": true } },
            "acme.com": { "ok": true, "a.b": { "ok": true } },
            "both.ways": { "ok": true },
            "both": { "ways": { "no": true } },
            "nested": { "in.here": { "ok": true }, "in": 1 },
            "7": { "kid.ok": true },
            "7.kid": { "no": true },
            "8": { "kid": { "ok": true } },
            "8.kid": 1,
            // Nothing here has the key of something in `acme.com`.
            "acme.com.au": { "ok": true },
            "acme": { "com.uk": { "ok": true }, "com": { "no": true } },
            "same": { "key": { "ok": true } },
            "same.key": { "ok": false },
        });
        let mut bag = AttributeBag::new();
        bag.note_names("data.acc", tree.as_object().unwrap());
        let mut merged = AttributeBag::new();
        merged.extend(bag.clone());

        for mut bag in [bag, merged] {
            let mut resolve = |key: &'static str, id: &str| {
                bag.set("args.id", id);
                bag.lookup_key(key)
                    .map(|found| found.map(Cow::into_owned))
                    .map_err(|NotAPathSegment(inner)| inner)
            };
            for (key, id, found) in [
                ("data.acc[args.id].ok", "acme.com", "data.acc.acme.com.ok"),
                (
                    "data.acc[args.id].ok",
                    "acme.com.au",
                    "data.acc.acme.com.au.ok",
                ),
                ("data.acc[args.id].ok", "both.ways", "data.acc.both.ways.ok"),
                ("data.acc[args.id].ok", "5", "data.acc.5.ok"),
                ("data.acc.5[args.id].ok", "kid", "data.acc.5.kid.ok"),
                (
                    "data.acc.nested[args.id].ok",
                    "in.here",
                    "data.acc.nested.in.here.ok",
                ),
                (
                    "data.acc.acme.com[args.id].ok",
                    "a.b",
                    "data.acc.acme.com.a.b.ok",
                ),
                // A name that nothing noted may still have a value.
                ("data.acc[args.id].$outcome", "5", "data.acc.5.$outcome"),
                // Whoever set these did not say which names they have.
                ("role[args.id]", "a.b", "role.a.b"),
                (
                    "data.accounts[args.id].ok",
                    "5.kid",
                    "data.accounts.5.kid.ok",
                ),
            ] {
                assert_eq!(resolve(key, id), Ok(Some(found.to_owned())), "{key}: {id}");
            }
            for (key, id) in [
                ("data.acc[args.id].ok", "5.kid"),
                ("data.acc[args.id].ok", "7.kid"),
                ("data.acc[args.id].ok", "8.kid"),
                ("data.acc[args.id].ok", "acme.org"),
                ("data.acc[args.id].ok", "nested.in.here"),
                ("data.acc[args.id].ok", "acme.com.a.b"),
                ("data.acc.5[args.id].ok", "kid.ok"),
                ("data.acc.other[args.id].ok", "a.b"),
            ] {
                assert_eq!(resolve(key, id), Ok(None), "{key}: {id}");
            }
            // A path that goes through the noted one, from above it.
            for (key, id) in [
                ("data[args.id].5.kid.ok", "acc.acme"),
                ("data[args.id].kid.ok", "acc.5"),
                ("data[args.id]", "acc.acme.com.ok"),
            ] {
                assert_eq!(resolve(key, id), Ok(None), "{key}: {id}");
            }
            assert_eq!(
                resolve("data[args.id].acme.com.ok", "acc"),
                Ok(Some("data.acc.acme.com.ok".to_owned()))
            );
            for (key, id) in [
                ("data.acc[args.id].ok", "same.key"),
                ("data.acc[args.id].key.ok", "same"),
                // Only a part of a name.
                ("data.acc[args.id].com.ok", "acme"),
                ("data.acc[args.id].com.au.ok", "acme"),
                ("data.acc.nested[args.id].here.ok", "in"),
                // The same for an object.
                ("data.acc.nested[args.id].here", "in"),
                // A part can have a dot too.
                ("data.acc[args.id].au.ok", "acme.com"),
            ] {
                assert_eq!(resolve(key, id), Err("args.id"), "{key}: {id}");
            }
        }
    }

    #[test]
    fn each_looked_up_value_with_a_dot_is_checked() {
        let mut bag = AttributeBag::new();
        let tree =
            serde_json::json!({ "a.b": { "c": { "d": 1 }, "e.f": 2 }, "g": { "h": { "e.f": 3 } } });
        bag.note_names("data", tree.as_object().unwrap());
        for (first, second, found) in [
            ("a.b", "e.f", Some("data.a.b.e.f")),
            ("a.b", "c.d", None),
            ("g.h", "e.f", None),
        ] {
            bag.set("args.first", first);
            bag.set("args.second", second);
            assert_eq!(
                bag.resolve_key("data[args.first][args.second]").as_deref(),
                found,
                "{first}, {second}"
            );
        }
        // One value that is a name does not excuse another that is a part of one.
        for (first, second, refused) in [("a.b", "e", true), ("g.h", "e", false)] {
            bag.set("args.first", first);
            bag.set("args.second", second);
            let found = bag.lookup_key("data[args.first][args.second].f");
            assert_eq!(found.is_err(), refused, "{first}, {second}");
        }
    }

    /// Where no name holds a dot, a value with one still reaches nothing, from the
    /// noted path or from above it.
    #[test]
    fn a_value_with_a_dot_reads_nothing_among_plain_names() {
        let mut bag = AttributeBag::new();
        bag.note_names(
            "client.claim",
            serde_json::json!({ "5": { "kid": true } })
                .as_object()
                .unwrap(),
        );
        for (key, id, found) in [
            ("client[args.id]", "claim.5.kid", false),
            ("client[args.id].kid", "claim.5", false),
            ("client[args.id].5.kid", "claim", true),
            ("client.claim[args.id]", "5.kid", false),
            ("client.claim[args.id].kid", "5", true),
            ("client[args.id]", "name", true),
        ] {
            bag.set("args.id", id);
            assert_eq!(bag.resolve_key(key).is_some(), found, "{key}: {id}");
        }
    }

    #[test]
    fn deep_noted_names_survive_serialization() {
        let mut tree = serde_json::json!({ "a.b": true, "c": { "d": true } });
        for _ in 0..100 {
            tree = serde_json::json!({ "in": tree, "x": 1 });
        }
        let mut bag = AttributeBag::new();
        bag.note_names("args", tree.as_object().unwrap());
        let text = serde_json::to_string(&bag).expect("serializes");
        let read: AttributeBag = serde_json::from_str(&text).expect("reads back");
        assert_eq!(serde_json::to_string(&read).unwrap(), text);
        let key = format!("args{}[args.id]", ".in".repeat(100));
        for (id, found) in [("a.b", true), ("c.d", false)] {
            let mut read = read.clone();
            read.set("args.id", id);
            assert_eq!(read.resolve_key(&key).is_some(), found, "{id}");
        }
    }

    /// The names take memory once each, not once for each value beneath them.
    #[test]
    fn noted_names_do_not_grow_with_the_keys() {
        fn held(names: &Names) -> usize {
            names
                .inside
                .iter()
                .map(|(name, names)| name.len() + held(names))
                .sum()
        }
        let mut tree = Value::Object((0..100).map(|n| (n.to_string(), true.into())).collect());
        let deep = "a.".repeat(50);
        for _ in 0..100 {
            tree = serde_json::json!({ &deep: tree });
        }
        let mut bag = AttributeBag::new();
        bag.note_names("args", tree.as_object().unwrap());
        let noted = bag.noted.get("args").and_then(Option::as_ref).unwrap();
        assert_eq!(held(noted), 100 * deep.len() + 190);
    }

    #[test]
    fn a_name_with_a_dot_is_noted_until_its_value_is_replaced() {
        let noted = |tree: Value| {
            let mut bag = AttributeBag::new();
            for (key, value) in values(&tree) {
                bag.set(format!("data{key}"), value);
            }
            bag.note_names("data", tree.as_object().unwrap());
            bag.set("args.id", "a.b");
            bag
        };
        let dotted = || serde_json::json!({ "a.b": 1 });
        let nested = || serde_json::json!({ "a": { "b": 2 } });
        let both = || serde_json::json!({ "a.b": 1, "a": { "b": 2 } });

        for before in [dotted(), nested(), both()] {
            for (after, found) in [(dotted(), Some("data.a.b")), (nested(), None)] {
                let mut again = noted(before.clone());
                again.note_names("data", after.as_object().unwrap());
                let mut extended = noted(before.clone());
                extended.extend(noted(after.clone()));
                for bag in [again, extended] {
                    let key = bag.lookup_key("data[args.id]").expect("one value at most");
                    assert_eq!(key.as_deref(), found, "{before}, then {after}");
                }
            }
        }

        let mut bag = noted(both());
        bag.lookup_key("data[args.id]").expect_err("two values");
        bag.remove("data.a.b");
        assert_eq!(bag.lookup_key("data[args.id]"), Ok(None));
    }

    /// Every value in `tree`, with the names that lead to it joined by dots.
    fn values(tree: &Value) -> Vec<(String, i64)> {
        match tree {
            Value::Object(map) => map
                .iter()
                .flat_map(|(name, value)| {
                    values(value)
                        .into_iter()
                        .map(move |(rest, value)| (format!(".{name}{rest}"), value))
                })
                .collect(),
            value => vec![(String::new(), value.as_i64().expect("a number"))],
        }
    }

    /// The names on the way to each value in `tree`, and to each object, which
    /// comes without a value.
    fn paths(tree: &Value) -> Vec<(Vec<&str>, Option<i64>)> {
        let Value::Object(map) = tree else {
            return Vec::new();
        };
        map.iter()
            .flat_map(|(name, value)| {
                let mut inside = vec![(vec![name.as_str()], value.as_i64())];
                inside.extend(paths(value).into_iter().map(|(mut names, value)| {
                    names.insert(0, name);
                    (names, value)
                }));
                inside
            })
            .collect()
    }

    /// How `looked_up`, a part of the key `.a.b` of the names `a` and `b`, fits them.
    fn fit(names: &[&str], looked_up: &Range<usize>) -> Fit {
        let mut start = 1;
        for name in names {
            let end = start + name.len();
            if (start..=end).contains(&looked_up.start) {
                return if *looked_up == (start..end) {
                    Fit::Whole
                } else if looked_up.end <= end {
                    Fit::PartOfAName
                } else {
                    Fit::PastItsEntry
                };
            }
            start = end + 1;
        }
        panic!("the value is in the key")
    }

    #[test]
    fn two_values_with_one_key_give_no_answer_whatever_their_type() {
        for value in ["null", "false", "5", "1.5", "\"a\"", "[]", "[\"a\"]"] {
            let value: Value = serde_json::from_str(value).unwrap();
            let tree = serde_json::json!({
                "5": { "kid": { "open": true } },
                "5.kid": { "open": value },
            });
            let mut bag = AttributeBag::new();
            bag.set("args.id", "5.kid");
            bag.note_names("data", tree.as_object().unwrap());
            bag.lookup_key("data[args.id].open")
                .expect_err(&value.to_string());
        }
    }

    #[test]
    fn a_looked_up_value_with_a_dot_reads_what_the_tree_holds() {
        let shapes = |n: i64| {
            [
                None,
                Some(serde_json::json!(n)),
                Some(serde_json::json!({ "b": n })),
                Some(serde_json::json!({ "b.b": n })),
                Some(serde_json::json!({ "b": n, "b.b": n + 1 })),
                Some(serde_json::json!({ "b": { "b": n }, "b.b": n + 1 })),
            ]
        };
        let names = ["a", "a.b", "a.b.b", "b"];
        let (mut read, mut absent, mut refused) = (0, 0, 0);
        for number in 0..2 * 6_usize.pow(4) {
            let mut tree = serde_json::Map::new();
            let mut left = number / 2;
            for (n, name) in (0..).zip(names) {
                if let Some(Some(value)) = shapes(10 * n).get(left % 6) {
                    tree.insert(name.to_owned(), value.clone());
                }
                left /= 6;
            }
            let all = values(&Value::Object(tree.clone()));
            let mut bag = AttributeBag::new();
            for (key, value) in &all {
                bag.set(format!("data{key}"), *value);
            }
            // The order must not matter: claims come in any.
            if number % 2 == 0 {
                bag.note_names("data", &tree);
            } else {
                bag.note_names("data", tree.iter().rev());
            }

            let whole = Value::Object(tree.clone());
            let paths = paths(&whole);
            for above in ["", ".a"] {
                for id in ["a", "b", "a.b", "a.b.b", "b.b"] {
                    bag.set("args.id", id);
                    let start = above.len() + 1;
                    let looked_up = start..start + id.len();
                    for rest in ["", ".b", ".b.b"] {
                        let path = format!("data{above}[args.id]{rest}");
                        let key = format!("{above}.{id}{rest}");
                        let context = format!("{path}: {id}: {whole}");
                        let has_key = |is_value| {
                            let mut fits: Vec<_> = paths
                                .iter()
                                .filter(|(names, value)| {
                                    value.is_some() == is_value
                                        && format!(".{}", names.join(".")) == key
                                })
                                .map(|(names, value)| (fit(names, &looked_up), *value))
                                .collect();
                            fits.sort_by_key(|(fit, _)| *fit);
                            fits
                        };
                        let found = bag.lookup_key(&path);
                        let expected = match (&*has_key(true), &*has_key(false)) {
                            ([_, _, ..] | [(Fit::PartOfAName, _)], _) => None,
                            ([], [(Fit::PartOfAName, _), ..]) => None,
                            ([(Fit::Whole, value)], _) => Some(*value),
                            _ => Some(None),
                        };
                        let Some(expected) = expected else {
                            found.expect_err(&context);
                            refused += 1;
                            continue;
                        };
                        let found = found.expect(&context).and_then(|key| bag.get_int(&key));
                        assert_eq!(found, expected, "{context}");
                        *if found.is_some() {
                            &mut read
                        } else {
                            &mut absent
                        } += 1;
                    }
                }
            }
        }
        assert!(read > 1000 && absent > 1000 && refused > 1000);
    }

    #[test]
    fn string_set_contains() {
        let mut bag = AttributeBag::new();
        bag.set(
            "session.labels",
            HashSet::from(["PII".to_owned(), "financial".to_owned()]),
        );

        assert!(bag.set_contains("session.labels", "PII"));
        assert!(bag.set_contains("session.labels", "financial"));
        assert!(!bag.set_contains("session.labels", "PHI"));
    }

    #[test]
    fn missing_keys() {
        let bag = AttributeBag::new();
        assert_eq!(bag.get_bool("nonexistent"), None);
        assert_eq!(bag.get_int("nonexistent"), None);
        assert!(!bag.set_contains("nonexistent", "value"));
    }

    #[test]
    fn type_mismatch_returns_none() {
        let mut bag = AttributeBag::new();
        bag.set("subject.id", "alice");
        // Stored as String; asking for Bool returns None, not a coerced value.
        assert_eq!(bag.get_bool("subject.id"), None);
        assert_eq!(bag.get_int("subject.id"), None);
    }
}
