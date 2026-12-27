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
use std::ops::Range;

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
    /// The paths given to [`AttributeBag::note_names`].
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    noted: HashSet<String>,
    /// For each key beneath those paths that has a name with a `.`, where in the
    /// key those dots are. A key alone does not tell the name `5.kid` from `kid`
    /// inside `5`. `None` if more than one value has the key.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    dotted: HashMap<String, Option<Vec<usize>>>,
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

    /// Remove the value at `key`, returning it if present.
    pub fn remove(&mut self, key: &str) -> Option<AttributeValue> {
        self.ambiguous.remove(key);
        self.rounded.remove(key);
        self.dotted.remove(key);
        self.attrs.remove(key)
    }

    /// Merge all attributes from `other`, replacing keys already present.
    pub fn extend(&mut self, other: Self) {
        self.ambiguous.retain(|key| !other.attrs.contains_key(key));
        for key in other.ambiguous {
            self.set_ambiguous(key);
        }
        self.rounded.retain(|key| !other.attrs.contains_key(key));
        self.rounded.extend(other.rounded);
        self.dotted.retain(|key, _| !other.attrs.contains_key(key));
        self.attrs.extend(other.attrs);
        self.dotted.extend(other.dotted);
        self.noted.extend(other.noted);
    }

    /// Note which names in a JSON object hold a `.`. `path` is the key that its
    /// `members` are flattened under. Beneath it, a value with a `.` between `[`
    /// and `]` then reads only an entry with that very name, not one that is
    /// nested deeper.
    pub fn note_names<'v>(
        &mut self,
        path: &str,
        members: impl IntoIterator<Item = (&'v String, &'v Value), IntoIter: Clone>,
    ) {
        if !self.noted.insert(path.to_owned()) {
            let beneath = format!("{path}.");
            self.dotted.retain(|key, _| !key.starts_with(&beneath));
        }
        let members = members.into_iter();
        if !members
            .clone()
            .any(|(name, value)| has_dotted_name(name, value))
        {
            return;
        }
        let mut entries = HashMap::new();
        for (name, value) in members {
            note_entry(path, &[], name, value, &mut entries);
        }
        self.dotted
            .extend(entries.into_iter().filter_map(|(key, entry)| {
                let dots = (entry.values < 2).then_some(entry.dots);
                (dots.as_ref().is_none_or(|dots| !dots.is_empty())).then_some((key, dots))
            }));
    }

    /// Whether the value at `key` is in an entry whose whole name is what `key`
    /// has at `looked_up`: `None` if it is in another entry, and an error if more
    /// than one value has the key. Where no names were noted, the key alone has
    /// to do.
    fn is_in_entry(&self, key: &str, looked_up: &Range<usize>) -> Option<Result<(), ()>> {
        let mut above = key.get(..looked_up.start);
        while !above.is_some_and(|path| self.noted.contains(path)) {
            let Some((path, _)) = above.and_then(|path| path.rsplit_once('.')) else {
                return Some(Ok(()));
            };
            above = Some(path);
        }
        let Some(dots) = self.dotted.get(key)? else {
            return Some(Err(()));
        };
        let is_in_a_name = |dot: usize| dots.contains(&dot);
        let whole = !is_in_a_name(looked_up.start)
            && !is_in_a_name(looked_up.end)
            && key
                .match_indices('.')
                .map(|(dot, _)| dot)
                .filter(|dot| looked_up.start < *dot && *dot < looked_up.end)
                .all(is_in_a_name);
        whole.then_some(Ok(()))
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
        let mut dotted = Vec::new();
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
            let start = out.len();
            out.push('.');
            out.push_str(&segment);
            if segment.contains('.') {
                dotted.push((start..out.len(), inner));
            }
            rest = after.get(close + 1..)?;
        }
        out.push_str(rest);
        for (looked_up, inner) in dotted {
            if self.is_in_entry(&out, &looked_up)?.is_err() {
                return Some(Err(NotAPathSegment(inner)));
            }
        }
        Some(Ok(Cow::Owned(out)))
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
    const TWO_TO_THE_53: f64 = 9_007_199_254_740_992.0;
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

/// What has one key, for [`AttributeBag::note_names`].
#[derive(Default)]
struct Entry {
    /// How many values have the key. An object is not a value.
    values: usize,
    /// Where in the key a name holds a `.`: in a value's key if there is one.
    dots: Vec<usize>,
}

fn note_entry(
    parent: &str,
    dots: &[usize],
    name: &str,
    value: &Value,
    entries: &mut HashMap<String, Entry>,
) {
    let key = format!("{parent}.{name}");
    let start = parent.len() + 1;
    let mut dots = dots.to_vec();
    dots.extend(name.match_indices('.').map(|(dot, _)| start + dot));
    if let Value::Object(map) = value {
        for (name, value) in map {
            note_entry(&key, &dots, name, value, entries);
        }
        entries.entry(key).or_insert(Entry { values: 0, dots });
    } else {
        let entry = entries.entry(key).or_default();
        entry.values += 1;
        entry.dots = dots;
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
        const TWO_TO_THE_53: f64 = 9_007_199_254_740_992.0;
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
            assert_eq!(resolve("data.acc[args.id].ok", "same.key"), Err("args.id"));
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

            for (above, object) in [
                ("", Some(&tree)),
                (".a", tree.get("a").and_then(Value::as_object)),
            ] {
                for id in ["a.b", "a.b.b", "b.b"] {
                    bag.set("args.id", id);
                    let entry = object.and_then(|object| object.get(id));
                    let inside = entry.map(values).unwrap_or_default();
                    for rest in ["", ".b", ".b.b"] {
                        let path = format!("data{above}[args.id]{rest}");
                        let key = format!("{above}.{id}{rest}");
                        let found = bag.lookup_key(&path);
                        let context = format!("{path}: {id}: {}", Value::Object(tree.clone()));
                        if all.iter().filter(|(other, _)| *other == key).count() > 1 {
                            found.expect_err(&context);
                            refused += 1;
                            continue;
                        }
                        let found = found.expect(&context).and_then(|key| bag.get_int(&key));
                        let expected = inside.iter().find(|(key, _)| key == rest);
                        assert_eq!(found, expected.map(|(_, value)| *value), "{context}");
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
