// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What field rules hid and checked, for the values that a plugin writes later.
//!
//! A plugin reads the message without the edits of the policy, so what it
//! writes can hold a value that a rule has already hidden, or one that the
//! checks of a rule would refuse.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

use super::{
    after_last_plugin, field_parents, get_concrete, last_first, remove_concrete, set_concrete,
};
use crate::attributes::AttributeBag;
use crate::evaluator::{Decision, REDACTED, check, hide, is_check, may_hold};
use crate::pipeline::{Pipeline, ScanKind, Stage};
use crate::step::{AddedPart, DispatchPhase, FieldParent, PluginInvoker};

/// Why a request denies if a value that a rule hid or checked can no longer be
/// found.
pub(super) const MOVED: &str =
    "a plugin changed the objects or lists around a field that a rule had handled";

/// The field rules that have run on one side of a request and hid or checked a
/// value.
#[derive(Clone, Debug, Default)]
pub(crate) struct Hidden(Vec<HidingRule>);

/// What one field rule hides and checks, and where.
#[derive(Clone, Debug)]
pub(super) struct HidingRule {
    /// The stages that hide. Their conditions held when the rule ran.
    stages: Vec<Stage>,
    /// What a value must pass to leave: the checks after the last plugin of the
    /// rule, or all of them if it has none, with the stages that hide before each.
    /// Empty if there is no such check, or if the rule omits the value.
    checks: Vec<Stage>,
    /// Where a denial by `checks` comes from.
    source: String,
    /// The values that the rule found. An index counts the items that rules
    /// before this one left in the list.
    places: BTreeMap<Vec<String>, Place>,
}

/// A value that a field rule found.
#[derive(Clone, Debug)]
struct Place {
    /// The containers around the value.
    parents: Vec<FieldParent>,
    /// The value that passed the checks, unless a plugin of the rule could have
    /// changed it after they ran.
    checked: Option<Value>,
}

/// Why the fields that plugins left cannot go on.
enum Refusal {
    /// A value that a rule hid or checked can no longer be found.
    Moved,
    /// A value fails a check of the rule at `source`.
    Fails { reason: String, source: String },
}

impl Refusal {
    /// The denial, with `source` as the rule whose stages could not follow.
    fn deny(self, source: &str) -> Decision {
        let (reason, rule_source) = match self {
            Self::Moved => (MOVED.to_owned(), source.to_owned()),
            Self::Fails { reason, source } => (reason, source),
        };
        Decision::Deny {
            reason: Some(reason),
            rule_source,
        }
    }
}

/// An edit of the policy in the fields that plugins left.
struct Edit {
    path: Vec<String>,
    /// The containers before the edit.
    parents: Vec<FieldParent>,
    /// `None` for an omission.
    value: Option<Value>,
}

impl HidingRule {
    /// Start for the rule at `source`, which is about to run.
    pub(super) fn new(pipeline: &Pipeline, bag: &AttributeBag, source: &str) -> Self {
        let stages = stages_that_hide(&pipeline.stages, bag);
        let mut checks = Vec::new();
        if !stages.contains(&Stage::Omit) && pipeline.stages.iter().any(is_check) {
            checks = kept_stages(&after_last_plugin(pipeline, bag).stages, bag, true);
            if !checks.iter().any(is_check) {
                checks.clear();
            }
        }
        Self {
            stages,
            source: if checks.is_empty() {
                String::new()
            } else {
                source.to_owned()
            },
            checks,
            places: BTreeMap::new(),
        }
    }

    /// Remember a value that the rule found, and the value that passed its checks
    /// if no plugin of the rule can have changed it since.
    pub(super) fn found(
        &mut self,
        path: Vec<String>,
        parents: Vec<FieldParent>,
        checked: Option<Value>,
    ) {
        if !self.stages.is_empty() || !self.checks.is_empty() {
            let checked = checked.filter(|_| !self.checks.is_empty());
            self.places.insert(path, Place { parents, checked });
        }
    }

    fn omits(&self) -> bool {
        self.stages.contains(&Stage::Omit)
    }

    /// What the stages of a rule that does not omit make of `value`.
    fn hide(&self, value: &Value) -> Value {
        let mut hidden = value.clone();
        for stage in &self.stages {
            hidden = hide_once(stage, hidden);
        }
        hidden
    }

    /// Whether `value` passes the checks of the rule. As when the rule ran, each
    /// sees what the stages before it hid.
    fn check(&self, value: &Value) -> Result<(), Refusal> {
        let mut seen = Cow::Borrowed(value);
        for stage in &self.checks {
            if !is_check(stage) {
                seen = Cow::Owned(hide_once(stage, seen.into_owned()));
                continue;
            }
            check(stage, &seen).map_err(|reason| Refusal::Fails {
                reason,
                source: self.source.clone(),
            })?;
        }
        Ok(())
    }

    /// The places at `path` and below it.
    fn places_under<'a>(
        &'a self,
        path: &'a [String],
    ) -> impl Iterator<Item = (&'a Vec<String>, &'a Place)> {
        self.places
            .range(path.to_vec()..)
            .take_while(move |(place, _)| place.starts_with(path))
    }

    /// Where the value at `path` stood before this rule omitted items from the
    /// lists around it.
    fn before(&self, path: &mut [String]) {
        if !self.omits() {
            return;
        }
        for depth in 0..path.len() {
            let (around, rest) = path.split_at_mut(depth);
            let Some(segment) = rest.first_mut() else {
                return;
            };
            let mut omitted: Vec<usize> = self
                .places_under(around)
                .filter(|(place, found)| {
                    place.len() == depth + 1
                        && matches!(found.parents.last(), Some(FieldParent::Array { .. }))
                })
                .filter_map(|(place, _)| place.last()?.parse().ok())
                .collect();
            omitted.sort_unstable();
            if let Ok(mut index) = segment.parse::<usize>()
                && !omitted.is_empty()
            {
                for item in omitted {
                    if item <= index {
                        index += 1;
                    }
                }
                *segment = index.to_string();
            }
        }
    }
}

/// Omit `whole`, the value that holds all fields. It cannot go itself, so this
/// adds what it holds to `omitted`, and returns what stays until then.
fn omit_contents(whole: &Value, omitted: &mut Vec<Vec<String>>) -> Value {
    match whole {
        Value::Object(fields) => omitted.extend(fields.keys().map(|name| vec![name.clone()])),
        Value::Array(items) => {
            omitted.extend((0..items.len()).map(|item| vec![item.to_string()]));
        },
        Value::Null => {},
        Value::String(text) if text.is_empty() => {},
        _ => return Value::String(REDACTED.to_owned()),
    }
    whole.clone()
}

/// What `stage` makes of `value`. What it cannot hide, such as a number for
/// `mask`, is redacted, unless it is `null`.
fn hide_once(stage: &Stage, value: Value) -> Value {
    match hide(stage, &value, &AttributeBag::new()) {
        Ok(Some(after)) => after,
        Ok(None) => value,
        Err(_) if value.is_null() => value,
        Err(_) => Value::String(REDACTED.to_owned()),
    }
}

/// Those of `stages` that hide a value, with the conditions that hold now.
pub(super) fn stages_that_hide(stages: &[Stage], bag: &AttributeBag) -> Vec<Stage> {
    kept_stages(stages, bag, false)
}

/// Those of `stages` that hide a value, with the conditions that hold now, and
/// with `checks` also those that check it. Other stages, such as `taint`, have
/// effects beside the value, and do not run again.
fn kept_stages(stages: &[Stage], bag: &AttributeBag, checks: bool) -> Vec<Stage> {
    let mut kept = Vec::new();
    for stage in stages {
        match stage {
            Stage::Redact {
                condition: Some(condition),
            } if !may_hold(condition, bag) => {},
            Stage::Redact { .. } => kept.push(Stage::Redact { condition: None }),
            Stage::Mask { .. }
            | Stage::Hash
            | Stage::Scan {
                kind: ScanKind::PiiRedact,
            } => kept.push(stage.clone()),
            Stage::Omit => {
                kept.push(Stage::Omit);
                break;
            },
            _ if checks && is_check(stage) => kept.push(stage.clone()),
            _ => {},
        }
    }
    kept
}

impl Hidden {
    /// Remember a rule that has run, if it hid or checked a value.
    pub(super) fn add(&mut self, rule: HidingRule) {
        if !rule.places.is_empty() {
            self.0.push(rule);
        }
    }

    /// Whether no rule has found a value to hide or check.
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Hide in `value`, which a plugin wrote at `path`, what the rules hid there.
    ///
    /// # Errors
    ///
    /// The reason to deny, if a hidden value can no longer be found.
    pub(crate) fn hide_value(&self, path: &[String], mut value: Value) -> Result<Value, String> {
        match self.hide_again(&mut value, path, false) {
            Ok(_) => Ok(value),
            Err(Refusal::Moved) => Err(MOVED.to_owned()),
            Err(Refusal::Fails { reason, .. }) => Err(reason),
        }
    }

    /// If a plugin has changed the message, replace `root` by the fields as they
    /// are now, with what the rules hid hidden again. The message that goes on is
    /// built the same way, so a rule reads what would be sent. A value that a
    /// plugin changed after a rule checked it must pass the checks again.
    ///
    /// Returns whether anything was hidden.
    ///
    /// # Errors
    ///
    /// The denial, if the fields are gone, a value that a rule hid or checked can
    /// no longer be found, or such a value fails a check. A check denies as the
    /// rule does when the value fails it there.
    pub(super) async fn follow_plugins(
        &self,
        root: &mut Value,
        plugins: &Arc<dyn PluginInvoker>,
        phase: DispatchPhase,
        before_rule: bool,
        source: &str,
    ) -> Result<bool, Decision> {
        let added = match before_rule {
            false => AddedPart::Later,
            true if self.is_empty() => AddedPart::Read,
            true => AddedPart::Refuse,
        };
        let Some(mut fields) = plugins.take_plugin_edits(phase, added).await? else {
            return Ok(false);
        };
        let edits = self
            .hide_again(&mut fields, &[], true)
            .map_err(|refusal| refusal.deny(source))?;
        for edit in &edits {
            plugins
                .record_field_write(&edit.path, phase, edit.value.as_ref(), &edit.parents)
                .await;
        }
        *root = fields;
        Ok(!edits.is_empty())
    }

    /// Hide in `value`, which stands at `path`, what the rules hid there, and
    /// return the edits in order, with paths from `value` on. What a stage cannot
    /// hide, such as a number for `mask`, is redacted, unless it is `null`.
    ///
    /// With `checks`, a value that is not the one that passed the checks of a
    /// rule must pass them again. Each rule sees the value as the rules before
    /// it left it, as when it ran.
    fn hide_again(
        &self,
        value: &mut Value,
        path: &[String],
        checks: bool,
    ) -> Result<Vec<Edit>, Refusal> {
        // Indexes count the items that were left at the time of each rule.
        let mut path = path.to_vec();
        let mut rules = Vec::new();
        for rule in self.0.iter().rev() {
            rule.before(&mut path);
            rules.push((rule, path.clone()));
        }
        let mut edits = Vec::new();
        for (rule, path) in rules.into_iter().rev() {
            let mut omitted = Vec::new();
            for (place, found) in rule.places_under(&path) {
                let below = place.get(path.len()..).unwrap_or_default().to_vec();
                let parents = found.parents.get(path.len()..).unwrap_or_default().to_vec();
                if field_parents(value, &below).as_deref() != Some(parents.as_slice()) {
                    return Err(Refusal::Moved);
                }
                let Some(before) = get_concrete(value, &below) else {
                    continue;
                };
                if checks && !rule.checks.is_empty() && found.checked.as_ref() != Some(before) {
                    rule.check(before)?;
                }
                // An omitted object still holds the places below it until all are
                // found.
                if rule.omits() && !place.is_empty() {
                    omitted.push(below);
                    continue;
                }
                let after = if rule.omits() {
                    omit_contents(before, &mut omitted)
                } else {
                    rule.hide(before)
                };
                if after != *before {
                    set_concrete(value, &below, after.clone());
                    edits.push(Edit {
                        path: below.clone(),
                        parents,
                        value: Some(after),
                    });
                }
            }
            last_first(&mut omitted);
            omitted.dedup();
            for path in omitted {
                let parents = field_parents(value, &path).unwrap_or_default();
                if remove_concrete(value, &path) {
                    edits.push(Edit {
                        path,
                        parents,
                        value: None,
                    });
                }
            }
        }
        Ok(edits)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::pipeline::TypeCheck;

    /// A rule keeps true what its checks said of the value that it left.
    #[test]
    fn a_rule_keeps_the_checks_after_its_last_plugin() {
        let run = || Stage::Plugin {
            name: "p".to_owned(),
        };
        let text = Stage::Type(TypeCheck::Str);
        let short = Stage::Length {
            min: None,
            max: Some(4),
        };
        let mask = Stage::Mask { keep_last: 2 };
        let taint = Stage::Taint {
            label: "x".to_owned(),
            scopes: Vec::new(),
        };
        for (stages, checks) in [
            (vec![text.clone(), run()], vec![]),
            (vec![run(), text.clone()], vec![text.clone()]),
            (
                vec![text.clone(), mask.clone(), taint, short.clone()],
                vec![text.clone(), mask.clone(), short.clone()],
            ),
            (vec![mask.clone(), run(), short.clone()], vec![mask, short]),
            (vec![text.clone(), Stage::Omit], vec![]),
            (vec![Stage::Redact { condition: None }], vec![]),
        ] {
            let pipeline = Pipeline {
                stages: stages.clone(),
            };
            let rule = HidingRule::new(&pipeline, &AttributeBag::new(), "source");
            assert_eq!(rule.checks, checks, "{stages:?}");
        }
    }

    /// Omit every choice of items from a list of lists, and look for each item
    /// that is left where it was before.
    #[test]
    fn an_item_is_found_where_it_stood_before_the_omissions() {
        let before = json!([["a", "b"], ["c", "d", "e"], ["f"]]);
        let places: Vec<Vec<String>> = ["0", "1", "2", "0.0", "0.1", "1.0", "1.1", "1.2", "2.0"]
            .iter()
            .map(|place| place.split('.').map(str::to_owned).collect())
            .collect();
        for choice in 0..1_u32 << places.len() {
            let mut rule = HidingRule {
                stages: vec![Stage::Omit],
                checks: Vec::new(),
                source: String::new(),
                places: BTreeMap::new(),
            };
            let chosen = places
                .iter()
                .enumerate()
                .filter(|(n, _)| choice >> n & 1 == 1);
            for (_, place) in chosen {
                let parents = field_parents(&before, place).expect("a place");
                rule.found(place.clone(), parents, None);
            }
            let mut left = before.clone();
            let hidden = Hidden(vec![rule.clone()]);
            let edits = hidden.hide_again(&mut left, &[], false);
            assert!(edits.is_ok(), "{choice:b}");

            for (outer, list) in left.as_array().expect("a list").iter().enumerate() {
                for (inner, item) in list.as_array().expect("a list").iter().enumerate() {
                    let mut path = vec![outer.to_string(), inner.to_string()];
                    rule.before(&mut path);
                    assert_eq!(get_concrete(&before, &path), Some(item), "{choice:b}");
                    assert!(!rule.places.contains_key(&path), "{choice:b}");
                }
            }
        }
    }
}
