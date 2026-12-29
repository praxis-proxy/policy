// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What field rules hid, for the values that a plugin writes later.
//!
//! A plugin reads the message without the edits of the policy, so what it
//! writes can hold a value that a rule has already hidden.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

use super::{field_parents, get_concrete, last_first, remove_concrete, set_concrete};
use crate::attributes::AttributeBag;
use crate::evaluator::{Decision, REDACTED, evaluate_condition, hide};
use crate::pipeline::{Pipeline, ScanKind, Stage};
use crate::step::{AddedPart, DispatchPhase, FieldParent, PluginInvoker};

/// Why a request denies if a value that a rule hid or checked can no longer be
/// found.
pub(super) const MOVED: &str =
    "a plugin changed the objects or lists around a field that a rule had handled";

/// The field rules that have run on one side of a request and hid a value.
#[derive(Clone, Debug, Default)]
pub(crate) struct Hidden(Vec<HidingRule>);

/// What one field rule hides, and where.
#[derive(Clone, Debug)]
pub(super) struct HidingRule {
    /// The stages that hide. Their conditions held when the rule ran.
    stages: Vec<Stage>,
    /// The values that the rule found, with the containers around each. An index
    /// counts the items that rules before this one left in the list.
    places: BTreeMap<Vec<String>, Vec<FieldParent>>,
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
    /// Start for a rule that is about to run.
    pub(super) fn new(pipeline: &Pipeline, bag: &AttributeBag) -> Self {
        Self {
            stages: stages_that_hide(&pipeline.stages, bag),
            places: BTreeMap::new(),
        }
    }

    /// Remember a value that the rule found.
    pub(super) fn found(&mut self, path: &[String], parents: &[FieldParent]) {
        if !self.stages.is_empty() {
            self.places.insert(path.to_vec(), parents.to_vec());
        }
    }

    fn omits(&self) -> bool {
        self.stages.contains(&Stage::Omit)
    }

    /// What the stages of a rule that does not omit make of `value`.
    fn hide(&self, value: &Value) -> Value {
        let no_conditions = AttributeBag::new();
        let mut hidden = value.clone();
        for stage in &self.stages {
            match hide(stage, &hidden, &no_conditions) {
                Ok(Some(after)) => hidden = after,
                Ok(None) => {},
                Err(_) if hidden.is_null() => {},
                Err(_) => hidden = Value::String(REDACTED.to_owned()),
            }
        }
        hidden
    }

    /// The places at `path` and below it.
    fn places_under<'a>(
        &'a self,
        path: &'a [String],
    ) -> impl Iterator<Item = (&'a Vec<String>, &'a Vec<FieldParent>)> {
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
                .filter(|(place, parents)| {
                    place.len() == depth + 1
                        && matches!(parents.last(), Some(FieldParent::Array { .. }))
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

/// Those of `stages` that hide a value, with the conditions that hold now.
pub(super) fn stages_that_hide(stages: &[Stage], bag: &AttributeBag) -> Vec<Stage> {
    let mut hiding = Vec::new();
    for stage in stages {
        match stage {
            // Without an answer, the rule denies.
            Stage::Redact {
                condition: Some(condition),
            } if !evaluate_condition(condition, bag).unwrap_or(true) => {},
            Stage::Redact { .. } => hiding.push(Stage::Redact { condition: None }),
            Stage::Mask { .. }
            | Stage::Hash
            | Stage::Scan {
                kind: ScanKind::PiiRedact,
            } => hiding.push(stage.clone()),
            Stage::Omit => {
                hiding.push(Stage::Omit);
                break;
            },
            _ => {},
        }
    }
    hiding
}

impl Hidden {
    /// Remember a rule that has run, if it hid a value.
    pub(super) fn add(&mut self, rule: HidingRule) {
        if !rule.places.is_empty() {
            self.0.push(rule);
        }
    }

    /// Whether no rule has found a value to hide.
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Hide in `value`, which a plugin wrote at `path`, what the rules hid there.
    ///
    /// # Errors
    ///
    /// The reason to deny, if a hidden value can no longer be found.
    pub(crate) fn hide_value(&self, path: &[String], mut value: Value) -> Result<Value, String> {
        self.hide_again(&mut value, path)?;
        Ok(value)
    }

    /// If a plugin has changed the message, replace `root` by the fields as they
    /// are now, with what the rules hid hidden again. The message that goes on is
    /// built the same way, so a rule reads what would be sent.
    ///
    /// Returns whether anything was hidden.
    ///
    /// # Errors
    ///
    /// The denial, if the fields are gone or a hidden value can no longer be found.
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
            .hide_again(&mut fields, &[])
            .map_err(|reason| Decision::Deny {
                reason: Some(reason),
                rule_source: source.to_owned(),
            })?;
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
    fn hide_again(&self, value: &mut Value, path: &[String]) -> Result<Vec<Edit>, String> {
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
            for (place, parents) in rule.places_under(&path) {
                let below = place.get(path.len()..).unwrap_or_default().to_vec();
                let parents = parents.get(path.len()..).unwrap_or_default().to_vec();
                if field_parents(value, &below).as_deref() != Some(parents.as_slice()) {
                    return Err(MOVED.to_owned());
                }
                let Some(before) = get_concrete(value, &below) else {
                    continue;
                };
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
                places: BTreeMap::new(),
            };
            let chosen = places
                .iter()
                .enumerate()
                .filter(|(n, _)| choice >> n & 1 == 1);
            for (_, place) in chosen {
                rule.found(place, &field_parents(&before, place).expect("a place"));
            }
            let mut left = before.clone();
            let hidden = Hidden(vec![rule.clone()]);
            hidden.hide_again(&mut left, &[]).expect("it fits");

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
