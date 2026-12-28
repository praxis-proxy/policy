// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What one stage of a field rule does to the value of its field.
//!
//! [`FieldEdit`] holds the value while the stages run. A stage that hides it
//! replaces it, and [`FieldEdit::finish`] reports the replacement, so the
//! route can never take the original for the outcome.

mod plumbing;
#[cfg(verus)]
mod proofs;
#[cfg(verus)]
mod trusted;

use serde_json::Value;
#[cfg(verus)]
use vstd::prelude::*;

use super::FieldOutcome;
use crate::attributes::AttributeBag;
use crate::pipeline::{ScanKind, Stage};
pub(super) use plumbing::refusal;
use plumbing::{as_text, characters, digest, holds, not_text, string, text_from};
#[cfg(verus)]
use proofs::*;

/// What the route does after a stage.
#[cfg_attr(verus, verus_verify(external_derive))]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum After<'a> {
    /// Run the next stage.
    Next,
    /// Ask this plugin about the value first.
    Ask(&'a str),
    /// Drop the field.
    Omit,
    /// Deny, for this reason.
    Deny(String),
}

/// The value of a field while its stages run.
#[cfg_attr(verus, verus_verify(external_derive))]
#[derive(Debug)]
pub(super) struct FieldEdit {
    pub(super) value: Value,
    /// Whether a stage or a plugin has replaced the value.
    pub(super) replaced: bool,
}

#[cfg_attr(verus, verus_verify)]
impl FieldEdit {
    /// Start from the value that the field has.
    #[cfg_attr(verus, verus_spec(edit =>
        ensures
            edit.value == value,
            !edit.replaced,
    ))]
    pub(super) fn new(value: Value) -> Self {
        Self {
            value,
            replaced: false,
        }
    }

    /// The value as the stages so far have left it.
    #[cfg_attr(verus, verus_spec(value =>
        ensures
            *value == self.value,
    ))]
    pub(super) fn value(&self) -> &Value {
        &self.value
    }

    /// Put `value` in the place of the current one.
    #[cfg_attr(verus, verus_spec(
        ensures
            final(self).value == value,
            final(self).replaced,
    ))]
    pub(super) fn replace(&mut self, value: Value) {
        self.value = value;
        self.replaced = true;
    }

    /// Run `stage`, except for a plugin, which the caller asks.
    #[cfg_attr(verus, verus_spec(after =>
        ensures
            after is Next ==> leaves(*stage, *bag, old(self).value, final(self).value),
            after is Next ==> is_decided(*stage, *bag),
            after is Next && hides(*stage, *bag) ==> final(self).replaced,
            old(self).replaced ==> final(self).replaced,
            !final(self).replaced ==> final(self).value == old(self).value,
            *stage is Omit <==> after is Omit,
            *stage is Plugin <==> after is Ask,
            after is Ask ==> *final(self) == *old(self),
    ))]
    pub(super) fn run<'a>(&mut self, stage: &'a Stage, bag: &AttributeBag) -> After<'a> {
        match stage {
            Stage::Mask { keep_last } => match as_text(&self.value) {
                Some(original) => {
                    let masked = mask(&characters(original), *keep_last);
                    self.replace(string(text_from(&masked)));
                },
                None => return After::Deny(not_text(&self.value)),
            },
            Stage::Redact { condition: None }
            | Stage::Scan {
                kind: ScanKind::PiiRedact,
            } => self.replace(redacted()),
            Stage::Redact {
                condition: Some(condition),
            } => match holds(condition, bag) {
                Ok(true) => self.replace(redacted()),
                Ok(false) => {
                    #[cfg(verus)]
                    proof! {
                        a_condition_that_fails_hides_nothing(*condition, *bag);
                    }
                },
                Err(reason) => return After::Deny(reason),
            },
            Stage::Omit => return After::Omit,
            Stage::Hash => self.replace(string(digest(&self.value))),
            Stage::Plugin { name } => return After::Ask(name.as_str()),
            Stage::Type(_)
            | Stage::Regex { .. }
            | Stage::Validate { .. }
            | Stage::Length { .. }
            | Stage::Range { .. }
            | Stage::Enum { .. }
            | Stage::Taint { .. }
            | Stage::Scan { .. } => {
                if let Some(reason) = refusal(stage, &self.value) {
                    return After::Deny(reason);
                }
            },
        }
        After::Next
    }

    /// Take a plugin's `value`, and hide it as the stages before the plugin did.
    ///
    /// The plugin read the field from the message, which does not have the edits
    /// of these stages. What they check is not checked again. The result is the reason to deny, if one of
    /// the stages cannot hide this value.
    #[cfg_attr(verus, verus_spec(reason =>
        ensures
            reason is None ==> leave_in_turn(earlier@, *bag, value, final(self).value),
            final(self).replaced,
    ))]
    pub(super) fn replace_and_hide(
        &mut self,
        value: Value,
        earlier: &[Stage],
        bag: &AttributeBag,
    ) -> Option<String> {
        #[cfg(verus)]
        proof_decl! {
            let ghost new_value = value;
            let ghost mut values = Seq::empty().push(value);
        }
        self.replace(value);
        #[cfg_attr(verus, verus_spec(it =>
            invariant
                it.seq().len() == earlier@.len(),
                forall|i: int| 0 <= i < earlier@.len() ==> *(#[trigger] it.seq()[i]) == earlier@[i],
                self.replaced,
                are_the_steps(values, earlier@.take(it.index@ as int), *bag),
                values.first() == new_value,
                values.last() == self.value,
        ))]
        for stage in earlier {
            let after = match stage {
                Stage::Mask { .. }
                | Stage::Redact { .. }
                | Stage::Hash
                | Stage::Scan {
                    kind: ScanKind::PiiRedact,
                } => self.run(stage, bag),
                _ => After::Next,
            };
            if let After::Deny(reason) = after {
                return Some(reason);
            }
            #[cfg(verus)]
            proof! {
                assert(earlier@.take(it.index@ + 1).last() == *stage);
                values = values.push(self.value);
            }
        }
        #[cfg(verus)]
        proof! {
            assert(earlier@.take(earlier@.len() as int) == earlier@);
            assert(are_the_steps(values, earlier@, *bag));
        }
        None
    }

    /// What the stages made of the field, if none of them denied or dropped it.
    #[cfg_attr(verus, verus_spec(outcome =>
        ensures
            self.replaced ==> outcome == FieldOutcome::Replace(self.value),
            !self.replaced ==> outcome is Pass,
    ))]
    pub(super) fn finish(self) -> FieldOutcome {
        if self.replaced {
            FieldOutcome::Replace(self.value)
        } else {
            FieldOutcome::Pass
        }
    }
}

/// What stands in the place of a redacted value.
#[cfg_attr(verus, verus_spec(value =>
    ensures
        text_of(value) == Some("[REDACTED]"@),
))]
pub(super) fn redacted() -> Value {
    string("[REDACTED]".to_owned())
}

/// `original` with every character but the last `keep_last` replaced by `*`.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        result@ == masked(original@, keep_last as nat),
))]
fn mask(original: &[char], keep_last: usize) -> Vec<char> {
    let hidden = original.len().saturating_sub(keep_last);
    let mut result: Vec<char> = Vec::new();
    #[cfg_attr(verus, verus_spec(it =>
        invariant
            it.seq().len() == original@.len(),
            forall|i: int| 0 <= i < original@.len() ==> *(#[trigger] it.seq()[i]) == original@[i],
            hidden == if original@.len() > keep_last { original@.len() - keep_last } else { 0 },
            result@ == masked(original@, keep_last as nat).take(it.index@ as int),
    ))]
    for character in original {
        #[cfg(verus)]
        proof! {
            let whole = masked(original@, keep_last as nat);
            assert(whole.take(it.index@ + 1) == whole.take(it.index@ as int).push(whole[it.index@ as int]));
        }
        result.push(if result.len() < hidden {
            '*'
        } else {
            *character
        });
    }
    #[cfg(verus)]
    proof! {
        let whole = masked(original@, keep_last as nat);
        assert(whole.take(whole.len() as int) == whole);
    }
    result
}

#[cfg(test)]
#[allow(clippy::expect_used, reason = "tests")]
mod tests {
    use serde_json::json;

    use super::plumbing::{type_check, value_kind};
    use super::*;
    use crate::pipeline::TypeCheck;

    #[test]
    fn a_text_is_read_and_made_as_it_is() {
        for original in ["", "123-45-6789", "naïve 🦀"] {
            let value = string(original.to_owned());
            assert_eq!(value, json!(original));
            assert_eq!(as_text(&value), Some(original));
            assert_eq!(characters(original), original.chars().collect::<Vec<_>>());
            assert_eq!(text_from(&characters(original)), original);
        }
        for value in [json!(null), json!(5), json!(["5"]), json!({"a": "5"})] {
            assert_eq!(as_text(&value), None);
        }
    }

    #[test]
    fn a_stage_that_only_looks_leaves_the_value() {
        use crate::pipeline::TaintScope;

        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let looks = |stage: &Stage, value: &Value| {
            let mut edit = FieldEdit::new(value.clone());
            let goes_on = edit.run(stage, &AttributeBag::default()) == After::Next;
            assert_eq!(edit.value(), value, "{stage:?}");
            assert_eq!(edit.finish(), FieldOutcome::Pass, "{stage:?}");
            goes_on
        };
        for (stage, accepted, refused) in [
            (Stage::Type(TypeCheck::Uuid), json!(uuid), json!("x")),
            (
                Stage::Regex {
                    pattern: "^5".to_owned(),
                },
                json!("550"),
                json!("x"),
            ),
            (
                Stage::Length {
                    min: Some(2),
                    max: Some(3),
                },
                json!("550"),
                json!("x"),
            ),
            (
                Stage::Range {
                    min: Some(2),
                    max: Some(3),
                },
                json!(3),
                json!(4),
            ),
            (
                Stage::Enum {
                    values: vec!["a".to_owned()],
                },
                json!("a"),
                json!("b"),
            ),
        ] {
            assert!(looks(&stage, &accepted), "{stage:?}");
            assert!(!looks(&stage, &refused), "{stage:?}");
        }
        for stage in [
            Stage::Taint {
                label: "PII".to_owned(),
                scopes: vec![TaintScope::Session],
            },
            Stage::Scan {
                kind: ScanKind::PiiDetect,
            },
        ] {
            assert!(looks(&stage, &json!("x")), "{stage:?}");
        }
    }

    #[test]
    fn a_digest_does_not_show_the_value() {
        let digests: Vec<String> = [json!("123-45-6789"), json!("123-45-6780"), json!(5)]
            .iter()
            .map(digest)
            .collect();
        for shown in &digests {
            assert!(shown.starts_with("hash:") && shown.len() == 21, "{shown}");
        }
        assert_eq!(digests.first(), Some(&digest(&json!("123-45-6789"))));
        assert_ne!(digests.first(), digests.get(1));
    }

    /// `value_kind` is the string every one of those denials embeds, so a wrong
    /// answer here mislabels the diagnosis rather than changing the decision.
    #[test]
    fn value_kind_names_each_json_shape() {
        assert_eq!(value_kind(&json!(null)), "null");
        assert_eq!(value_kind(&json!(true)), "bool");
        assert_eq!(value_kind(&json!(7)), "int");
        assert_eq!(value_kind(&json!(1.5)), "float");
        assert_eq!(value_kind(&json!("s")), "string");
        assert_eq!(value_kind(&json!([1])), "array");
        assert_eq!(value_kind(&json!({"a": 1})), "object");
    }

    /// `type_check` decides whether a `type(...)` stage passes. Both directions
    /// per variant, since a check that always answered true would let every
    /// wrongly-typed field through.
    #[test]
    fn type_check_accepts_only_its_own_shape() {
        assert!(type_check(&TypeCheck::Str, &json!("s")));
        assert!(!type_check(&TypeCheck::Str, &json!(1)));

        assert!(type_check(&TypeCheck::Int, &json!(1)));
        assert!(!type_check(&TypeCheck::Int, &json!("1")));
        assert!(
            !type_check(&TypeCheck::Int, &json!(1.5)),
            "a float is not an int"
        );

        assert!(type_check(&TypeCheck::Bool, &json!(false)));
        assert!(!type_check(&TypeCheck::Bool, &json!(0)));

        // Float accepts an integer too: JSON has one number type and an
        // operator writing `type(float)` means "numeric".
        assert!(type_check(&TypeCheck::Float, &json!(1.5)));
        assert!(type_check(&TypeCheck::Float, &json!(2)));
        assert!(!type_check(&TypeCheck::Float, &json!("2")));
    }

    /// The three shape checks are deliberately cheap rather than
    /// specification-complete. These pin what they do accept and reject so the
    /// looseness is a recorded decision rather than a surprise.
    #[test]
    fn the_shape_checks_are_permissive_but_not_vacuous() {
        assert!(type_check(&TypeCheck::Email, &json!("a@b.com")));
        assert!(!type_check(&TypeCheck::Email, &json!("no-at-sign")));
        assert!(
            !type_check(&TypeCheck::Email, &json!("missing-dot@example")),
            "the check requires both an @ and a dot"
        );
        assert!(!type_check(&TypeCheck::Email, &json!(42)));

        assert!(type_check(&TypeCheck::Url, &json!("https://example.com")));
        assert!(type_check(&TypeCheck::Url, &json!("http://example.com")));
        assert!(
            !type_check(&TypeCheck::Url, &json!("ftp://example.com")),
            "only http and https are recognized"
        );

        assert!(type_check(
            &TypeCheck::Uuid,
            &json!("123e4567-e89b-12d3-a456-426614174000")
        ));
        assert!(!type_check(&TypeCheck::Uuid, &json!("not-a-uuid")));
        assert!(!type_check(&TypeCheck::Uuid, &json!(42)));
    }

    #[test]
    fn a_condition_without_an_answer_denies() {
        use crate::rules::{CompareOp, Condition, Expression, Literal};

        let mut bag = AttributeBag::default();
        bag.set("amount", "a lot");
        let condition = Expression::Condition(Condition::Comparison {
            key: "amount".to_owned(),
            op: CompareOp::Gt,
            value: Literal::Int(5),
        });
        let mut edit = FieldEdit::new(json!("secret"));

        let redact = Stage::Redact {
            condition: Some(condition),
        };
        let after = edit.run(&redact, &bag);

        assert!(matches!(after, After::Deny(_)), "{after:?}");
    }
}
