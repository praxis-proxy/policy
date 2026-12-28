// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Fold — combine the `restrict` constraints a request emitted (praxis-policy-apl-core
// authoring IR) into one typed `CandidateConstraintExtension` (praxis-policy-core
// wire type) the host router reads off the returned `Extensions`. This is
// the bridge between the pure policy language and the framework's typed
// extension slot, the same role `apply_session_taints` plays for taints.

use praxis_policy_apl_core::constraint::{CandidateConstraint, OnEmpty as AplOnEmpty};
pub use praxis_policy_core::extensions::ConstraintConflict;
use praxis_policy_core::extensions::{
    CandidateConstraintExtension, CredentialConstraintExtension, OnEmpty,
};

/// Fold a request's emitted constraints into one typed extension. Returns
/// `Ok(None)` when there is nothing to emit (no constraints, or they fold
/// to an unrestricting result). Order-independent — the input may arrive
/// in any order (constraints from parallel branches merge unsorted).
///
/// The constraints combine as [`CandidateConstraintExtension::intersect`]
/// describes. Every `max_cost_tier` is kept, because PPE can't order tier
/// names — the host reduces them to the min. A constraint that is already in the
/// slot, such as a plugin's, is not looked at.
///
/// # Errors
///
/// Returns `ConstraintConflict` when two constraints require the same `custom`
/// key to hold different values, which no backend selection can satisfy.
pub fn fold_candidate_constraints(
    constraints: &[CandidateConstraint],
) -> Result<Option<CandidateConstraintExtension>, ConstraintConflict> {
    narrow_candidate_constraint(None, constraints)
}

/// Fold `constraints` onto the constraint already in the slot, which a plugin
/// or an earlier handler wrote. Replacing it instead would let a route widen
/// what they narrowed.
///
/// Returns `Ok(None)` when no `restrict` narrows the backends, so the slot
/// keeps what it holds.
/// # Errors
///
/// Returns `ConstraintConflict` when a `custom` key would have to hold two
/// different values.
pub(crate) fn narrow_candidate_constraint(
    existing: Option<&CandidateConstraintExtension>,
    constraints: &[CandidateConstraint],
) -> Result<Option<CandidateConstraintExtension>, ConstraintConflict> {
    // A credential-only `restrict` says nothing about backends, so its default
    // `on_empty` must not tighten another one's.
    let narrower = constraints.iter().filter(|c| c.restricts_candidates());
    let mut folded = None;
    for constraint in narrower {
        let standing = folded.as_ref().or(existing).cloned().unwrap_or_default();
        folded = Some(standing.intersect(&as_extension(constraint))?);
    }
    Ok(folded.filter(|folded| !folded.is_empty()))
}

/// The wire form of one `restrict`.
fn as_extension(constraint: &CandidateConstraint) -> CandidateConstraintExtension {
    CandidateConstraintExtension {
        allow_models: constraint.allow_models.clone(),
        deny_models: constraint.deny_models.clone(),
        allow_regions: constraint.allow_regions.clone(),
        allow_sites: constraint.allow_sites.clone(),
        max_cost_tiers: constraint.max_cost_tier.iter().cloned().collect(),
        custom: constraint.custom.clone(),
        on_empty: map_on_empty(constraint.on_empty),
    }
}

/// Intersect the request's `allow_credentials` sets, or `None` when no
/// `restrict` narrowed the credentials.
pub(crate) fn fold_credential_constraints(
    constraints: &[CandidateConstraint],
) -> Option<CredentialConstraintExtension> {
    constraints
        .iter()
        .filter_map(|c| c.allow_credentials.as_ref())
        .map(|allowed| CredentialConstraintExtension::new(allowed.iter().cloned()))
        .reduce(|a, b| a.intersect(&b))
}

/// Map the praxis-policy-apl-core authoring enum to the praxis-policy-core wire enum. Kept
/// explicit (rather than a `From`) because the two live in crates that
/// don't depend on each other.
fn map_on_empty(v: AplOnEmpty) -> OnEmpty {
    match v {
        AplOnEmpty::Deny => OnEmpty::Deny,
        AplOnEmpty::Fallback => OnEmpty::Fallback,
    }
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

    fn c() -> CandidateConstraint {
        CandidateConstraint::default()
    }
    fn strs(items: &[&str]) -> Vec<String> {
        items.iter().map(std::string::ToString::to_string).collect()
    }
    fn fold(cs: &[CandidateConstraint]) -> CandidateConstraintExtension {
        fold_candidate_constraints(cs).unwrap().unwrap()
    }

    #[test]
    fn empty_input_is_none() {
        assert_eq!(fold_candidate_constraints(&[]).unwrap(), None);
    }

    #[test]
    fn single_passes_through_with_default_deny() {
        let folded = fold(&[CandidateConstraint {
            allow_regions: Some(strs(&["eu"])),
            ..c()
        }]);
        assert_eq!(folded.allow_regions, Some(strs(&["eu"])));
        assert_eq!(folded.on_empty, OnEmpty::Deny);
    }

    #[test]
    fn allow_sets_intersect() {
        let folded = fold(&[
            CandidateConstraint {
                allow_models: Some(strs(&["vllm/*", "anthropic/*", "openai/*"])),
                ..c()
            },
            CandidateConstraint {
                allow_models: Some(strs(&["anthropic/*", "openai/*", "cohere/*"])),
                ..c()
            },
        ]);
        assert_eq!(
            folded.allow_models,
            Some(strs(&["anthropic/*", "openai/*"]))
        );
    }

    #[test]
    fn unconstrained_allow_is_noop() {
        let folded = fold(&[
            CandidateConstraint {
                allow_regions: Some(strs(&["eu"])),
                ..c()
            },
            CandidateConstraint {
                deny_models: strs(&["openai/*"]),
                ..c()
            },
        ]);
        assert_eq!(folded.allow_regions, Some(strs(&["eu"])));
        assert_eq!(folded.deny_models, strs(&["openai/*"]));
    }

    #[test]
    fn empty_intersection_retained_for_on_empty() {
        let folded = fold(&[
            CandidateConstraint {
                allow_regions: Some(strs(&["eu"])),
                ..c()
            },
            CandidateConstraint {
                allow_regions: Some(strs(&["us"])),
                ..c()
            },
        ]);
        assert_eq!(folded.allow_regions, Some(vec![]));
        assert!(!folded.is_empty());
    }

    #[test]
    fn deny_sets_union() {
        let folded = fold(&[
            CandidateConstraint {
                deny_models: strs(&["openai/*"]),
                ..c()
            },
            CandidateConstraint {
                deny_models: strs(&["cohere/*", "openai/*"]),
                ..c()
            },
        ]);
        assert_eq!(folded.deny_models, strs(&["cohere/*", "openai/*"]));
    }

    #[test]
    fn cost_tiers_collect_all_distinct() {
        // Option-1 fold: PPE can't order tiers, so emit every ceiling.
        let folded = fold(&[
            CandidateConstraint {
                max_cost_tier: Some("cheap".into()),
                ..c()
            },
            CandidateConstraint {
                max_cost_tier: Some("standard".into()),
                ..c()
            },
            CandidateConstraint {
                max_cost_tier: Some("cheap".into()),
                ..c()
            },
        ]);
        assert_eq!(folded.max_cost_tiers, strs(&["cheap", "standard"]));
    }

    #[test]
    fn custom_union() {
        let folded = fold(&[
            CandidateConstraint {
                custom: [("gpu".to_owned(), "h100".to_owned())].into(),
                ..c()
            },
            CandidateConstraint {
                custom: [("tenancy".to_owned(), "dedicated".to_owned())].into(),
                ..c()
            },
        ]);
        assert_eq!(folded.custom.get("gpu"), Some(&"h100".to_owned()));
        assert_eq!(folded.custom.get("tenancy"), Some(&"dedicated".to_owned()));
    }

    #[test]
    fn custom_same_key_same_value_ok() {
        let folded = fold(&[
            CandidateConstraint {
                custom: [("gpu".to_owned(), "h100".to_owned())].into(),
                ..c()
            },
            CandidateConstraint {
                custom: [("gpu".to_owned(), "h100".to_owned())].into(),
                ..c()
            },
        ]);
        assert_eq!(folded.custom.get("gpu"), Some(&"h100".to_owned()));
    }

    #[test]
    fn custom_conflict_fails_closed() {
        let err = fold_candidate_constraints(&[
            CandidateConstraint {
                custom: [("gpu".to_owned(), "h100".to_owned())].into(),
                ..c()
            },
            CandidateConstraint {
                custom: [("gpu".to_owned(), "a100".to_owned())].into(),
                ..c()
            },
        ])
        .unwrap_err();
        assert_eq!(
            err,
            ConstraintConflict {
                key: "gpu".into(),
                existing: "h100".into(),
                incoming: "a100".into(),
            }
        );
    }

    #[test]
    fn on_empty_strictest_wins() {
        let folded = fold(&[
            CandidateConstraint {
                allow_regions: Some(strs(&["eu"])),
                on_empty: AplOnEmpty::Fallback,
                ..c()
            },
            CandidateConstraint {
                deny_models: strs(&["openai/*"]),
                on_empty: AplOnEmpty::Deny,
                ..c()
            },
        ]);
        assert_eq!(folded.on_empty, OnEmpty::Deny);
    }

    #[test]
    fn all_fallback_stays_fallback() {
        let folded = fold(&[
            CandidateConstraint {
                allow_regions: Some(strs(&["eu"])),
                on_empty: AplOnEmpty::Fallback,
                ..c()
            },
            CandidateConstraint {
                deny_models: strs(&["openai/*"]),
                on_empty: AplOnEmpty::Fallback,
                ..c()
            },
        ]);
        assert_eq!(folded.on_empty, OnEmpty::Fallback);
    }

    #[test]
    fn fold_is_order_independent() {
        let a = CandidateConstraint {
            allow_models: Some(strs(&["vllm/*", "anthropic/*"])),
            deny_models: strs(&["openai/*"]),
            ..c()
        };
        let b = CandidateConstraint {
            allow_models: Some(strs(&["anthropic/*", "cohere/*"])),
            max_cost_tier: Some("cheap".into()),
            ..c()
        };
        assert_eq!(
            fold_candidate_constraints(&[a.clone(), b.clone()]).unwrap(),
            fold_candidate_constraints(&[b, a]).unwrap()
        );
    }

    #[test]
    fn narrowing_an_existing_constraint_matches_folding_both_at_once() {
        let first = CandidateConstraint {
            allow_models: Some(strs(&["vllm/*", "anthropic/*"])),
            deny_models: strs(&["openai/*"]),
            allow_regions: Some(strs(&["eu", "us"])),
            allow_sites: Some(strs(&["a", "b"])),
            max_cost_tier: Some("standard".into()),
            custom: [("gpu".to_owned(), "h100".to_owned())].into(),
            on_empty: AplOnEmpty::Deny,
            ..c()
        };
        let second = CandidateConstraint {
            allow_models: Some(strs(&["anthropic/*", "cohere/*"])),
            deny_models: strs(&["mistral/*"]),
            allow_regions: Some(strs(&["eu"])),
            allow_sites: Some(strs(&["b", "c"])),
            max_cost_tier: Some("cheap".into()),
            custom: [("tenancy".to_owned(), "dedicated".to_owned())].into(),
            on_empty: AplOnEmpty::Fallback,
            ..c()
        };
        let existing = fold(std::slice::from_ref(&first));
        assert_eq!(
            narrow_candidate_constraint(Some(&existing), std::slice::from_ref(&second)).unwrap(),
            Some(fold(&[first, second]))
        );
    }

    #[test]
    fn every_limit_of_a_step_joins_an_existing_constraint() {
        let existing = fold(&[CandidateConstraint {
            allow_models: Some(strs(&["vllm/*"])),
            on_empty: AplOnEmpty::Fallback,
            ..c()
        }]);
        let step = CandidateConstraint {
            deny_models: strs(&["openai/*"]),
            allow_regions: Some(strs(&["eu"])),
            allow_sites: Some(strs(&["a"])),
            max_cost_tier: Some("cheap".into()),
            custom: [("gpu".to_owned(), "h100".to_owned())].into(),
            on_empty: AplOnEmpty::Fallback,
            ..c()
        };
        assert_eq!(
            narrow_candidate_constraint(Some(&existing), &[step]).unwrap(),
            Some(CandidateConstraintExtension {
                allow_models: Some(strs(&["vllm/*"])),
                deny_models: strs(&["openai/*"]),
                allow_regions: Some(strs(&["eu"])),
                allow_sites: Some(strs(&["a"])),
                max_cost_tiers: strs(&["cheap"]),
                custom: [("gpu".to_owned(), "h100".to_owned())].into(),
                on_empty: OnEmpty::Fallback,
            })
        );
    }

    #[test]
    fn model_patterns_of_which_neither_is_narrower_leave_no_model() {
        for (first, second) in [("vllm/*", "*/llama-3"), ("vllm/a", "VLLM/a")] {
            let allow = |model: &str| CandidateConstraint {
                allow_models: Some(strs(&[model])),
                ..c()
            };
            let folded = fold(&[allow(first), allow(second)]);
            assert_eq!(folded.allow_models, Some(vec![]), "{first} and {second}");
        }
    }

    #[test]
    fn a_route_that_restricts_no_backend_leaves_the_existing_constraint_alone() {
        let existing = fold(&[CandidateConstraint {
            allow_regions: Some(strs(&["eu"])),
            ..c()
        }]);
        let credentials_only = CandidateConstraint {
            allow_credentials: Some(strs(&["openai"])),
            ..c()
        };
        for constraints in [vec![], vec![credentials_only]] {
            assert_eq!(
                narrow_candidate_constraint(Some(&existing), &constraints).unwrap(),
                None
            );
        }
    }

    #[test]
    fn an_empty_existing_constraint_does_not_tighten_on_empty() {
        let fallback = CandidateConstraint {
            allow_regions: Some(strs(&["eu"])),
            on_empty: AplOnEmpty::Fallback,
            ..c()
        };
        let existing = CandidateConstraintExtension::default();
        let narrowed = narrow_candidate_constraint(Some(&existing), &[fallback]).unwrap();
        assert_eq!(narrowed.map(|n| n.on_empty), Some(OnEmpty::Fallback));
    }

    #[test]
    fn an_existing_custom_label_conflicts_with_a_different_value() {
        let gpu = |model: &str| CandidateConstraint {
            custom: [("gpu".to_owned(), model.to_owned())].into(),
            ..c()
        };
        let existing = fold(&[gpu("h100")]);
        assert_eq!(
            narrow_candidate_constraint(Some(&existing), &[gpu("a100")]).unwrap_err(),
            ConstraintConflict {
                key: "gpu".into(),
                existing: "h100".into(),
                incoming: "a100".into(),
            }
        );
    }
}
