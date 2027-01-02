// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// CandidateConstraintExtension — the backend candidate constraint the
// APL `restrict` effect produces, carried as a typed extension slot.
//
// The policy engine (praxis-policy-apl-runtime) folds every `restrict` a request emitted
// into one of these and writes it into `Extensions.candidate_constraint`.
// The host router/load-balancer (Praxis's policy filter) reads it TYPED
// off `PipelineResult.modified_extensions` — the same in-process,
// type-shared channel `raw_credentials.delegated_tokens` rides — and
// narrows its candidate set accordingly. It is a routing directive, not
// an access decision: it never picks a backend and never allows/denies.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use tracing::warn;

/// What the host does when the constraint prunes every candidate.
///
/// The host — not PPE — makes the empty decision, since only it knows
/// which backends are actually reachable/healthy at selection time. The
/// choice rides out with the constraint. Fail-closed by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnEmpty {
    /// Reject the request (fail-closed). Correct for hard constraints
    /// like data sovereignty — never silently escape the region.
    #[default]
    Deny,
    /// Fall back to the unconstrained candidate set. Explicit opt-in for
    /// "prefer, but don't fail" cases.
    Fallback,
}

/// The folded, request-level backend constraint emitted by APL `restrict`
/// effects. One per request; the policy engine intersects every restrict
/// that fired into this single value (allow-sets narrow, deny/custom
/// grow, tier ceilings collect, `on_empty` takes the strictest). All
/// monotone — it can only shrink the eligible set.
///
/// Field shape mirrors the authoring form (`praxis_policy_apl_core::CandidateConstraint`)
/// with one divergence: `max_cost_tier` (one ceiling per restrict) folds
/// to `max_cost_tiers` (the *set* of ceilings). PPE cannot order tier
/// names — that ordering is host-owned — so it emits every ceiling and
/// the host requires `cost_tier ≤ all of them`, which is `≤ min` once the
/// host applies its own tier order.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CandidateConstraintExtension {
    /// Candidate `model` must be in this set (glob-matched). `None` = no
    /// model allow-list. `Some(empty)` means nothing qualifies → the
    /// host's `on_empty` fires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_models: Option<Vec<String>>,

    /// Candidate `model` must NOT match any of these (glob-matched).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_models: Vec<String>,

    /// Candidate `region` must be in this set (equality).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_regions: Option<Vec<String>>,

    /// Candidate `site` must be in this set (equality).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_sites: Option<Vec<String>>,

    /// Every `cost_tier` ceiling emitted, de-duplicated. The host
    /// requires `cost_tier ≤` **all** of these (== `≤ min` under the
    /// host's tier order). PPE never orders them itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub max_cost_tiers: Vec<String>,

    /// Arbitrary backend labels the candidate must carry, matched by
    /// plain equality (k8s `nodeSelector` semantics).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom: BTreeMap<String, String>,

    /// What the host does when the constraint leaves no eligible backend.
    #[serde(default)]
    pub on_empty: OnEmpty,
}

impl CandidateConstraintExtension {
    /// True when nothing is constrained (every field unset). `on_empty`
    /// is ignored — on its own it restricts nothing. The policy engine
    /// skips writing an empty constraint into the extension slot.
    pub fn is_empty(&self) -> bool {
        self.allow_models.is_none()
            && self.deny_models.is_empty()
            && self.allow_regions.is_none()
            && self.allow_sites.is_none()
            && self.max_cost_tiers.is_empty()
            && self.custom.is_empty()
    }

    /// The constraint that a backend meets only if it meets both.
    ///
    /// Allow-sets intersect, deny-sets, tier ceilings and `custom` labels add
    /// up, and `on_empty` takes the strictest. An empty constraint restricts
    /// nothing, so its `on_empty` does not count. Of two model patterns, the
    /// narrower is kept: `vllm/*` and `vllm/llama-3` give `vllm/llama-3`. Two that
    /// overlap only in part, such as `vllm/*` and `*/llama-3`, give nothing, since
    /// no single pattern stands for what they share.
    ///
    /// ```
    /// use praxis_policy_core::extensions::CandidateConstraintExtension;
    ///
    /// let regions = |names: &[&str]| CandidateConstraintExtension {
    ///     allow_regions: Some(names.iter().map(|&name| name.to_owned()).collect()),
    ///     ..Default::default()
    /// };
    /// let both = regions(&["eu", "us"]).intersect(&regions(&["eu", "ap"]));
    /// assert_eq!(both, Ok(regions(&["eu"])));
    /// ```
    ///
    /// # Errors
    ///
    /// Returns `ConstraintConflict` when the two require one `custom` label to
    /// hold different values, which no backend can meet.
    pub fn intersect(&self, other: &Self) -> Result<Self, ConstraintConflict> {
        let mut custom = self.custom.clone();
        for (key, incoming) in &other.custom {
            let existing = custom
                .entry(key.clone())
                .or_insert_with(|| incoming.clone());
            if existing != incoming {
                return Err(ConstraintConflict {
                    key: key.clone(),
                    existing: existing.clone(),
                    incoming: incoming.clone(),
                });
            }
        }
        let on_empty = match (self.is_empty(), other.is_empty()) {
            (true, _) => other.on_empty,
            (false, true) => self.on_empty,
            (false, false) => strictest(self.on_empty, other.on_empty),
        };
        Ok(Self {
            allow_models: common_patterns(self.allow_models.as_ref(), other.allow_models.as_ref()),
            deny_models: union(&self.deny_models, &other.deny_models),
            allow_regions: common(self.allow_regions.as_ref(), other.allow_regions.as_ref()),
            allow_sites: common(self.allow_sites.as_ref(), other.allow_sites.as_ref()),
            max_cost_tiers: union(&self.max_cost_tiers, &other.max_cost_tiers),
            custom,
            on_empty,
        })
    }

    /// This constraint, narrowed by what a plugin returned. One that was
    /// returned as it was stays as it was written.
    ///
    /// When the two contradict each other, no backend qualifies and the host
    /// must refuse, whatever `on_empty` said.
    pub(crate) fn narrowed_by(&self, returned: &Self) -> Self {
        if self == returned {
            return self.clone();
        }
        self.intersect(returned).unwrap_or_else(|conflict| {
            warn!(
                label = %conflict.key,
                "a plugin requires another value of a backend label than an \
                 earlier constraint, so no backend qualifies"
            );
            Self {
                allow_models: Some(Vec::new()),
                on_empty: OnEmpty::Deny,
                ..self.clone()
            }
        })
    }

    /// Does `backend` satisfy this constraint? This is the executable half
    /// of the seam contract — the host router (Praxis) calls
    /// it per candidate to prune its eligible set, instead of
    /// reimplementing the matcher. All field semantics live here, once:
    ///
    /// - `allow_models` / `deny_models` — **glob** against the `model`
    ///   label (`anthropic/*`), not equality.
    /// - `allow_regions` / `allow_sites` — set membership (equality) on
    ///   the `region` / `site` labels.
    /// - `max_cost_tiers` — the `cost_tier` label must be `≤` **every**
    ///   ceiling. `tier_rank` maps a tier name to its order (lower =
    ///   cheaper); **the host owns that ordering** — the algorithm is
    ///   ours, the vocabulary is theirs. `≤ every ceiling` is `≤ min`.
    /// - `custom` — the backend must carry every label with an equal value.
    ///
    /// **Fail-closed** throughout: a constrained attribute the backend
    /// lacks (no `model` label under an `allow_models`, no `cost_tier`
    /// under a ceiling, an unrankable tier) excludes the backend rather
    /// than matching it. An empty constraint accepts everything.
    ///
    /// This is per-backend and does **not** apply `on_empty` — that is the
    /// caller's decision once it knows the surviving set is empty (only
    /// the router knows reachability). See [`Self::on_empty`].
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use praxis_policy_core::extensions::routing::CandidateConstraintExtension;
    ///
    /// let c = CandidateConstraintExtension {
    ///     allow_regions: Some(vec!["eu".into()]),
    ///     ..Default::default()
    /// };
    /// let eu: BTreeMap<String, String> = [("region".into(), "eu".into())].into();
    /// let us: BTreeMap<String, String> = [("region".into(), "us".into())].into();
    /// assert!(c.accepts(&eu, |_| None));
    /// assert!(!c.accepts(&us, |_| None));
    /// ```
    pub fn accepts(
        &self,
        backend: &impl BackendLabels,
        tier_rank: impl Fn(&str) -> Option<u32>,
    ) -> bool {
        // allow_models: the model must glob-match at least one pattern.
        if let Some(allow) = &self.allow_models {
            match backend.label(LABEL_MODEL) {
                Some(m) if allow.iter().any(|pat| glob_match(pat, m)) => {},
                _ => return false,
            }
        }
        // deny_models: the model must not glob-match any pattern.
        if let Some(m) = backend.label(LABEL_MODEL)
            && self.deny_models.iter().any(|pat| glob_match(pat, m))
        {
            return false;
        }
        // allow_regions / allow_sites: equality set membership.
        if let Some(allow) = &self.allow_regions {
            match backend.label(LABEL_REGION) {
                Some(r) if allow.iter().any(|x| x == r) => {},
                _ => return false,
            }
        }
        if let Some(allow) = &self.allow_sites {
            match backend.label(LABEL_SITE) {
                Some(s) if allow.iter().any(|x| x == s) => {},
                _ => return false,
            }
        }
        // max_cost_tiers: cost_tier must rank ≤ every ceiling.
        if !self.max_cost_tiers.is_empty() {
            let Some(bt) = backend.label(LABEL_COST_TIER) else {
                return false;
            };
            let Some(backend_rank) = tier_rank(bt) else {
                return false; // unrankable backend tier — fail closed
            };
            for ceiling in &self.max_cost_tiers {
                match tier_rank(ceiling) {
                    Some(ceiling_rank) if backend_rank <= ceiling_rank => {},
                    _ => return false, // exceeds ceiling, or ceiling unrankable
                }
            }
        }
        // custom: every required label present with an equal value.
        for (k, v) in &self.custom {
            match backend.label(k) {
                Some(bv) if bv == v => {},
                _ => return false,
            }
        }
        true
    }
}

/// Two constraints require the same `custom` label to equal two different
/// values, and no backend can satisfy both. The route handler maps this to a
/// fail-closed deny (never silently drops a requirement).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstraintConflict {
    /// The custom key two constraints disagree on.
    pub key: String,
    /// The value already required.
    pub existing: String,
    /// The conflicting value.
    pub incoming: String,
}

impl std::fmt::Display for ConstraintConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "conflicting `restrict` custom label `{}`: `{}` vs `{}` \
             (no backend can be both)",
            self.key, self.existing, self.incoming
        )
    }
}

/// The stricter of two `on_empty` policies — `Deny` beats `Fallback`.
fn strictest(a: OnEmpty, b: OnEmpty) -> OnEmpty {
    match (a, b) {
        (OnEmpty::Fallback, OnEmpty::Fallback) => OnEmpty::Fallback,
        _ => OnEmpty::Deny,
    }
}

/// The values both allow-sets hold, sorted and de-duplicated. `None` allows
/// every value. An empty result is kept: it means that nothing qualifies.
fn common(a: Option<&Vec<String>>, b: Option<&Vec<String>>) -> Option<Vec<String>> {
    let (Some(a), Some(b)) = (a, b) else {
        return a.or(b).map(|only| union(only, &[]));
    };
    Some(
        union(a, &[])
            .into_iter()
            .filter(|v| b.contains(v))
            .collect(),
    )
}

/// The patterns of either allow-set that one of the other covers, sorted and
/// de-duplicated. `None` allows every model.
fn common_patterns(a: Option<&Vec<String>>, b: Option<&Vec<String>>) -> Option<Vec<String>> {
    let (Some(a), Some(b)) = (a, b) else {
        return common(a, b);
    };
    // The `*` in the pattern to cover is a character here. One that covers it takes
    // that character with a `*` of its own, which takes any other text as well.
    let covered = |pattern: &String, by: &[String]| by.iter().any(|glob| glob_match(glob, pattern));
    let mut kept = union(a, b);
    kept.retain(|pattern| covered(pattern, a) && covered(pattern, b));
    Some(kept)
}

/// The values either list holds, sorted and de-duplicated.
fn union(a: &[String], b: &[String]) -> Vec<String> {
    let all: BTreeSet<&String> = a.iter().chain(b).collect();
    all.into_iter().cloned().collect()
}

/// Capability a plugin must hold to create or narrow the
/// [`CandidateConstraintExtension`] slot (`Extensions.candidate_constraint`).
///
/// The slot is the policy engine's routing *output*: the APL engine holds
/// this capability intrinsically (emitting the constraint is its own job,
/// like taints), and any other plugin that alters the slot by value without
/// holding it has its extension modifications rejected by the executor —
/// so a downstream plugin cannot overwrite, remove, or forge the policy
/// engine's constraint. What a holder returns is folded onto the constraint in
/// the slot ([`CandidateConstraintExtension::intersect`]), so no writer can
/// weaken another's. Only if every constraint that limits something says
/// [`OnEmpty::Fallback`] may the host still use any backend once none is left.
/// A holder that leaves the slot untouched always passes. Read access is
/// ungated in v1 (the host consumes the constraint after the pipeline, not
/// through a filtered plugin view).
pub const CAP_WRITE_CANDIDATE_CONSTRAINT: &str = "write_candidate_constraint";

/// Internal framework authority to narrow the request's credential set.
///
/// Honored only for a handler registered through
/// `PolicyEngine::annotate_route`; naming it in a plugin's configuration grants
/// nothing.
#[doc(hidden)]
pub const CAP_FRAMEWORK_NARROW_CREDENTIALS: &str = "__framework_narrow_credentials";

/// The declared secrets policy lets this request bind as its routed credential.
///
/// Written by APL `restrict` effects and read when the engine builds a
/// credential plan. An empty set allows none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialConstraintExtension {
    allowed: BTreeSet<String>,
}

impl CredentialConstraintExtension {
    /// Allow only these declared secrets.
    ///
    /// ```
    /// use praxis_policy_core::extensions::CredentialConstraintExtension;
    ///
    /// let basic = CredentialConstraintExtension::new(["openai", "anthropic"]);
    /// let narrowed = basic.intersect(&CredentialConstraintExtension::new(["openai", "other"]));
    /// assert!(narrowed.allows("openai"));
    /// assert!(!narrowed.allows("other"));
    /// ```
    pub fn new<S: Into<String>>(allowed: impl IntoIterator<Item = S>) -> Self {
        Self {
            allowed: allowed.into_iter().map(Into::into).collect(),
        }
    }

    /// Whether this request may bind a declared secret.
    #[must_use]
    pub fn allows(&self, secret: &str) -> bool {
        self.allowed.contains(secret)
    }

    /// The secrets both sets allow.
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        Self {
            allowed: self.allowed.intersection(&other.allowed).cloned().collect(),
        }
    }
}

/// Well-known backend label keys the typed constraint fields match
/// against. Everything else in a backend's label set is `custom`.
pub const LABEL_MODEL: &str = "model";
/// Backend label naming its region.
pub const LABEL_REGION: &str = "region";
/// Backend label naming its site.
pub const LABEL_SITE: &str = "site";
/// Backend label naming its cost tier.
pub const LABEL_COST_TIER: &str = "cost_tier";

/// A backend's labels, looked up by key — the input to
/// [`CandidateConstraintExtension::accepts`]. Implemented for the standard
/// string maps; a host whose backend labels live elsewhere implements it
/// directly (one method, no allocation).
pub trait BackendLabels {
    /// The value of label `key`, or `None` if the backend has no such label.
    fn label(&self, key: &str) -> Option<&str>;
}

impl BackendLabels for BTreeMap<String, String> {
    fn label(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
}

impl BackendLabels for HashMap<String, String> {
    fn label(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
}

/// Match `text` against a glob `pattern` where `*` matches any run of
/// characters (including empty). No other metacharacters — model ids are
/// the use case (`anthropic/*`, `*/claude-sonnet-4`, `vllm/*`). Operates
/// on bytes (model ids are ASCII); linear time with single-star backtrack.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0_usize, 0_usize);
    // Backtrack point: the last `*` seen and the text index to resume from.
    let mut star: Option<usize> = None;
    let mut resume = 0_usize;
    while ti < t.len() {
        match (p.get(pi), t.get(ti)) {
            // A wildcard. Ordered first, since a `*` in the text is a character
            // like any other.
            (Some(&b'*'), _) => {
                star = Some(pi);
                resume = ti;
                pi += 1; // try matching `*` against zero chars first
            },
            (Some(pb), Some(tb)) if pb == tb => {
                pi += 1;
                ti += 1;
            },
            // Mismatch, or pattern exhausted with text remaining.
            _ => match star {
                // Let the last `*` swallow one more char.
                Some(s) => {
                    pi = s + 1;
                    resume += 1;
                    ti = resume;
                },
                None => return false,
            },
        }
    }
    // Trailing `*`s match the empty remainder.
    while p.get(pi) == Some(&b'*') {
        pi += 1;
    }
    pi == p.len()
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
    fn is_empty_true_for_default() {
        assert!(CandidateConstraintExtension::default().is_empty());
    }

    #[test]
    fn is_empty_ignores_on_empty() {
        let c = CandidateConstraintExtension {
            on_empty: OnEmpty::Fallback,
            ..Default::default()
        };
        assert!(c.is_empty());
    }

    #[test]
    fn empty_intersection_is_not_empty() {
        // Some([]) is a real (impossible) constraint, not "unset".
        let c = CandidateConstraintExtension {
            allow_regions: Some(vec![]),
            ..Default::default()
        };
        assert!(!c.is_empty());
    }

    #[test]
    fn json_omits_empty_fields() {
        let c = CandidateConstraintExtension {
            allow_regions: Some(vec!["eu".into()]),
            ..Default::default()
        };
        let json = serde_json::to_value(&c).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "allow_regions": ["eu"], "on_empty": "deny" })
        );
    }

    #[test]
    fn json_roundtrips() {
        let c = CandidateConstraintExtension {
            allow_models: Some(vec!["vllm/*".into()]),
            deny_models: vec!["openai/*".into()],
            max_cost_tiers: vec!["cheap".into(), "standard".into()],
            custom: [("gpu".to_owned(), "h100".to_owned())].into(),
            on_empty: OnEmpty::Fallback,
            ..Default::default()
        };
        let back: CandidateConstraintExtension =
            serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(c, back);
    }

    // ----- intersect -----

    /// Every two fields are limited together, so that a limit on one cannot
    /// loosen the other unseen.
    #[test]
    fn a_backend_meets_a_narrowed_constraint_if_it_meets_both() {
        type Backend = BTreeMap<String, String>;
        type Limit = fn(&mut CandidateConstraintExtension, Vec<String>);
        // A label, the values that backends have, the values that limits name,
        // and the limit.
        type Field = (&'static str, [&'static str; 2], [&'static str; 2], Limit);
        let fields: [Field; 7] = [
            (LABEL_MODEL, ["m1", "m2"], ["m1", "m*"], |c, v| {
                c.allow_models = Some(v);
            }),
            (LABEL_MODEL, ["m1", "m2"], ["m*", "m2"], |c, v| {
                c.deny_models = v;
            }),
            (LABEL_REGION, ["eu", "us"], ["eu", "us"], |c, v| {
                c.allow_regions = Some(v);
            }),
            (LABEL_SITE, ["a", "b"], ["a", "b"], |c, v| {
                c.allow_sites = Some(v);
            }),
            (LABEL_COST_TIER, ["low", "high"], ["low", "high"], |c, v| {
                c.max_cost_tiers = v;
            }),
            ("gpu", ["a100", "h100"], ["a100", "h100"], |c, v| {
                c.custom
                    .extend(v.into_iter().map(|v| ("gpu".to_owned(), v)));
            }),
            ("zone", ["z1", "z2"], ["z1", "z2"], |c, v| {
                c.custom
                    .extend(v.into_iter().map(|v| ("zone".to_owned(), v)));
            }),
        ];
        // No limit on the field, or one that names no value, either or both.
        let limit = |c: &mut _, (_, _, named, limit): Field, pick: usize| {
            let names = [None, Some(0..0), Some(0..1), Some(1..2), Some(0..2)][pick].clone();
            if let Some(names) = names {
                limit(
                    c,
                    named[names].iter().map(|&name| name.to_owned()).collect(),
                );
            }
        };
        let constraints = |one: Field, two: Field| -> Vec<CandidateConstraintExtension> {
            (0..50_usize)
                .map(|n| {
                    let mut c = CandidateConstraintExtension::default();
                    limit(&mut c, one, n % 5);
                    limit(&mut c, two, n / 5 % 5);
                    if n >= 25 {
                        c.on_empty = OnEmpty::Fallback;
                    }
                    c
                })
                .collect()
        };
        // Each label has either value, or is missing.
        let backends = |one: Field, two: Field| -> Vec<Backend> {
            let label = |(label, values, ..): Field, pick: usize| {
                values
                    .get(pick)
                    .map(|&value| (label.to_owned(), value.to_owned()))
            };
            (0..9_usize)
                .map(|n| label(one, n % 3).into_iter().chain(label(two, n / 3)))
                .map(Iterator::collect)
                .collect()
        };
        // Asks no code under test what counts as a limit.
        let refuses = |c: &CandidateConstraintExtension| {
            let no_limits = CandidateConstraintExtension {
                on_empty: c.on_empty,
                ..Default::default()
            };
            *c != no_limits && c.on_empty == OnEmpty::Deny
        };
        // Either tier may be the cheaper one.
        let accepts = |c: &CandidateConstraintExtension, backend: &Backend, cheaper: &str| {
            let known = |tier: &str| ["low", "high"].contains(&tier);
            c.accepts(backend, |tier| {
                known(tier).then_some(u32::from(tier != cheaper))
            })
        };

        for (i, &one) in fields.iter().enumerate() {
            for &two in &fields[i + 1..] {
                let constraints = constraints(one, two);
                let backends = backends(one, two);
                for (a, b) in constraints
                    .iter()
                    .flat_map(|a| constraints.iter().map(move |b| (a, b)))
                {
                    let both = a.narrowed_by(b);
                    let again = both.narrowed_by(b);
                    assert!(
                        refuses(&both) || !refuses(a) && !refuses(b),
                        "{a:?} and {b:?} may fall back"
                    );
                    // `on_empty` says nothing in a constraint without limits.
                    if !both.is_empty() {
                        assert_eq!(a.intersect(b).ok(), b.intersect(a).ok(), "{a:?} and {b:?}");
                    }
                    for (backend, cheaper) in backends
                        .iter()
                        .flat_map(|backend| ["low", "high"].map(|cheaper| (backend, cheaper)))
                    {
                        let meets_both =
                            accepts(a, backend, cheaper) && accepts(b, backend, cheaper);
                        let meets_narrowed = accepts(&both, backend, cheaper);
                        assert_eq!(meets_narrowed, meets_both, "{backend:?}: {a:?} and {b:?}");
                        assert!(
                            meets_both || !accepts(&again, backend, cheaper),
                            "{backend:?}: {a:?}, then {b:?} twice"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn the_narrower_of_two_model_patterns_is_kept() {
        let models = |names: &[&str]| CandidateConstraintExtension {
            allow_models: Some(names.iter().map(|&name| name.to_owned()).collect()),
            ..Default::default()
        };
        for (one, two, kept) in [
            (
                &["vllm/*"][..],
                &["vllm/llama-3"][..],
                &["vllm/llama-3"][..],
            ),
            (&["vllm/*"], &["vllm/*-8b"], &["vllm/*-8b"]),
            (&["*"], &["vllm/*", "a/b"], &["a/b", "vllm/*"]),
            (&["vllm/*", "a/*"], &["a/b", "c/d"], &["a/b"]),
            (&["vllm/*"], &["vllm/*"], &["vllm/*"]),
            (&["vllm/llama-3"], &["vllm/llama-4"], &[]),
            // What these share needs a pattern that neither names.
            (&["vllm/*"], &["*/llama-3"], &[]),
        ] {
            for (one, two) in [(one, two), (two, one)] {
                assert_eq!(
                    models(one).intersect(&models(two)),
                    Ok(models(kept)),
                    "{one:?} and {two:?}"
                );
            }
        }
    }

    // ----- glob_match -----

    #[test]
    fn glob_exact_and_star() {
        assert!(glob_match("anthropic/claude-4", "anthropic/claude-4"));
        assert!(!glob_match("anthropic/claude-4", "anthropic/claude-5"));
        assert!(glob_match("*", "anything/at-all"));
        assert!(glob_match("*", ""));
    }

    #[test]
    fn glob_prefix_suffix_middle() {
        assert!(glob_match("anthropic/*", "anthropic/claude-sonnet-4"));
        assert!(!glob_match("anthropic/*", "openai/gpt-4"));
        assert!(glob_match("*/claude-sonnet-4", "anthropic/claude-sonnet-4"));
        assert!(glob_match("anthropic/*-4", "anthropic/claude-sonnet-4"));
        assert!(!glob_match("anthropic/*-4", "anthropic/claude-sonnet-5"));
    }

    #[test]
    fn glob_star_matches_empty_run() {
        assert!(glob_match("vllm/*", "vllm/"));
        assert!(glob_match("a*b*c", "abc"));
        assert!(glob_match("a*b*c", "axxbxxc"));
        assert!(!glob_match("a*b*c", "axxb")); // missing trailing c
    }

    #[test]
    fn a_star_in_the_text_is_a_character_like_any_other() {
        assert!(glob_match("vllm/*", "vllm/*-8b"));
        assert!(glob_match("a*b", "a*xb"));
        assert!(!glob_match("vllm/llama", "vllm/*"));
    }

    // ----- accepts -----

    fn backend(pairs: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// cheap < standard < premium.
    fn rank(t: &str) -> Option<u32> {
        match t {
            "cheap" => Some(0),
            "standard" => Some(1),
            "premium" => Some(2),
            _ => None,
        }
    }

    #[test]
    fn empty_constraint_accepts_everything() {
        let c = CandidateConstraintExtension::default();
        assert!(c.accepts(&backend(&[("region", "eu")]), rank));
        assert!(c.accepts(&backend(&[]), rank));
    }

    #[test]
    fn allow_models_globs() {
        let c = CandidateConstraintExtension {
            allow_models: Some(vec!["anthropic/*".into(), "vllm/*".into()]),
            ..Default::default()
        };
        assert!(c.accepts(&backend(&[("model", "anthropic/claude-4")]), rank));
        assert!(c.accepts(&backend(&[("model", "vllm/llama")]), rank));
        assert!(!c.accepts(&backend(&[("model", "openai/gpt-4")]), rank));
        // No model label under an allow_models → excluded (fail-closed).
        assert!(!c.accepts(&backend(&[("region", "eu")]), rank));
    }

    #[test]
    fn deny_models_globs() {
        let c = CandidateConstraintExtension {
            deny_models: vec!["openai/*".into()],
            ..Default::default()
        };
        assert!(!c.accepts(&backend(&[("model", "openai/gpt-4")]), rank));
        assert!(c.accepts(&backend(&[("model", "anthropic/claude-4")]), rank));
        // No model label → not denied → passes.
        assert!(c.accepts(&backend(&[("region", "eu")]), rank));
    }

    #[test]
    fn allow_regions_equality() {
        let c = CandidateConstraintExtension {
            allow_regions: Some(vec!["eu".into()]),
            ..Default::default()
        };
        assert!(c.accepts(&backend(&[("region", "eu")]), rank));
        assert!(!c.accepts(&backend(&[("region", "us")]), rank));
        assert!(!c.accepts(&backend(&[]), rank)); // no region → excluded
    }

    #[test]
    fn max_cost_tiers_ceiling() {
        let c = CandidateConstraintExtension {
            max_cost_tiers: vec!["standard".into()],
            ..Default::default()
        };
        assert!(c.accepts(&backend(&[("cost_tier", "cheap")]), rank)); // 0 <= 1
        assert!(c.accepts(&backend(&[("cost_tier", "standard")]), rank)); // 1 <= 1
        assert!(!c.accepts(&backend(&[("cost_tier", "premium")]), rank)); // 2 > 1
        assert!(!c.accepts(&backend(&[]), rank)); // no cost_tier → excluded
    }

    #[test]
    fn max_cost_tiers_multiple_is_the_min() {
        // Backend must be ≤ every ceiling → ≤ min(cheap, standard) = cheap.
        let c = CandidateConstraintExtension {
            max_cost_tiers: vec!["cheap".into(), "standard".into()],
            ..Default::default()
        };
        assert!(c.accepts(&backend(&[("cost_tier", "cheap")]), rank));
        assert!(!c.accepts(&backend(&[("cost_tier", "standard")]), rank)); // > cheap
    }

    #[test]
    fn unrankable_tier_fails_closed() {
        let c = CandidateConstraintExtension {
            max_cost_tiers: vec!["standard".into()],
            ..Default::default()
        };
        // Backend tier the host can't rank → excluded, not matched.
        assert!(!c.accepts(&backend(&[("cost_tier", "mystery")]), rank));
    }

    #[test]
    fn unrankable_ceiling_fails_closed() {
        // The *ceiling* itself (the policy value, e.g. a typo'd or
        // host-unknown `max_cost_tier`) is unrankable. `accepts` must reject
        // rather than silently drop the ceiling and admit a rankable backend.
        let c = CandidateConstraintExtension {
            max_cost_tiers: vec!["mystery".into()],
            ..Default::default()
        };
        // Backend tier is perfectly rankable; only the ceiling is not.
        assert!(!c.accepts(&backend(&[("cost_tier", "cheap")]), rank));
    }

    #[test]
    fn custom_labels_equality() {
        let c = CandidateConstraintExtension {
            custom: [("gpu".to_owned(), "h100".to_owned())].into(),
            ..Default::default()
        };
        assert!(c.accepts(&backend(&[("gpu", "h100")]), rank));
        assert!(!c.accepts(&backend(&[("gpu", "a100")]), rank)); // wrong value
        assert!(!c.accepts(&backend(&[("region", "eu")]), rank)); // label absent
    }

    #[test]
    fn all_fields_must_pass_together() {
        let c = CandidateConstraintExtension {
            allow_regions: Some(vec!["eu".into()]),
            deny_models: vec!["openai/*".into()],
            max_cost_tiers: vec!["standard".into()],
            custom: [("gpu".to_owned(), "h100".to_owned())].into(),
            ..Default::default()
        };
        // Satisfies everything.
        assert!(c.accepts(
            &backend(&[
                ("region", "eu"),
                ("model", "anthropic/claude-4"),
                ("cost_tier", "cheap"),
                ("gpu", "h100"),
            ]),
            rank
        ));
        // One field off (region) → rejected.
        assert!(!c.accepts(
            &backend(&[
                ("region", "us"),
                ("model", "anthropic/claude-4"),
                ("cost_tier", "cheap"),
                ("gpu", "h100"),
            ]),
            rank
        ));
    }

    #[test]
    fn accepts_works_with_hashmap_labels() {
        let c = CandidateConstraintExtension {
            allow_regions: Some(vec!["eu".into()]),
            ..Default::default()
        };
        let labels: std::collections::HashMap<String, String> =
            [("region".to_owned(), "eu".to_owned())].into();
        assert!(c.accepts(&labels, rank));
    }
}
