// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Which route governs a request when several match.
//!
//! `plumbing::fit` says whether a route matches and how closely. Verus proves
//! that [`choose`] takes the closest one, in the order that the HTTP routing
//! guide documents.

mod plumbing;
#[cfg(verus)]
mod proofs;
#[cfg(verus)]
mod trusted;

#[cfg(verus)]
use proofs::{
    adds_up, choice, comes_first, fit_of, goes_by_path, in_range, is_path, name_of,
    the_scores_follow_the_documented_order, what_beats_the_first_beats_the_rest,
};
#[cfg(verus)]
use vstd::prelude::*;

use super::{MatchedRoute, RouteEntry, RouteQuery};

/// Specificity scores for route matching.
#[cfg_attr(verus, verus_verify)]
const SPECIFICITY_EXACT_NAME: usize = 1000;
#[cfg_attr(verus, verus_verify)]
const SPECIFICITY_NAME_LIST: usize = 500;
#[cfg_attr(verus, verus_verify)]
const SPECIFICITY_GLOB: usize = 300;
#[cfg_attr(verus, verus_verify)]
const SPECIFICITY_WILDCARD: usize = 0;

/// Specificity for an `http:` selector. An `http:` route only ever competes
/// with other `http:` routes, so paths order on their own scale and the name
/// buckets above are left alone.
///
/// An exact path outranks every prefix, however long, and among prefixes the
/// longer one wins. The per-character weight sits above the scope and `method:`
/// bonuses so prefix length decides before any tiebreaker does.
#[cfg_attr(verus, verus_verify)]
pub(super) const SPECIFICITY_EXACT_PATH: usize = usize::MAX / 2;
#[cfg_attr(verus, verus_verify)]
pub(super) const SPECIFICITY_PATH_PREFIX_STEP: usize = 1000;

/// The bonus a one-method `method:` narrowing adds to whatever the path scored,
/// and the ceiling of the whole method bonus. Each further method the selector
/// names gives one back, so the narrower of two selectors on one path wins.
///
/// It sits below the per-character prefix weight, so it breaks a tie within one
/// path without reordering two different paths, and below
/// [`SPECIFICITY_SCOPE_MATCH`], so a scoped route keeps winning its own scope.
#[cfg_attr(verus, verus_verify)]
const SPECIFICITY_METHOD_NARROWED: usize = 50;

/// The bonus a route scores for declaring the request's scope. Above the whole
/// method bonus, so a scoped broad route wins its own scope against a
/// method-narrowed global one on the same path.
#[cfg_attr(verus, verus_verify)]
pub(super) const SPECIFICITY_SCOPE_MATCH: usize = 100;

/// How a route's selector matches the request's name or path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(super) enum SelectorFit {
    /// A declared path that equals the request's path.
    ExactPath,
    /// A path prefix of this length, as [`super::path_prefix_specificity`]
    /// counts it.
    PathPrefix(usize),
    /// One name without a wildcard.
    ExactName,
    /// A list with the request's name in it.
    NameList,
    /// A pattern.
    Glob,
    /// `*` alone.
    AnyName,
}

/// How closely a route that matches describes the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(super) struct Fit {
    /// How the selector matches.
    pub(super) selector: SelectorFit,
    /// Whether the route declares the request's scope.
    pub(super) scoped: bool,
    /// How many methods the route narrows to, or `None` if it takes any.
    pub(super) methods: Option<usize>,
    /// How many header conditions the route has.
    pub(super) headers: usize,
    /// How many of them compare the whole value.
    pub(super) exact_headers: usize,
}

/// A score that orders the routes that match one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus, verus_verify(external_derive))]
pub(super) struct RouteSpecificity {
    pub(super) existing: usize,
    pub(super) header_count: usize,
    pub(super) exact_header_count: usize,
}

impl RouteSpecificity {
    #[cfg_attr(verus, verus_spec(result =>
        ensures
            result == self.above(other),
    ))]
    fn outranks(self, other: Self) -> bool {
        if self.existing != other.existing {
            return self.existing > other.existing;
        }
        if self.header_count != other.header_count {
            return self.header_count > other.header_count;
        }
        self.exact_header_count > other.exact_header_count
    }
}

/// The best matching route, with the name it resolved to. The first declared
/// breaks a tie.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        result is None <==> forall|i: int| 0 <= i < routes@.len() ==> fit_of(#[trigger] routes@[i], query) is None,
        result is Some ==> exists|i: int| 0 <= i < routes@.len() && fit_of(#[trigger] routes@[i], query) is Some
            && *result->0.route == routes@[i] && result->0.name@ == name_of(routes@[i], query),
        result is Some && in_range(routes@, query) ==> exists|i: int| #[trigger] choice(routes@, query, i)
            && *result->0.route == routes@[i] && result->0.name@ == name_of(routes@[i], query),
))]
pub(super) fn choose<'a>(
    routes: &'a [RouteEntry],
    query: RouteQuery<'_>,
) -> Option<MatchedRoute<'a>> {
    let mut best: Option<(RouteSpecificity, MatchedRoute<'a>)> = None;
    #[cfg(verus)]
    proof_decl! {
        let ghost mut at: int = 0;
    }
    let mut next = 0;
    #[cfg_attr(verus, verus_spec(
        invariant
            next <= routes.len(),
            forall|i: int| 0 <= i < next && fit_of(#[trigger] routes@[i], query) is Some
                ==> is_path(fit_of(routes@[i], query)->0.selector) == goes_by_path(query),
            best is None ==> forall|i: int| 0 <= i < next ==> fit_of(#[trigger] routes@[i], query) is None,
            best is Some ==> {
                &&& 0 <= at < next
                &&& fit_of(routes@[at], query) is Some
                &&& adds_up((best->0).0, fit_of(routes@[at], query)->0)
                &&& *(best->0).1.route == routes@[at]
                &&& (best->0).1.name@ == name_of(routes@[at], query)
                &&& in_range(routes@, query) ==> choice(routes@.take(next as int), query, at)
            },
        ensures
            next == routes.len(),
        decreases routes.len() - next,
    ))]
    while let Some(route) = routes.get(next) {
        next += 1;
        let Some((fit, name)) = plumbing::fit(route, query) else {
            continue;
        };
        let specificity = specificity(fit);
        let wins = match &best {
            Some((standing, _)) => specificity.outranks(*standing),
            None => true,
        };
        #[cfg(verus)]
        proof! {
            if in_range(routes@, query) && best is Some {
                let before = fit_of(routes@[at], query)->0;
                the_scores_follow_the_documented_order(specificity, fit, (best->0).0, before);
                assert forall|j: int| 0 <= j < next - 1 && fit_of(#[trigger] routes@[j], query) is Some && comes_first(fit, before)
                    implies comes_first(fit, fit_of(routes@[j], query)->0) by {
                    assert(routes@.take(next - 1)[j] == routes@[j]);
                    what_beats_the_first_beats_the_rest(fit, before, fit_of(routes@[j], query)->0);
                }
                assert forall|j: int| 0 <= j < next - 1 && fit_of(#[trigger] routes@.take(next as int)[j], query) is Some
                    && !wins implies !comes_first(fit_of(routes@.take(next as int)[j], query)->0, before) by {
                    assert(routes@.take(next - 1)[j] == routes@.take(next as int)[j]);
                }
            }
        }
        if wins {
            best = Some((specificity, MatchedRoute { route, name }));
            #[cfg(verus)]
            proof! {
                at = next as int - 1;
            }
        }
    }
    #[cfg(verus)]
    proof! {
        assert(routes@.take(next as int) == routes@);
    }
    let (_, matched) = best?;
    Some(matched)
}

/// The score of a route that matches.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        adds_up(result, fit),
))]
fn specificity(fit: Fit) -> RouteSpecificity {
    let path = selector_score(fit.selector).saturating_add(method_bonus(fit.methods));
    let scope = if fit.scoped {
        SPECIFICITY_SCOPE_MATCH
    } else {
        0
    };
    RouteSpecificity {
        existing: path.saturating_add(scope),
        header_count: fit.headers,
        exact_header_count: fit.exact_headers,
    }
}

#[cfg_attr(verus, verus_spec(result =>
    ensures
        result == proofs::selector_points(selector),
))]
fn selector_score(selector: SelectorFit) -> usize {
    match selector {
        SelectorFit::ExactPath => SPECIFICITY_EXACT_PATH,
        SelectorFit::PathPrefix(length) => length.saturating_mul(SPECIFICITY_PATH_PREFIX_STEP),
        SelectorFit::ExactName => SPECIFICITY_EXACT_NAME,
        SelectorFit::NameList => SPECIFICITY_NAME_LIST,
        SelectorFit::Glob => SPECIFICITY_GLOB,
        SelectorFit::AnyName => SPECIFICITY_WILDCARD,
    }
}

/// The bonus a `method:` narrowing adds to whatever the path scored, scaled by
/// how many methods it names so the narrower of two selectors on one path wins.
/// One method takes the whole [`SPECIFICITY_METHOD_NARROWED`] and each further
/// method gives one back, with a floor of 1 so any narrowing still outranks
/// none. The gateway's own router orders routes by
/// `(is_exact, path_len, constraint_count)`, so counting the constraint rather
/// than noting its presence is how the router itself breaks this tie.
///
/// The floor makes a pathologically long method list score 1 rather than wrap
/// past an unnarrowed route, and the ceiling keeps the whole range under
/// [`SPECIFICITY_SCOPE_MATCH`] and far under
/// [`SPECIFICITY_PATH_PREFIX_STEP`].
#[cfg_attr(verus, verus_spec(result =>
    ensures
        result == proofs::method_points(methods),
))]
pub(super) fn method_bonus(methods: Option<usize>) -> usize {
    match methods {
        None => 0,
        Some(count) if count < SPECIFICITY_METHOD_NARROWED => {
            SPECIFICITY_METHOD_NARROWED.saturating_sub(count.saturating_sub(1))
        },
        Some(_) => 1,
    }
}

/// The part of a route's score that comes before its header conditions.
#[cfg(test)]
pub(super) fn score(route: &RouteEntry, query: RouteQuery<'_>) -> Option<usize> {
    plumbing::fit(route, query).map(|(fit, _)| specificity(fit).existing)
}

#[cfg(test)]
#[allow(clippy::expect_used, reason = "tests")]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const HTTP: Fit = Fit {
        selector: SelectorFit::ExactPath,
        scoped: false,
        methods: None,
        headers: 0,
        exact_headers: 0,
    };

    fn fit_of(route: &str, query: RouteQuery<'_>) -> Option<(Fit, String)> {
        let yaml = format!("engine_settings: {{ dispatch: policy }}\nroutes:\n  - {route}\n");
        let config = crate::config::parse_config(&yaml).expect("a route");
        plumbing::fit(config.routes.first().expect("one route"), query)
    }

    #[test]
    fn an_http_route_fits_the_requests_it_describes() {
        let prefix = |length| Fit {
            selector: SelectorFit::PathPrefix(length),
            ..HTTP
        };
        for (selector, path, expected) in [
            ("{ path: /a/b }", "/a/b", Some(HTTP)),
            ("[/x, /a/b]", "/a/b", Some(HTTP)),
            ("{ path: /a/b }", "/a/b/", None),
            ("{ path: /a/b }", "/a", None),
            ("{ path_prefix: / }", "/a/b", Some(prefix(1))),
            ("{ path_prefix: /a }", "/a/b", Some(prefix(2))),
            ("{ path_prefix: /a/ }", "/a", Some(prefix(2))),
            ("{ path_prefix: /a/b }", "/a/b", Some(prefix(4))),
            ("{ path_prefix: /a }", "/ab", None),
            ("{ path_prefix: / }", "*", None),
            (
                "{ path_prefix: /a, method: get }",
                "/a",
                Some(Fit {
                    methods: Some(1),
                    ..prefix(2)
                }),
            ),
            (
                "{ path: /a, method: [GET, POST, get] }",
                "/a",
                Some(Fit {
                    methods: Some(2),
                    ..HTTP
                }),
            ),
            ("{ path: /a, method: POST }", "/a", None),
        ] {
            let found = fit_of(
                &format!("http: {selector}"),
                RouteQuery::http(path, Some("GET")),
            );
            assert_eq!(found.map(|(fit, _)| fit), expected, "{selector} for {path}");
        }
    }

    #[test]
    fn an_http_route_with_a_scope_fits_only_that_scope() {
        let route = "http: { path_prefix: /a }\n    meta: { scope: eu }";
        for (scope, fits) in [(Some("eu"), true), (Some("us"), false), (None, false)] {
            let query = RouteQuery::http("/a/b", Some("GET")).with_scope(scope);
            let expected = Fit {
                selector: SelectorFit::PathPrefix(2),
                scoped: true,
                ..HTTP
            };
            assert_eq!(
                fit_of(route, query),
                fits.then(|| (expected, "prefix:/a".to_owned())),
                "{scope:?}"
            );
        }
        let named = RouteQuery::named("tool", "/a").with_scope(Some("eu"));
        assert_eq!(fit_of(route, named), None, "a path selector fits no name");
    }

    #[test]
    fn a_route_with_header_conditions_fits_when_all_of_them_hold() {
        let route = "http: { path: /a, headers: { x-model: m, x-team: { regex: 'r.*' } } }";
        for (model, team, fits) in [
            ("m", "red", true),
            ("n", "red", false),
            ("m", "blue", false),
        ] {
            let headers = HashMap::from([
                ("X-Model".to_owned(), model.to_owned()),
                ("x-team".to_owned(), team.to_owned()),
            ]);
            let query = RouteQuery::http("/a", Some("GET")).with_headers(Some(&headers));
            let expected = Fit {
                headers: 2,
                exact_headers: 1,
                ..HTTP
            };
            let found = fit_of(route, query).map(|(fit, _)| fit);
            assert_eq!(found, fits.then_some(expected), "{model} {team}");
        }
        assert_eq!(fit_of(route, RouteQuery::http("/a", Some("GET"))), None);
    }

    #[test]
    fn a_named_route_fits_the_names_it_covers() {
        for entity in ["tool", "resource", "prompt", "llm"] {
            for (selector, selector_fit, name) in [
                ("pay", Some(SelectorFit::ExactName), "pay"),
                ("[get, pay]", Some(SelectorFit::NameList), "pay"),
                ("'p*'", Some(SelectorFit::Glob), "p*"),
                ("'*'", Some(SelectorFit::AnyName), "*"),
                ("get", None, ""),
                ("[get, put]", None, ""),
                ("'g*'", None, ""),
            ] {
                for (route_scope, scope, scoped) in [
                    (None, None, Some(false)),
                    (None, Some("eu"), Some(false)),
                    (Some("eu"), Some("eu"), Some(true)),
                    (Some("eu"), Some("us"), None),
                    (Some("eu"), None, None),
                ] {
                    let meta = route_scope
                        .map(|scope| format!("\n    meta: {{ scope: {scope} }}"))
                        .unwrap_or_default();
                    let route = format!("{entity}: {selector}{meta}");
                    let expected = selector_fit.zip(scoped).map(|(selector, scoped)| {
                        (
                            Fit {
                                selector,
                                scoped,
                                ..HTTP
                            },
                            name.to_owned(),
                        )
                    });
                    let query = RouteQuery::named(entity, "pay").with_scope(scope);
                    assert_eq!(fit_of(&route, query), expected, "{route} for {scope:?}");
                    let other = if entity == "tool" { "llm" } else { "tool" };
                    let query = RouteQuery::named(other, "pay").with_scope(scope);
                    assert_eq!(fit_of(&route, query), None, "{route} for a {other}");
                    for path in ["/pay", "pay"] {
                        let query = RouteQuery::http(path, Some("GET")).with_scope(scope);
                        assert_eq!(fit_of(&route, query), None, "{route} for {path}");
                    }
                }
            }
        }
    }
}
