// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What it means to choose the right route.

use vstd::prelude::*;

use super::{Fit, RouteSpecificity, SelectorFit};
use crate::config::{RouteEntry, RouteQuery};

verus! {

/// How closely a route matches a request, or `None` if it does not.
pub(in crate::config) uninterp spec fn fit_of(route: RouteEntry, query: RouteQuery) -> Option<Fit>;

/// The name that a request resolves to under a route that matches it.
pub(in crate::config) uninterp spec fn name_of(route: RouteEntry, query: RouteQuery) -> Seq<char>;

/// Whether the request is matched by its path rather than by a name.
pub(in crate::config) uninterp spec fn goes_by_path(query: RouteQuery) -> bool;

pub(in crate::config) open spec fn is_path(selector: SelectorFit) -> bool {
    selector is ExactPath || selector is PathPrefix
}

/// Whether one selector describes a request more closely than another.
pub(in crate::config) open spec fn closer(a: SelectorFit, b: SelectorFit) -> bool {
    match (a, b) {
        (SelectorFit::ExactPath, SelectorFit::PathPrefix(_)) => true,
        (SelectorFit::PathPrefix(m), SelectorFit::PathPrefix(n)) => m > n,
        (SelectorFit::ExactName, SelectorFit::NameList) => true,
        (SelectorFit::ExactName, SelectorFit::Glob) => true,
        (SelectorFit::ExactName, SelectorFit::AnyName) => true,
        (SelectorFit::NameList, SelectorFit::Glob) => true,
        (SelectorFit::NameList, SelectorFit::AnyName) => true,
        (SelectorFit::Glob, SelectorFit::AnyName) => true,
        _ => false,
    }
}

/// Whether one route names fewer methods than another. Any narrowing beats none.
pub(in crate::config) open spec fn narrower(a: Option<usize>, b: Option<usize>) -> bool {
    match (a, b) {
        (Some(m), Some(n)) => m < n,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

/// The documented order: the selector, then the scope, then the methods, then
/// the number of header conditions, then how many of them are exact.
pub(in crate::config) open spec fn comes_first(a: Fit, b: Fit) -> bool {
    if a.selector != b.selector {
        closer(a.selector, b.selector)
    } else if a.scoped != b.scoped {
        a.scoped
    } else if a.methods != b.methods {
        narrower(a.methods, b.methods)
    } else if a.headers != b.headers {
        a.headers > b.headers
    } else {
        a.exact_headers > b.exact_headers
    }
}

/// The scores keep the order up to these sizes.
pub(in crate::config) open spec fn has_usual_size(fit: Fit) -> bool {
    &&& match fit.selector {
        SelectorFit::PathPrefix(length) => length < 0x1_0000_0000,
        _ => true,
    }
    &&& fit.methods is Some ==> 1 <= fit.methods->0 <= 50
}

pub(in crate::config) open spec fn in_range(routes: Seq<RouteEntry>, query: RouteQuery) -> bool {
    &&& usize::MAX > 0xffff_ffff
    &&& forall|i: int| 0 <= i < routes.len() && fit_of(#[trigger] routes[i], query) is Some
        ==> has_usual_size(fit_of(routes[i], query)->0)
}

/// Whether route `i` is the one that the documented order picks: it matches,
/// no route that matches comes before it, and none declared earlier ties with it.
pub(in crate::config) open spec fn choice(routes: Seq<RouteEntry>, query: RouteQuery, i: int) -> bool {
    &&& 0 <= i < routes.len()
    &&& fit_of(routes[i], query) is Some
    &&& forall|j: int| 0 <= j < routes.len() && fit_of(#[trigger] routes[j], query) is Some ==> {
        &&& !comes_first(fit_of(routes[j], query)->0, fit_of(routes[i], query)->0)
        &&& j < i ==> comes_first(fit_of(routes[i], query)->0, fit_of(routes[j], query)->0)
    }
}

pub(in crate::config) open spec fn capped(points: int) -> int {
    if points > usize::MAX { usize::MAX as int } else { points }
}

pub(in crate::config) open spec fn selector_points(selector: SelectorFit) -> int {
    match selector {
        SelectorFit::ExactPath => usize::MAX as int / 2,
        SelectorFit::PathPrefix(length) => capped(length * 1000),
        SelectorFit::ExactName => 1000,
        SelectorFit::NameList => 500,
        SelectorFit::Glob => 300,
        SelectorFit::AnyName => 0,
    }
}

pub(in crate::config) open spec fn method_points(methods: Option<usize>) -> int {
    match methods {
        None => 0,
        Some(0) => 50,
        Some(count) => if count < 50 { 51 - count } else { 1 },
    }
}

pub(in crate::config) open spec fn adds_up(score: RouteSpecificity, fit: Fit) -> bool {
    &&& score.existing == capped(
        capped(selector_points(fit.selector) + method_points(fit.methods)) + if fit.scoped { 100int } else { 0 },
    )
    &&& score.header_count == fit.headers
    &&& score.exact_header_count == fit.exact_headers
}

impl RouteSpecificity {
    pub(in crate::config) open spec fn above(self, other: Self) -> bool {
        if self.existing != other.existing {
            self.existing > other.existing
        } else if self.header_count != other.header_count {
            self.header_count > other.header_count
        } else {
            self.exact_header_count > other.exact_header_count
        }
    }
}

/// Nothing seen so far came before `first`, so what comes before `first` comes
/// before all of it.
pub(in crate::config) proof fn what_beats_the_first_beats_the_rest(new: Fit, first: Fit, other: Fit)
    requires
        comes_first(new, first),
        !comes_first(other, first),
        is_path(new.selector) == is_path(first.selector),
        is_path(other.selector) == is_path(first.selector),
    ensures
        comes_first(new, other),
{
}

pub(in crate::config) proof fn the_scores_follow_the_documented_order(x: RouteSpecificity, a: Fit, y: RouteSpecificity, b: Fit)
    requires
        adds_up(x, a),
        adds_up(y, b),
        has_usual_size(a),
        has_usual_size(b),
        is_path(a.selector) == is_path(b.selector),
        usize::MAX > 0xffff_ffff,
    ensures
        x.above(y) == comes_first(a, b),
{
}

} // verus!
