// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The step of [`super::choose`] that compares a route with a request.
//!
//! Verus believes the contract here and does not read the code behind it, so
//! that code may use any Rust. The contract has a test that must fail when the
//! code breaks it. A step that decides which of two matching routes wins
//! belongs in [`super`], where it is proved.

use std::collections::BTreeMap;

#[cfg(verus)]
use vstd::prelude::*;

#[cfg(verus)]
use super::proofs::{fit_of, goes_by_path, is_path, name_of};
use super::{Fit, SelectorFit};
use crate::cmf::constants::{ENTITY_HTTP, ENTITY_LLM, ENTITY_PROMPT, ENTITY_RESOURCE, ENTITY_TOOL};
use crate::config::{
    HttpHeaderMatcher, HttpSelector, RouteEntry, RouteQuery, StringOrList,
    http_header_matchers_match, http_method_matches, matched_exact_path, matched_http_name,
    matched_selector_name, normalized_methods, path_prefix_matches, path_prefix_specificity,
};

/// How closely a route matches a request, with the name it would resolve to, or
/// `None` when it does not match.
///
/// A route that declares a scope matches only a request with the same one.
#[cfg_attr(verus, verus_verify(external_body))]
#[cfg_attr(verus, verus_spec(result =>
    ensures
        fit_of(*route, query) is Some <==> result is Some,
        result is Some ==> fit_of(*route, query) == Some((result->0).0),
        result is Some ==> name_of(*route, query) == (result->0).1@,
        result is Some ==> is_path((result->0).0.selector) == goes_by_path(query),
))]
pub(super) fn fit(route: &RouteEntry, query: RouteQuery<'_>) -> Option<(Fit, String)> {
    let scoped = match route.meta.as_ref().and_then(|meta| meta.scope.as_deref()) {
        None => false,
        Some(scope) if query.scope == Some(scope) => true,
        Some(_) => return None,
    };
    if query.entity_type == ENTITY_HTTP {
        let selector = route.http.as_ref()?;
        let headers = selector.header_matchers();
        let fit = http_fit(selector, query.path, query.method)?;
        if !http_header_matchers_match(headers, query.headers) {
            return None;
        }
        let exact = |matcher: &&HttpHeaderMatcher| matches!(matcher, HttpHeaderMatcher::Exact(_));
        let fit = Fit {
            scoped,
            headers: headers.map_or(0, BTreeMap::len),
            exact_headers: headers.map_or(0, |matchers| matchers.values().filter(exact).count()),
            ..fit
        };
        return Some((fit, matched_http_name(selector, query.path)?));
    }

    let matcher = match query.entity_type {
        ENTITY_TOOL => route.tool.as_ref(),
        ENTITY_RESOURCE => route.resource.as_ref(),
        ENTITY_PROMPT => route.prompt.as_ref(),
        ENTITY_LLM => route.llm.as_ref(),
        _ => None,
    }?;
    let fit = Fit {
        selector: name_fit(matcher, query.name)?,
        scoped,
        methods: None,
        headers: 0,
        exact_headers: 0,
    };
    Some((fit, matched_selector_name(matcher, query.name)?))
}

/// How a tool, resource, prompt or llm selector matches a name, or `None` when
/// it does not.
fn name_fit(matcher: &StringOrList, name: &str) -> Option<SelectorFit> {
    if !matcher.matches(name) {
        return None;
    }
    Some(match matcher {
        StringOrList::Single(p) if p.as_str() == "*" => SelectorFit::AnyName,
        StringOrList::Single(p) if p.as_str().contains(['*', '?']) => SelectorFit::Glob,
        StringOrList::List(_) => SelectorFit::NameList,
        StringOrList::Single(_) => SelectorFit::ExactName,
    })
}

/// How an `http:` selector matches a request path and method, or `None` when it
/// does not. The method narrowing both gates the match and counts for the
/// score, so the narrower of two routes on one path wins whichever order they
/// are declared in.
fn http_fit(selector: &HttpSelector, path: &str, method: Option<&str>) -> Option<Fit> {
    if !path.starts_with('/') || !http_method_matches(selector.method(), method) {
        return None;
    }
    let selector_fit = if let Some(prefix) = selector.path_prefix() {
        path_prefix_matches(path, prefix)
            .then(|| SelectorFit::PathPrefix(path_prefix_specificity(prefix)))
    } else {
        matched_exact_path(selector, path)
            .is_some()
            .then_some(SelectorFit::ExactPath)
    }?;
    Some(Fit {
        selector: selector_fit,
        scoped: false,
        methods: normalized_methods(selector.method()).map(|methods| methods.len()),
        headers: 0,
        exact_headers: 0,
    })
}
