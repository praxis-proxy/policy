// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// HttpExtension → AttributeBag.
//
// Header names are lowercased in the bag (HTTP is case-insensitive). A
// policy author writing `http.request_headers.authorization` doesn't need
// to remember the original case.
//
// Namespace:
//   http.method                    : String  (request line)
//   http.path                      : String
//   http.query                     : String  (query string, no leading `?`)
//   http.host                      : String
//   http.scheme                    : String
//   http.client_address            : String  (host-supplied, normalized)
//   http.status                    : Int     (response half only)
//   http.request_headers.<name>    : String  (lowercased name)
//   http.response_headers.<name>   : String  (lowercased name)
//   http.authorization.scheme      : String  (lowercased)
//   http.authorization.credentials : String  (case kept)

use praxis_policy_apl_core::AttributeBag;
use praxis_policy_core::extensions::HttpExtension;
use praxis_policy_core::identity::{extract_header_attributes, extract_request_attributes};

use crate::constants::{BAG_HTTP_CLIENT_ADDRESS, BAG_HTTP_QUERY, BAG_HTTP_SCHEME, BAG_HTTP_STATUS};

/// Write the request line, the response status, and both header maps into the
/// bag.
///
/// `http.status` lands as an `Int` so an ordering predicate such as
/// `http.status >= 500` compares numerically. The host sets it on the response
/// invocation only, so the key is absent on the request half.
pub fn extract_http(http: &HttpExtension, bag: &mut AttributeBag) {
    // The method, path, host, request headers and parsed `Authorization`,
    // written by the function `authentication:` conditions read them through,
    // so a condition and an `authorization:` rule see the same values.
    extract_request_attributes(http, bag);
    // The query is surfaced verbatim (no leading `?`) so a policy can gate on
    // it — e.g. `http.query == "service=git-upload-pack"`. It is deliberately
    // NOT folded into `http.path`: the path matcher strips a query by design,
    // and keeping them separate means a query predicate and a path predicate
    // never interfere. Absent when the request carried no query.
    if let Some(query) = &http.query {
        bag.set(BAG_HTTP_QUERY.to_owned(), query.clone());
    }
    if let Some(scheme) = &http.scheme {
        bag.set(BAG_HTTP_SCHEME.to_owned(), scheme.clone());
    }
    if let Some(address) = http.client_address() {
        bag.set(BAG_HTTP_CLIENT_ADDRESS.to_owned(), address.to_owned());
    }
    if let Some(status) = http.status {
        bag.set(BAG_HTTP_STATUS.to_owned(), i64::from(status));
    }
    extract_header_attributes(&http.response_headers, "http.response_headers.", bag);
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
    fn request_line_surfaced_in_bag() {
        let http = HttpExtension {
            method: Some("POST".to_owned()),
            path: Some("/api/widgets".to_owned()),
            query: Some("service=git-upload-pack".to_owned()),
            host: Some("api.example.com".to_owned()),
            scheme: Some("https".to_owned()),
            ..Default::default()
        };
        let mut bag = AttributeBag::new();
        extract_http(&http, &mut bag);
        assert_eq!(bag.get_string("http.method"), Some("POST"));
        assert_eq!(bag.get_string("http.path"), Some("/api/widgets"));
        assert_eq!(
            bag.get_string("http.query"),
            Some("service=git-upload-pack")
        );
        assert_eq!(bag.get_string("http.host"), Some("api.example.com"));
        assert_eq!(bag.get_string("http.scheme"), Some("https"));
    }

    #[test]
    fn client_address_surfaced_in_bag() {
        let mut http = HttpExtension::default();
        http.set_client_address("[::ffff:203.0.113.7]:443");
        let mut bag = AttributeBag::new();
        extract_http(&http, &mut bag);
        assert_eq!(
            bag.get_string("http.client_address"),
            Some("203.0.113.7"),
            "the bag carries the normalized address"
        );
    }

    #[test]
    fn client_address_absent_from_bag_when_unset() {
        let mut http = HttpExtension::default();
        http.set_client_address("");
        let mut bag = AttributeBag::new();
        extract_http(&http, &mut bag);
        assert!(
            !bag.contains("http.client_address"),
            "an unset address must leave the key out, not write an empty string"
        );
    }

    #[test]
    fn request_line_absent_when_unset() {
        let http = HttpExtension::default();
        let mut bag = AttributeBag::new();
        extract_http(&http, &mut bag);
        assert_eq!(bag.get_string("http.method"), None);
    }

    #[test]
    fn query_absent_from_bag_when_unset() {
        // A request with no query must leave `http.query` out of the bag, so a
        // policy allowlisting a specific query fails closed rather than seeing
        // an empty-string match.
        let http = HttpExtension {
            path: Some("/x/info/refs".to_owned()),
            ..Default::default()
        };
        let mut bag = AttributeBag::new();
        extract_http(&http, &mut bag);
        assert!(!bag.contains("http.query"));
    }

    #[test]
    fn response_status_lands_as_an_integer() {
        // Int rather than String: an ordering predicate compares integer pairs
        // exactly, and `http.status == 502` needs both sides numeric.
        let http = HttpExtension {
            status: Some(502),
            ..Default::default()
        };
        let mut bag = AttributeBag::new();
        extract_http(&http, &mut bag);
        assert_eq!(bag.get_int("http.status"), Some(502));
    }

    #[test]
    fn response_status_absent_on_the_request_half() {
        // The request half carries no status, so the key is missing rather
        // than present and zero.
        let http = HttpExtension {
            method: Some("GET".to_owned()),
            path: Some("/api/widgets".to_owned()),
            ..Default::default()
        };
        let mut bag = AttributeBag::new();
        extract_http(&http, &mut bag);
        assert!(!bag.contains("http.status"));
    }

    #[test]
    fn headers_lowercased_in_bag() {
        let mut http = HttpExtension::default();
        http.set_request_header("Authorization", "Bearer xyz");
        http.set_request_header("X-Trace-Id", "abc-123");
        http.set_response_header("Content-Type", "application/json");

        let mut bag = AttributeBag::new();
        extract_http(&http, &mut bag);
        assert_eq!(
            bag.get_string("http.request_headers.authorization"),
            Some("Bearer xyz")
        );
        assert_eq!(
            bag.get_string("http.request_headers.x-trace-id"),
            Some("abc-123")
        );
        assert_eq!(
            bag.get_string("http.response_headers.content-type"),
            Some("application/json")
        );
    }

    #[test]
    fn authorization_splits_as_the_prefix_gate_does() {
        for (header, credentials) in [
            ("Bearer sk-oai-abc", "sk-oai-abc"),
            ("bearer sk-oai-abc", "sk-oai-abc"),
            ("BEARER   sk-oai-abc", "sk-oai-abc"),
            ("Bearer sk-OAI-abc", "sk-OAI-abc"),
        ] {
            let bag = bag_with_authorization(&[("Authorization", header)]);
            assert_eq!(
                bag.get_string("http.authorization.scheme"),
                Some("bearer"),
                "the scheme is lowercased for {header:?}"
            );
            assert_eq!(
                bag.get_string("http.authorization.credentials"),
                Some(credentials),
                "the credentials keep their case and lose the spaces for {header:?}"
            );
        }
    }

    #[test]
    fn authorization_without_credentials_writes_the_scheme_only() {
        let bag = bag_with_authorization(&[("authorization", "Bearer   ")]);
        assert_eq!(
            bag.get_string("http.authorization.scheme"),
            Some("bearer"),
            "the text before the space is the scheme"
        );
        assert!(
            !bag.contains("http.authorization.credentials"),
            "nothing follows the scheme"
        );
    }

    /// A value with no space cannot be told from a bare key, so it is read as
    /// credentials: a lone `Negotiate` gives up its scheme so that a key sent
    /// without one is never written under the ungated scheme key.
    #[test]
    fn authorization_with_no_space_writes_credentials_only() {
        for header in ["Negotiate", "sk-oai-abc"] {
            let bag = bag_with_authorization(&[("authorization", header)]);
            assert!(
                !bag.contains("http.authorization.scheme"),
                "{header:?} has no space, so no scheme"
            );
            assert_eq!(
                bag.get_string("http.authorization.credentials"),
                Some(header),
                "{header:?} is all credentials"
            );
        }
    }

    #[test]
    fn authorization_writes_nothing_when_absent_blank_or_ambiguous() {
        for headers in [
            &[][..],
            &[("authorization", " Bearer tok")][..],
            &[("Authorization", "Bearer a"), ("authorization", "Bearer b")][..],
        ] {
            let bag = bag_with_authorization(headers);
            assert!(
                !bag.contains("http.authorization.scheme")
                    && !bag.contains("http.authorization.credentials"),
                "no parsed authorization for {headers:?}"
            );
        }
    }

    #[test]
    fn a_header_under_two_spellings_is_noted_as_ambiguous() {
        let mut http = HttpExtension::default();
        for (name, value) in [
            ("Authorization", "Bearer a"),
            ("authorization", "Bearer b"),
            ("X-Env", "prod"),
            ("x-env", "dev"),
            // A third spelling must not count as the first one again.
            ("X-ENV", "dev"),
            // The spelling is the fault, not what the values are.
            ("X-Same", "a"),
            ("x-same", "a"),
            ("X-One", "1"),
        ] {
            http.set_request_header(name, value);
            http.set_response_header(name, value);
        }
        let mut bag = AttributeBag::new();
        extract_http(&http, &mut bag);

        for key in [
            "http.request_headers.authorization",
            "http.request_headers.x-env",
            "http.request_headers.x-same",
            "http.response_headers.x-env",
            "http.authorization.scheme",
            "http.authorization.credentials",
        ] {
            assert!(bag.is_ambiguous(key) && !bag.contains(key), "{key}");
        }
        for key in ["http.request_headers.x-one", "http.response_headers.x-one"] {
            assert_eq!(bag.get_string(key), Some("1"), "{key}");
            assert!(!bag.is_ambiguous(key), "{key}");
        }
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    fn bag_with_authorization(headers: &[(&str, &str)]) -> AttributeBag {
        let mut http = HttpExtension::default();
        for (name, value) in headers {
            http.set_request_header(*name, *value);
        }
        let mut bag = AttributeBag::new();
        extract_http(&http, &mut bag);
        bag
    }
}
