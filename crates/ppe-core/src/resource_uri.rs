// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Refusing a resource name that climbs out of the path it names.
//
// Route selectors are string globs and `*` crosses `/`, so
// `file:///srv/public/*` also matches `file:///srv/public/x/../secret/key`.
// PPE reads no resource itself, but a backend that resolves dot segments
// serves that name from outside the subtree the route was written for. The
// engine refuses such a name rather than rewriting it, so the name it decides
// on stays the name the host forwards.
//
// Only a hierarchical name is checked: one with no scheme, one whose scheme is
// followed by a separator (`file:///x`, `repo://org/x`, `C:\x`), or one with a
// scheme a URL parser always reads as hierarchical (`file:a/../b`,
// `file:../b`). An opaque name such as `urn:a:b` is an identifier with no path
// to resolve and is left alone. The name is classified after the trimming and
// tab and line-break removal a URL parser applies, so `repo:\n//org/../x` is
// hierarchical, as the parser reads it.
//
// The line follows the WHATWG URL reading. A non-special scheme with no
// separator after the colon is opaque, so `repo:org/public/../private` and a
// drive-relative `C:..\secret` are not checked. A backend that joins such a
// name onto a path is not covered: route those names exactly rather than by
// glob.
//
// An encoded separator (`%2f`, `%5c`) is not refused on its own, because
// opaque identifiers such as `repo://org%2Fname` carry it legitimately. It
// only counts as a boundary when looking for a dot segment, so
// `x%2f..%2fy` refuses and `org%2Fname` does not.

/// Whether a resource name carries a dot segment in a hierarchical path.
///
/// The name is first read the way a WHATWG URL parser reads it: leading and
/// trailing C0 controls and spaces are trimmed and ASCII tab and line breaks
/// are dropped, so neither can hide a segment or change how the name
/// classifies. Only the path after a scheme is split, so `file:../x` has `..`
/// as its first segment. Segments split on `/`, `\`, `%2f` and `%5c`. A
/// segment is a dot segment when it reads `.` or `..` once `%2e` is read as
/// `.`, and anything from a `;`, `?` or `#` on is cut, so `..?x` reads as
/// `..`. Escapes match in any case. The query and fragment are not split off,
/// so a dot segment there refuses too.
pub(crate) fn has_dot_segment(name: &str) -> bool {
    let name: String = name
        .trim_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let Some(path) = hierarchical_path(&name) else {
        return false;
    };
    let path = path
        .to_ascii_lowercase()
        .replace('\\', "/")
        .replace("%2f", "/")
        .replace("%5c", "/");
    path.split('/').any(|segment| {
        let segment = segment.split([';', '?', '#']).next().unwrap_or_default();
        matches!(segment.replace("%2e", ".").as_str(), "." | "..")
    })
}

/// Schemes a WHATWG URL parser reads as hierarchical whatever follows the
/// colon, so `http:h/../x` has a path to resolve.
const SPECIAL_SCHEMES: [&str; 6] = ["file", "ftp", "http", "https", "ws", "wss"];

/// The part of `name` a backend could resolve as a path: all of it when it
/// has no scheme, what follows the colon for a special scheme or a scheme
/// followed by `/` or `\`, and `None` for an opaque name. A non-special scheme
/// with no separator after the colon is opaque, so `repo:org/../x` and
/// `C:..\x` are not checked.
fn hierarchical_path(name: &str) -> Option<&str> {
    let Some((scheme, rest)) = name.split_once(':') else {
        return Some(name);
    };
    let mut chars = scheme.chars();
    let is_scheme = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !is_scheme {
        return Some(name);
    }
    (rest.starts_with(['/', '\\'])
        || SPECIAL_SCHEMES
            .iter()
            .any(|special| scheme.eq_ignore_ascii_case(special)))
    .then_some(rest)
}

#[cfg(test)]
mod tests {
    use super::has_dot_segment;

    #[test]
    fn dot_segments_in_a_hierarchical_path_are_found() {
        for name in [
            "file:///srv/public/x/../secret",
            "file:///srv/public/./secret",
            "file:///srv/public/x/..",
            "file:///srv/public/x/%2e%2e/secret",
            "file:///srv/public/x/%2E./secret",
            "file:///srv/public/x/.%2e/secret",
            "file:///srv/public/x/%2e/secret",
            "file:///srv/public/x/.\t./secret",
            "file:///srv/public/x/..;v=1/secret",
            "file:///srv/public/x\\..\\secret",
            "file:///srv/public/a%2f..%2fsecret",
            "file:///srv/public/a%5C..%5Csecret",
            "repo://org/name/../other",
            "/srv/public/../secret",
            "docs/../secret",
            "..",
            "C:\\srv\\public\\..\\secret",
            "https://host/a?next=/b/../c",
            "file:///srv/public/..?x",
            "file:///srv/public/%2e%2e#f",
            "https://h/p/..?",
            "file:///srv/public/.;v#x",
            "file:a/../b",
            "http:h/../x",
            "HTTPS:h/./x",
            "ws:h/%2e%2e/x",
        ] {
            assert!(has_dot_segment(name), "{name}");
        }
    }

    #[test]
    fn names_without_dot_segments_pass() {
        for name in [
            "file:///srv/public/readme",
            "file:///srv/public/v1.2/notes",
            "file:///srv/public/..notes",
            "file:///srv/public/notes..",
            "file:///srv/public/.hidden",
            "file:///srv/public/...",
            "file:///srv/public/a%2Fb",
            "repo://org%2Fname",
            "hr://employees/*",
            "",
            "file:///srv/public/x/%2",
            "file:///srv/public/x/.%2",
            "file:///srv/public/x/%2é",
            "file:///srv/public/..%3fx",
            "file:///srv/public/x?a=..b",
            "file:notes",
        ] {
            assert!(!has_dot_segment(name), "{name}");
        }
    }

    #[test]
    fn a_tab_or_line_break_after_the_scheme_does_not_hide_a_dot_segment() {
        for name in [
            "repo:\n//org/public/../private/key",
            "repo:\t//org/./key",
            "repo:\r\n//org/%2e%2e/key",
        ] {
            assert!(has_dot_segment(name), "{name:?}");
        }
    }

    #[test]
    fn leading_and_trailing_controls_and_spaces_do_not_hide_a_dot_segment() {
        for name in [
            "https://host/private/public/.. ",
            "https://host/private/public/%2e%2e\0",
            "file:///srv/public/x/..\u{1f} ",
            " \u{1}file:///srv/public/x/./secret",
        ] {
            assert!(has_dot_segment(name), "{name:?}");
        }
    }

    #[test]
    fn the_first_segment_after_a_special_scheme_is_checked() {
        for name in [
            "file:../secret",
            "file:%2e%2e/secret",
            "http:./x",
            "FILE:..",
        ] {
            assert!(has_dot_segment(name), "{name}");
        }
    }

    #[test]
    fn opaque_names_are_left_alone() {
        for name in [
            "urn:example:..",
            "mailto:a/../b",
            "custom:./x",
            "data:text/plain,..",
        ] {
            assert!(!has_dot_segment(name), "{name}");
        }
    }
}
