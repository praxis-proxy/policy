// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

/// The type and subtype of a `Content-Type` value, or `None` unless the whole
/// value matches `media-type` in [RFC 9110 Section 8.3.1].
///
/// [RFC 9110 Section 8.3.1]: https://datatracker.ietf.org/doc/html/rfc9110#section-8.3.1
pub(super) fn parse(value: &[u8]) -> Option<(&str, &str)> {
    let (kind, rest) = token(trim_ows_end(trim_ows_start(value)))?;
    let (subtype, rest) = token(rest.strip_prefix(b"/")?)?;
    parameters(rest)?;
    Some((kind, subtype))
}

/// Consume `parameters` from [RFC 9110 Section 5.6.6] to the end of input.
///
/// [RFC 9110 Section 5.6.6]: https://datatracker.ietf.org/doc/html/rfc9110#section-5.6.6
fn parameters(mut rest: &[u8]) -> Option<()> {
    loop {
        rest = trim_ows_start(rest);
        if rest.is_empty() {
            return Some(());
        }
        rest = trim_ows_start(rest.strip_prefix(b";")?);
        if rest.is_empty() || rest.starts_with(b";") {
            continue;
        }
        let (_name, value) = token(rest)?;
        let value = value.strip_prefix(b"=")?;
        rest = if let Some(quoted) = value.strip_prefix(b"\"") {
            quoted_string(quoted)?
        } else {
            token(value)?.1
        };
    }
}

/// Split a leading `token` from [RFC 9110 Section 5.6.2].
///
/// [RFC 9110 Section 5.6.2]: https://datatracker.ietf.org/doc/html/rfc9110#section-5.6.2
fn token(input: &[u8]) -> Option<(&str, &[u8])> {
    let end = input
        .iter()
        .position(|byte| !is_token_byte(*byte))
        .unwrap_or(input.len());
    let (token, rest) = input.split_at(end);
    if token.is_empty() {
        return None;
    }
    Some((std::str::from_utf8(token).ok()?, rest))
}

/// Consume a `quoted-string` from [RFC 9110 Section 5.6.4] after its opening
/// quote.
///
/// [RFC 9110 Section 5.6.4]: https://datatracker.ietf.org/doc/html/rfc9110#section-5.6.4
fn quoted_string(mut rest: &[u8]) -> Option<&[u8]> {
    loop {
        let (byte, after) = rest.split_first()?;
        rest = match byte {
            b'"' => return Some(after),
            b'\\' => {
                let (escaped, after) = after.split_first()?;
                if !is_text_byte(*escaped) {
                    return None;
                }
                after
            },
            byte if is_text_byte(*byte) => after,
            _ => return None,
        };
    }
}

fn trim_ows_start(mut input: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = input {
        input = rest;
    }
    input
}

fn trim_ows_end(mut input: &[u8]) -> &[u8] {
    while let [rest @ .., b' ' | b'\t'] = input {
        input = rest;
    }
    input
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// `HTAB`, `SP`, `VCHAR` or `obs-text`.
fn is_text_byte(byte: u8) -> bool {
    byte == b'\t' || (byte >= b' ' && byte != 0x7f)
}

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------------
    // RFC 9110 Section 8.3.1
    // -----------------------------------------------------------------------------

    /// `media-type` values conforming to [RFC 9110 Section 8.3.1].
    ///
    /// [RFC 9110 Section 8.3.1]: https://datatracker.ietf.org/doc/html/rfc9110#section-8.3.1
    #[test]
    fn accepts_conforming_media_types() {
        for value in [
            "application/json",
            " application/json\t",
            "application/json;charset=utf-8",
            "application/json \t; charset=\"utf-8\" ; q=1",
            "application/json; note=\"a;b\"",
            r#"application/json; note="a\"b\;c""#,
            "application/json; note=\"\"",
            "application/json;",
            "application/json; ; charset=utf-8",
        ] {
            assert_eq!(
                parse(value.as_bytes()),
                Some(("application", "json")),
                "{value}"
            );
        }
        assert_eq!(
            parse(b"application/json; note=\"\xe9\""),
            Some(("application", "json")),
            "obs-text is allowed in a quoted string"
        );
    }

    /// `media-type` values violating [RFC 9110 Section 8.3.1].
    ///
    /// [RFC 9110 Section 8.3.1]: https://datatracker.ietf.org/doc/html/rfc9110#section-8.3.1
    #[test]
    fn rejects_malformed_media_types() {
        for value in [
            "",
            "application",
            "application/",
            "/json",
            "application /json",
            "application/bad subtype+json",
            "application/json, text/plain+json",
            "application/json; bad name=utf-8",
            "application/json; charset=utf-8 x",
            "application/json; charset",
            "application/json; charset=",
            "application/json; charset =utf-8",
            "application/json; =utf-8",
            "application/json; note=\"open",
            "application/json; note=\"a\"b",
            "application/json; note=\"a\\",
            "application/json; note=\"\x7f\"",
            "application/json; note=\"\\\x7f\"",
        ] {
            assert_eq!(parse(value.as_bytes()), None, "{value}");
        }
    }
}
