// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The longest value, in bytes after trimming, that may become key material.
pub const MAX_VALUE_BYTES: usize = 512;

// -----------------------------------------------------------------------------
// Normalization
// -----------------------------------------------------------------------------

/// Why [`normalize`] refused a value.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum NormalizeError {
    /// The trimmed value contains a C0, DEL or C1 control character.
    #[error("value contains a control character")]
    ControlCharacter,
    /// The trimmed value is longer than [`MAX_VALUE_BYTES`].
    #[error("value exceeds {MAX_VALUE_BYTES} bytes")]
    TooLong,
}

/// Normalizes an identity or resource value before it keys an admission read.
///
/// Trims leading and trailing Unicode whitespace, the same set the Metering
/// Service trims, and returns `Ok(None)` when nothing is left. A remaining
/// value is returned unchanged or rejected; case and Unicode form are never
/// altered, because the service matches values byte-exactly.
///
/// ```
/// use praxis_policy_builtins::plugins::budget::normalize::{NormalizeError, normalize};
///
/// assert_eq!(normalize("  Engineering\n"), Ok(Some("Engineering")));
/// assert_eq!(normalize(" \t "), Ok(None));
/// assert_eq!(normalize("eng\u{0}"), Err(NormalizeError::ControlCharacter));
/// ```
///
/// # Errors
///
/// [`NormalizeError::ControlCharacter`] when the trimmed value contains a
/// control character, and [`NormalizeError::TooLong`] when it is longer than
/// [`MAX_VALUE_BYTES`].
pub fn normalize(raw: &str) -> Result<Option<&str>, NormalizeError> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }

    if value.chars().any(char::is_control) {
        return Err(NormalizeError::ControlCharacter);
    }

    if value.len() > MAX_VALUE_BYTES {
        return Err(NormalizeError::TooLong);
    }

    Ok(Some(value))
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::{MAX_VALUE_BYTES, NormalizeError, normalize};

    #[test]
    fn interior_whitespace_is_kept() {
        assert_eq!(
            normalize(" Platform Team "),
            Ok(Some("Platform Team")),
            "only leading and trailing whitespace is trimmed"
        );
    }

    #[test]
    fn length_is_measured_after_trimming() {
        let padded = format!("  {}  ", "a".repeat(MAX_VALUE_BYTES));

        assert_eq!(
            normalize(&padded).map(|v| v.map(str::len)),
            Ok(Some(MAX_VALUE_BYTES)),
            "surrounding whitespace must not count toward the cap"
        );
    }

    #[test]
    fn control_check_precedes_length_check() {
        let long_with_control = format!("{}\u{7}", "a".repeat(MAX_VALUE_BYTES));

        assert_eq!(
            normalize(&long_with_control),
            Err(NormalizeError::ControlCharacter),
            "a control character is reported even when the value is also too long"
        );
    }

    #[test]
    fn delete_and_c1_controls_are_rejected() {
        for raw in ["a\u{7f}b", "a\u{80}b", "a\u{9f}b"] {
            assert_eq!(
                normalize(raw),
                Err(NormalizeError::ControlCharacter),
                "{raw:?} must be rejected"
            );
        }
    }
}
