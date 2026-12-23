// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use praxis_policy_builtins::plugins::budget::normalize::{NormalizeError, normalize};
use serde::Deserialize;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

const FIXTURE: &str = include_str!("fixtures/normalize.json");

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn normalize_matches_the_shared_fixture() -> Result<(), serde_json::Error> {
    let fixture: Fixture = serde_json::from_str(FIXTURE)?;
    assert!(!fixture.cases.is_empty(), "the fixture must not be empty");

    for case in &fixture.cases {
        assert_eq!(
            normalize(&case.input),
            case.expected(),
            "fixture case {:?}",
            case.name
        );
    }
    Ok(())
}

#[test]
fn normalized_fixture_values_are_stable() -> Result<(), serde_json::Error> {
    let fixture: Fixture = serde_json::from_str(FIXTURE)?;

    for case in &fixture.cases {
        if let Ok(Some(value)) = normalize(&case.input) {
            assert_eq!(
                normalize(value),
                Ok(Some(value)),
                "normalizing {:?} twice must not change it",
                case.name
            );
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    cases: Vec<Case>,
    #[expect(dead_code, reason = "documents the fixture for the Metering Service")]
    description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    input: String,
    #[serde(default)]
    output: Option<String>,
    #[serde(default)]
    rejected: Option<Rejection>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Rejection {
    ControlCharacter,
    TooLong,
}

impl Case {
    fn expected(&self) -> Result<Option<&str>, NormalizeError> {
        match self.rejected {
            Some(Rejection::ControlCharacter) => Err(NormalizeError::ControlCharacter),
            Some(Rejection::TooLong) => Err(NormalizeError::TooLong),
            None => Ok(self.output.as_deref()),
        }
    }
}
