// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::BTreeSet;

use limitador::limit::{Expression, ParseError};

/// The free variables a Limitador needs to read from its context. Variables bound by a CEL macros,
/// such as `prefix` in `path.startsWith(prefix)`, are macro local variables.
pub(super) fn free_variables(source: &str) -> Result<BTreeSet<String>, ParseError> {
    Ok(Expression::parse(source)?.variables().into_iter().collect())
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use limitador::limit::ParseError;

    use super::free_variables;

    #[test]
    fn macros_bind_only_their_local_variables() -> Result<(), ParseError> {
        for source in [
            "['/api/'].exists(prefix, path.startsWith(prefix))",
            "['/api/'].all(prefix, path.startsWith(prefix))",
            "['/api/'].exists_one(prefix, path.startsWith(prefix))",
            "['/api/'].filter(prefix, path.startsWith(prefix))",
            "['/api/'].map(prefix, path.startsWith(prefix))",
            "['/api/'].map(prefix, path.startsWith(prefix), prefix)",
            "['/api/'].exists(prefix, [prefix].all(prefix, path.startsWith(prefix)))",
        ] {
            assert_eq!(
                free_variables(source)?,
                ["path".to_owned()].into(),
                "{source}: a macro's local is not a free name"
            );
        }
        Ok(())
    }

    #[test]
    fn macro_locals_do_not_hide_free_names_in_other_scopes() -> Result<(), ParseError> {
        for source in [
            "['/api/'].exists(prefix, path.startsWith(prefix)) && prefix == '/api/'",
            "[prefix].exists(prefix, path.startsWith(prefix))",
            "['/api/'].exists(prefix, path.startsWith(prefix) && missing == '')",
            "{'value': ['a'].map(item, item), path: missing}",
        ] {
            let expected: BTreeSet<String> = if source.contains("missing") {
                ["missing".to_owned(), "path".to_owned()].into()
            } else {
                ["path".to_owned(), "prefix".to_owned()].into()
            };
            assert_eq!(free_variables(source)?, expected, "{source}");
        }
        Ok(())
    }

    #[test]
    fn limit_can_be_a_macro_local_without_being_a_free_reference() -> Result<(), ParseError> {
        assert_eq!(
            free_variables("['alice'].exists(limit, limit == subject_id)")?,
            ["subject_id".to_owned()].into(),
            "only the bound name is a free reference"
        );
        Ok(())
    }
}
