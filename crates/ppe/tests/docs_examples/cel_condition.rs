// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The CEL `authentication:` condition example on the identity page, loaded
// with the builtins.
//
// `main.rs` parses the block and compiles its APL, which does not build its
// plugins, so an example whose resolver had no `config:` passed there and
// failed for a reader. This loads the block marked
// `<!-- evaluate: cel-authentication-condition -->` as a host would, with the
// CEL decision point and the API key resolver installed.

use std::sync::Arc;

use praxis_policy::{PolicyEngine, install_builtins};

use super::docs_root;

const MARKER: &str = "<!-- evaluate: cel-authentication-condition -->";

/// The yaml block after the marker on the identity page.
fn marked_example() -> String {
    let page = std::fs::read_to_string(docs_root().join("content/guides/identity-delegation.md"))
        .expect("read identity-delegation.md");
    let mut lines = page.lines();
    lines
        .by_ref()
        .find(|l| l.trim() == MARKER)
        .expect("the identity page marks its CEL condition example");
    let fence = lines
        .by_ref()
        .find(|l| !l.trim().is_empty())
        .expect("a fence after the marker");
    assert_eq!(
        fence.trim(),
        "```yaml",
        "the marker must precede a yaml fence"
    );
    let body: Vec<&str> = lines.take_while(|l| !l.starts_with("```")).collect();
    body.join("\n")
}

#[test]
fn the_cel_condition_example_loads_as_shown() {
    let mgr = Arc::new(PolicyEngine::default());
    install_builtins(&mgr);
    if let Err(error) = mgr.load_config_yaml(&marked_example()) {
        panic!("the example loads with the builtins installed: {error}");
    }
}
