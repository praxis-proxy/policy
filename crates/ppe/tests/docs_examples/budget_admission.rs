// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The budget admission example on the rate-limiting page, loaded with the
// builtins.
//
// `main.rs` parses the block without building its plugins, so a stale plugin
// config would pass there. This loads the block marked
// `<!-- evaluate: budget-admission -->` as a host would, which builds the
// plugin and its lazy store connection.

use std::sync::Arc;

use praxis_policy::{PolicyEngine, install_builtins};

use super::docs_root;

const MARKER: &str = "<!-- evaluate: budget-admission -->";

/// The yaml block after the marker on the rate-limiting page.
fn marked_example() -> String {
    let page = std::fs::read_to_string(docs_root().join("content/guides/rate-limiting.md"))
        .expect("read rate-limiting.md");
    let mut lines = page.lines();
    lines
        .by_ref()
        .find(|l| l.trim() == MARKER)
        .expect("the rate-limiting page marks its budget admission example");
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
fn the_budget_admission_example_loads_as_shown() {
    let mgr = Arc::new(PolicyEngine::default());
    install_builtins(&mgr);
    if let Err(error) = mgr.load_config_yaml(&marked_example()) {
        panic!("the example loads with the builtins installed: {error}");
    }
}
