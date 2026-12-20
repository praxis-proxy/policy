// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The policy example in the repository README, loaded with the builtins.
//
// The README sits outside `docs/`, so the walk in `main.rs` does not see it.
// The example names `jwt-user` without declaring it, to stay short, so this
// supplies the declaration and loads the rest as a host would.

use std::sync::Arc;

use praxis_policy::{PolicyEngine, install_builtins};

use super::docs_root;

/// The `jwt-user` resolver the README example names.
const JWT_USER: &str = r#"
plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks: [identity.resolve]
    capabilities: [read_headers, perform_http]
    config:
      trusted_issuers:
        - issuer: "https://idp.example.com/realms/agents"
          audiences: ["ppe-gateway"]
          decoding_key:
            kind: oidc_discovery
"#;

/// The first yaml block in the README.
fn readme_example() -> String {
    let readme = std::fs::read_to_string(docs_root().join("../README.md")).expect("read README.md");
    let mut lines = readme.lines();
    lines
        .by_ref()
        .find(|l| l.trim() == "```yaml")
        .expect("the README carries a yaml example");
    let body: Vec<&str> = lines.take_while(|l| !l.starts_with("```")).collect();
    body.join("\n")
}

#[test]
fn the_readme_example_loads_as_shown() {
    let example = format!("{JWT_USER}\n{}", readme_example());
    if let Err(error) = super::check_document(&example) {
        panic!("the README example compiles: {error}");
    }
    let mgr = Arc::new(PolicyEngine::default());
    install_builtins(&mgr);
    if let Err(error) = mgr.load_config_yaml(&example) {
        panic!("the README example loads with the builtins installed: {error}");
    }
}
