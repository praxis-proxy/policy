// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The minimal `.htpasswd` recipe on the identity page, loaded and run.
//
// The page claims the block needs no `record_map`: the verified user-id
// becomes `subject.id` on its own. Loading the config proves only that it
// parses, so the block marked `<!-- evaluate: basic-htpasswd -->` is loaded
// with the builtins and sent a real `Authorization: Basic` header. A change
// that made the map mandatory, or renamed a key the recipe uses, fails here
// rather than in an operator's first deployment.

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use praxis_policy::{PolicyEngine, install_builtins};
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::extensions::MetaExtension;
use praxis_policy_core::hooks::payload::Extensions;
use praxis_policy_core::identity::{IdentityHook, IdentityPayload, TokenSource};

use super::docs_root;

const MARKER: &str = "<!-- evaluate: basic-htpasswd -->";

/// The `provider.path` the recipe names, swapped for a fixture file.
const DOCUMENTED_PATH: &str = "/etc/ppe/htpasswd";

/// `htpasswd -nbB -C 4 alice 'correct horse battery staple'`. Cost 4 keeps an
/// unoptimized test build fast; the recipe itself recommends a higher one.
const HTPASSWD_LINE: &str = "alice:$2y$04$RgPO.ioaVED6E8icR.Wi1.mE5FH.GXBe2ivkRoSK7dTNaiyStfA0u";
const PASSWORD: &str = "correct horse battery staple";

/// The yaml block after the marker on the identity page.
fn marked_example() -> String {
    let page = std::fs::read_to_string(docs_root().join("content/guides/identity-delegation.md"))
        .expect("read identity-delegation.md");
    let mut lines = page.lines();
    lines
        .by_ref()
        .find(|l| l.trim() == MARKER)
        .expect("the identity page marks its minimal `.htpasswd` recipe");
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

/// A fixture `.htpasswd` file, removed on drop.
struct Fixture(std::path::PathBuf);

impl Fixture {
    fn write() -> Self {
        let path =
            std::env::temp_dir().join(format!("ppe-docs-basic-{}.htpasswd", std::process::id()));
        std::fs::write(&path, format!("{HTPASSWD_LINE}\n")).expect("write the fixture");
        Self(path)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn resolve(mgr: &PolicyEngine, user_id: &str, password: &str) -> PipelineResult {
    let header = format!("Basic {}", STANDARD.encode(format!("{user_id}:{password}")));
    let payload = IdentityPayload::new(String::new(), TokenSource::Basic)
        .with_headers(HashMap::from([("authorization".to_owned(), header)]));
    // Any tool: the recipe authenticates globally, so every route is covered.
    let extensions = Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("tool".to_owned()),
            entity_name: Some("get_report".to_owned()),
            ..Default::default()
        })),
        ..Default::default()
    };
    let (result, _bg) = mgr
        .invoke_named::<IdentityHook>("identity.resolve", payload, extensions, None)
        .await;
    result
}

#[tokio::test]
async fn minimal_htpasswd_recipe_resolves_the_user_id_with_no_record_map() {
    let example = marked_example();
    assert!(
        !example.contains("record_map"),
        "the minimal recipe is the one that needs no `record_map`:\n{example}"
    );
    assert!(
        example.contains(DOCUMENTED_PATH),
        "the recipe's `provider.path` moved; update DOCUMENTED_PATH:\n{example}"
    );

    let fixture = Fixture::write();
    let fixture_path = fixture.0.to_str().expect("utf-8 temp path");
    let yaml = example.replace(DOCUMENTED_PATH, fixture_path);

    let mgr = Arc::new(PolicyEngine::default());
    install_builtins(&mgr);
    mgr.load_config_yaml(&yaml).expect("load the recipe");
    mgr.initialize().await.expect("initialize");

    let allowed = resolve(&mgr, "alice", PASSWORD).await;
    assert!(
        allowed.continue_processing,
        "the documented credential must resolve: {:?}",
        allowed.violation
    );
    let identity = IdentityPayload::from_pipeline_result(&allowed).expect("a resolved identity");
    assert_eq!(
        identity.subject.and_then(|s| s.id).as_deref(),
        Some("alice"),
        "the verified user-id is the subject with no `record_map`"
    );
    assert!(
        identity.raw_credentials.is_none(),
        "the password must not be kept for forwarding"
    );

    let denied = resolve(&mgr, "alice", "wrong horse").await;
    let violation = denied.violation.expect("a wrong password denies");
    assert_eq!(violation.code, "auth.invalid_credentials");
    assert_eq!(violation.proto_error_code, Some(401));
    assert_eq!(
        violation
            .details
            .get("http.headers")
            .and_then(|h| h.get("WWW-Authenticate"))
            .and_then(serde_json::Value::as_str),
        Some("Basic realm=\"ops\""),
        "the denial carries the challenge the recipe tells the host to render"
    );
}
