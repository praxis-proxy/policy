// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Conditional `authentication:` entries, end to end: `when:`/`do:` steps and
// `first_applicable:` groups loaded through `register_apl` and run on
// `identity.resolve`.
//
// The resolvers are scripted. Each records that it ran and does what its
// `config.outcome` says: fill `subject` (or `client`) with its own name,
// decline the credential for `subject` (or `client`), or deny it. Which resolver runs is decided by the request's
// headers through the entries' conditions, which is what these tests check.

#![allow(
    missing_docs,
    trivial_casts,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "test and example code"
)]
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use praxis_policy_core::context::PluginContext;
use praxis_policy_core::engine::PolicyEngine;
use praxis_policy_core::error::{PluginError as CoreError, PluginViolation};
use praxis_policy_core::executor::PipelineResult;
use praxis_policy_core::extensions::{
    ClientExtension, Credential, HttpExtension, MetaExtension, RawInboundToken, SubjectExtension,
    TokenKind, TokenRole,
};
use praxis_policy_core::factory::{PluginFactory, PluginInstance};
use praxis_policy_core::hooks::adapter::TypedHandlerAdapter;
use praxis_policy_core::hooks::payload::{Extensions, PluginPayload};
use praxis_policy_core::hooks::trait_def::{HookHandler, PluginResult};
use praxis_policy_core::identity::{
    HOOK_IDENTITY_RESOLVE, IdentityHook, IdentityPayload, TokenSource,
};
use praxis_policy_core::plugin::{Plugin, PluginConfig};
use praxis_policy_core::registry::AnyHookHandler;

use praxis_policy_apl_runtime::{AplOptions, DispatchCache, MemorySessionStore, register_apl};

type Ledger = Arc<Mutex<Vec<String>>>;

/// Makes `init: flaky` fail. Only `a_failed_override_is_retried_after_a_backoff`
/// sets it.
static OUTAGE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

struct ScriptedResolver {
    cfg: PluginConfig,
    ledger: Ledger,
}

#[async_trait]
impl Plugin for ScriptedResolver {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }

    /// With `config.init` set, records `init <name>` in the ledger. `init:
    /// pending` never finishes, and `init: flaky` fails during an [`OUTAGE`].
    /// `init: broken` always fails, and records nothing. `init: slow` takes a while.
    async fn initialize(&self) -> Result<(), Box<CoreError>> {
        let Some(init) = self
            .cfg
            .config
            .as_ref()
            .and_then(|config| config.get("init"))
            .and_then(serde_json::Value::as_str)
        else {
            return Ok(());
        };
        if init == "broken" {
            return Err(Box::new(CoreError::Config {
                message: "the scripted resolver cannot start".to_owned(),
            }));
        }
        self.ledger
            .lock()
            .unwrap()
            .push(format!("init {}", self.cfg.name));
        match init {
            "pending" => std::future::pending().await,
            "slow" => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                Ok(())
            },
            "flaky" if OUTAGE.load(std::sync::atomic::Ordering::SeqCst) => {
                Err(Box::new(CoreError::Config {
                    message: "the scripted backend is down".to_owned(),
                }))
            },
            _ => Ok(()),
        }
    }
}

impl HookHandler<IdentityHook> for ScriptedResolver {
    async fn handle(
        &self,
        payload: &IdentityPayload,
        _ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<IdentityPayload> {
        self.ledger.lock().unwrap().push(self.cfg.name.clone());
        let outcome = self
            .cfg
            .config
            .as_ref()
            .and_then(|config| config.get("outcome"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("subject");
        let mut updated = payload.clone();
        match outcome {
            "decline" => updated.mark_credential_declined(TokenRole::User),
            "decline-client" => updated.mark_credential_declined(TokenRole::Client),
            "decline-custom" => updated.mark_credential_declined(custom_role()),
            "custom-token" => updated.supply_inbound_token(
                custom_role(),
                RawInboundToken::new(
                    "partner-token",
                    Credential::Header {
                        name: "x-partner-token".to_owned(),
                    },
                    TokenKind::Opaque,
                ),
            ),
            "client" => {
                updated.client = Some(ClientExtension {
                    client_id: self.cfg.name.clone(),
                    ..Default::default()
                });
            },
            "deny" => {
                return PluginResult::deny(PluginViolation::new(
                    "auth.key_unknown",
                    "the scripted resolver refused the credential",
                ));
            },
            _ => {
                updated.subject = Some(SubjectExtension {
                    id: Some(self.cfg.name.clone()),
                    ..Default::default()
                });
            },
        }
        PluginResult::modify_payload(updated)
    }
}

/// The handler for `outcome: error`: records that it ran, then fails as a
/// resolver whose backend is down would.
struct FailingResolver {
    name: String,
    ledger: Ledger,
    inner: Arc<dyn AnyHookHandler>,
}

#[async_trait]
impl AnyHookHandler for FailingResolver {
    async fn invoke(
        &self,
        _payload: &dyn PluginPayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<CoreError>> {
        self.ledger.lock().unwrap().push(self.name.clone());
        Err(Box::new(CoreError::Execution {
            plugin_name: self.name.clone(),
            message: "the scripted resolver failed".to_owned(),
            source: None,
            code: None,
            details: HashMap::new(),
            proto_error_code: None,
        }))
    }

    fn hook_type_name(&self) -> &'static str {
        self.inner.hook_type_name()
    }
}

/// The handler for `outcome: foreign`: records that it ran, then allows with a
/// payload of another type, which a handler registered without the typed
/// adapter can return.
struct ForeignResolver {
    name: String,
    ledger: Ledger,
    inner: Arc<dyn AnyHookHandler>,
}

#[async_trait]
impl AnyHookHandler for ForeignResolver {
    async fn invoke(
        &self,
        _payload: &dyn PluginPayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<CoreError>> {
        self.ledger.lock().unwrap().push(self.name.clone());
        Ok(Box::new(praxis_policy_core::executor::ErasedResultFields {
            continue_processing: true,
            modified_payload: Some(Box::new(praxis_policy_core::http_hook::HttpPayload)),
            modified_extensions: None,
            violation: None,
            published_session: None,
        }))
    }

    fn hook_type_name(&self) -> &'static str {
        self.inner.hook_type_name()
    }
}

/// Builds a [`ScriptedResolver`]. `outcome: error` serves a
/// [`FailingResolver`], `outcome: foreign` a [`ForeignResolver`],
/// `outcome: unbound` serves no handler at all, and
/// `reject: true` is a config the factory refuses, which fails the load.
struct ScriptedFactory(Ledger);

impl PluginFactory for ScriptedFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<CoreError>> {
        if config
            .config
            .as_ref()
            .and_then(|config| config.get("reject"))
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            return Err(Box::new(CoreError::Config {
                message: "the scripted factory refuses `reject: true`".to_owned(),
            }));
        }
        let plugin = Arc::new(ScriptedResolver {
            cfg: config.clone(),
            ledger: Arc::clone(&self.0),
        });
        let mut adapter: Arc<dyn AnyHookHandler> = Arc::new(
            TypedHandlerAdapter::<IdentityHook, _>::new(Arc::clone(&plugin)),
        );
        let outcome = config
            .config
            .as_ref()
            .and_then(|config| config.get("outcome"))
            .and_then(serde_json::Value::as_str);
        if outcome == Some("error") {
            adapter = Arc::new(FailingResolver {
                name: config.name.clone(),
                ledger: Arc::clone(&self.0),
                inner: adapter,
            });
        } else if outcome == Some("foreign") {
            adapter = Arc::new(ForeignResolver {
                name: config.name.clone(),
                ledger: Arc::clone(&self.0),
                inner: adapter,
            });
        }
        let handlers = if outcome == Some("unbound") {
            Vec::new()
        } else {
            vec![(HOOK_IDENTITY_RESOLVE, adapter)]
        };
        Ok(PluginInstance {
            plugin: plugin as Arc<dyn Plugin>,
            handlers,
        })
    }
}

/// A route on `get_weather` whose `authentication:` is `entries`, a YAML list
/// indented under the key, with the plugins it names declared. Policy mode
/// refuses a declared plugin no step names, and no name here is part of
/// another or of a branch `id:`.
fn config(entries: &str) -> String {
    let mut yaml = String::from("engine_settings:\n  dispatch: policy\nplugins:\n");
    for (name, outcome, settings) in [
        ("good-sk-key", "subject", ""),
        ("bad-sk-key", "deny", ""),
        ("header-key", "subject", ""),
        ("bearer-key", "custom-token", ""),
        ("token-review", "subject", ""),
        ("decliner", "decline", ""),
        ("partner-key", "decline-client", ""),
        ("custom-refuser", "decline-custom", ""),
        ("custom-supplier", "custom-token", ""),
        ("fallback", "subject", ""),
        ("client-key", "client", ""),
        ("erring-key", "error", "    on_error: ignore\n"),
        ("foreign-key", "foreign", ""),
        ("shrugging-key", "foreign", "    on_error: ignore\n"),
        ("idle-key", "subject", "    mode: disabled\n"),
        ("shaping-key", "subject", "    mode: transform\n"),
        ("hookless-key", "unbound", ""),
    ] {
        if !entries.contains(name) {
            continue;
        }
        yaml.push_str(&format!(
            "  - name: {name}\n    kind: scripted\n    hooks: [identity.resolve]\n    config: {{ \
             outcome: {outcome} }}\n{settings}"
        ));
    }
    yaml.push_str("routes:\n  - tool: get_weather\n    authentication:\n");
    yaml.push_str(entries);
    yaml
}

async fn engine(entries: &str) -> (Arc<PolicyEngine>, Ledger) {
    let ledger: Ledger = Arc::new(Mutex::new(Vec::new()));
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("scripted", Box::new(ScriptedFactory(Arc::clone(&ledger))));
    register_apl(
        &mgr,
        AplOptions {
            dispatch_cache: Arc::new(DispatchCache::new()),
            session_store: Arc::new(MemorySessionStore::new()),
            pdps: Vec::new(),
            pdp_factories: Vec::new(),
            session_store_factories: Vec::new(),
            base_capabilities: None,
        },
    );
    mgr.load_config_yaml(&config(entries))
        .expect("the configuration loads");
    mgr.initialize().await.expect("initialize");
    (mgr, ledger)
}

/// Why the configuration for `entries` fails to load.
fn load_error(entries: &str) -> String {
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory(
        "scripted",
        Box::new(ScriptedFactory(Arc::new(Mutex::new(Vec::new())))),
    );
    mgr.load_config_yaml(&config(entries))
        .expect_err("the configuration is refused")
        .to_string()
}

/// Resolve identity for a `get_weather` request carrying `headers`.
async fn resolve(mgr: &PolicyEngine, headers: &[(&str, &str)]) -> PipelineResult {
    let meta = MetaExtension {
        entity_type: Some("tool".to_owned()),
        entity_name: Some("get_weather".to_owned()),
        ..Default::default()
    };
    let extensions = Extensions {
        meta: Some(Arc::new(meta)),
        http: Some(Arc::new(HttpExtension {
            method: Some("GET".to_owned()),
            path: Some("/health".to_owned()),
            request_headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<HashMap<_, _>>(),
            ..Default::default()
        })),
        ..Default::default()
    };
    mgr.invoke_named::<IdentityHook>(
        HOOK_IDENTITY_RESOLVE,
        IdentityPayload::new("", TokenSource::Bearer),
        extensions,
        None,
    )
    .await
    .0
}

fn ran(ledger: &Ledger) -> Vec<String> {
    std::mem::take(&mut *ledger.lock().unwrap())
}

fn subject(result: &PipelineResult) -> Option<String> {
    result
        .modified_payload
        .as_ref()?
        .as_any()
        .downcast_ref::<IdentityPayload>()?
        .subject
        .as_ref()?
        .id
        .clone()
}

fn denial(result: &PipelineResult) -> Option<&str> {
    result.violation.as_ref().map(|v| v.code.as_str())
}

/// The `MaaS` order: a bearer API key, then `x-api-key`, then any other bearer
/// token for `TokenReview`. `bearer` names the resolver the first branch runs.
fn maas(bearer: &str) -> String {
    format!(
        "      - first_applicable:
          fills: subject
          steps:
            - id: bearer
              when: \"http.authorization.scheme == 'bearer' & \
         http.authorization.credentials starts_with 'sk-oai-'\"
              do: [{bearer}]
            - id: header
              when: \"exists(http.request_headers['x-api-key'])\"
              do: [header-key]
            - id: kube
              when: \"http.authorization.scheme == 'bearer'\"
              do: [token-review]
"
    )
}

#[tokio::test]
async fn the_maas_order_chooses_one_resolver_by_the_credential_presented() {
    let (mgr, ledger) = engine(&maas("good-sk-key")).await;

    for (headers, resolver) in [
        (&[("Authorization", "Bearer sk-oai-abc")][..], "good-sk-key"),
        (
            &[("authorization", "bearer   sk-oai-abc")][..],
            "good-sk-key",
        ),
        (&[("x-api-key", "sk-oai-abc")][..], "header-key"),
        (&[("Authorization", "Bearer eyJ.k8s")][..], "token-review"),
        (
            &[("Authorization", "Bearer eyJ.k8s"), ("X-Api-Key", "k")][..],
            "header-key",
        ),
    ] {
        let result = resolve(&mgr, headers).await;
        assert_eq!(denial(&result), None, "{headers:?}");
        assert_eq!(ran(&ledger), [resolver], "{headers:?}");
        assert_eq!(subject(&result).as_deref(), Some(resolver), "{headers:?}");
        let note = &result.decision_log.notes()[0];
        assert_eq!(
            note.code(),
            "authentication.branch_selected",
            "the log notes the chosen branch for {headers:?}"
        );
        assert_eq!(
            note.fields()["fills"],
            "subject",
            "the note names the group's slot for {headers:?}"
        );
    }
}

/// The `MaaS` credentials as an exclusive group, after a `client` resolver
/// that runs on every request. A bearer token is either an API key or not, so
/// the bearer branches never both hold.
const EXCLUSIVE_MAAS: &str = "      - client-key
      - first_applicable:
          fills: subject
          exclusive: true
          steps:
            - id: bearer
              when: \"http.authorization.scheme == 'bearer' & \
                     http.authorization.credentials starts_with 'sk-oai-'\"
              do: [good-sk-key]
            - id: header
              when: \"exists(http.request_headers['x-api-key'])\"
              do: [header-key]
            - id: kube
              when: \"http.authorization.scheme == 'bearer' & \
                     !(http.authorization.credentials starts_with 'sk-oai-')\"
              do: [token-review]
";

#[tokio::test]
async fn an_exclusive_group_refuses_two_credentials_for_its_slot() {
    let (mgr, ledger) = engine(EXCLUSIVE_MAAS).await;

    for (headers, resolver) in [
        (&[("Authorization", "Bearer sk-oai-abc")][..], "good-sk-key"),
        (&[("x-api-key", "sk-oai-abc")][..], "header-key"),
        (&[("Authorization", "Bearer eyJ.k8s")][..], "token-review"),
    ] {
        let result = resolve(&mgr, headers).await;
        assert_eq!(denial(&result), None, "{headers:?}");
        assert_eq!(ran(&ledger), ["client-key", resolver], "{headers:?}");
        assert_eq!(subject(&result).as_deref(), Some(resolver), "{headers:?}");
    }

    for (headers, branches) in [
        (
            &[("Authorization", "Bearer eyJ.k8s"), ("X-Api-Key", "k")][..],
            "`header`, `kube`",
        ),
        (
            &[("Authorization", "Bearer sk-oai-abc"), ("x-api-key", "k")][..],
            "`bearer`, `header`",
        ),
    ] {
        let result = resolve(&mgr, headers).await;
        assert_eq!(
            denial(&result),
            Some("auth.ambiguous_credential"),
            "{headers:?}"
        );
        assert!(ran(&ledger).is_empty(), "no resolver runs for {headers:?}");
        let note = &result.decision_log.notes()[0];
        assert_eq!(
            note.code(),
            "authentication.ambiguous_credential",
            "the log notes the ambiguity for {headers:?}"
        );
        assert_eq!(
            note.fields()["fills"],
            "subject",
            "the note names the group's slot for {headers:?}"
        );
        assert_eq!(
            note.fields()["branches"],
            branches,
            "the note names every branch that matched for {headers:?}"
        );
    }
}

#[tokio::test]
async fn a_request_no_branch_matches_is_denied_naming_the_slot() {
    // The second list adds a resolver that runs on every request. It does not
    // stand in for the group: the group promised one of its branches.
    for entries in [
        maas("good-sk-key"),
        format!("      - fallback\n{}", maas("good-sk-key")),
    ] {
        a_request_no_branch_matches_is_denied(&entries).await;
    }
}

async fn a_request_no_branch_matches_is_denied(entries: &str) {
    let (mgr, ledger) = engine(entries).await;

    for headers in [&[][..], &[("Authorization", "Basic dXNlcjpwdw==")][..]] {
        let result = resolve(&mgr, headers).await;
        assert_eq!(
            denial(&result),
            Some("auth.unrecognized_credential"),
            "{headers:?}"
        );
        assert!(
            result
                .violation
                .as_ref()
                .unwrap()
                .reason
                .contains("`subject`"),
            "{:?}",
            result.violation
        );
        assert!(ran(&ledger).is_empty(), "no resolver runs for {headers:?}");
        assert_eq!(
            result.decision_log.notes()[0].code(),
            "authentication.no_branch_matched",
            "{headers:?}"
        );
    }
}

#[tokio::test]
async fn a_bad_bearer_api_key_does_not_fall_back_to_a_valid_header_key() {
    let (mgr, ledger) = engine(&maas("bad-sk-key")).await;

    let result = resolve(
        &mgr,
        &[
            ("Authorization", "Bearer sk-oai-bad"),
            ("x-api-key", "good"),
        ],
    )
    .await;

    assert_eq!(
        denial(&result),
        Some("auth.key_unknown"),
        "the bearer branch's denial stands"
    );
    assert_eq!(
        ran(&ledger),
        ["bad-sk-key"],
        "the header branch does not run after the bearer branch denies"
    );
}

/// Every group of three branches with these resolvers, for every request: the
/// branch that the conditions choose decides, and no other branch's resolver
/// makes up for one that refuses.
#[tokio::test]
async fn the_chosen_branch_decides_alone() {
    const RESOLVERS: [&str; 5] = [
        "header-key",
        "decliner",
        "bad-sk-key",
        "erring-key",
        "idle-key",
    ];
    for case in 0..RESOLVERS.len().pow(3) * 4 {
        let branches = [case / 4 % 5, case / 20 % 5, case / 100].map(|at| RESOLVERS[at]);
        let (exclusive, has_fallback) = (case % 2 == 1, case / 2 % 2 == 1);
        let mut entries = format!(
            "      - first_applicable:\n          fills: subject\n          exclusive: \
             {exclusive}\n          steps:\n"
        );
        for (at, resolver) in branches.iter().enumerate() {
            entries.push_str(&format!(
                "            - when: \"exists(http.request_headers['x-{at}'])\"\n              \
                 do: [{resolver}]\n"
            ));
        }
        if has_fallback {
            entries.push_str("            - token-review\n");
        }
        // Fills another slot, so it can run after any branch.
        entries.push_str("      - client-key\n");
        let (mgr, ledger) = engine(&entries).await;

        for sent in 0..8_usize {
            let held: Vec<usize> = (0..3).filter(|at| sent & (1 << at) != 0).collect();
            let headers: Vec<(&str, &str)> = held
                .iter()
                .map(|at| (["x-0", "x-1", "x-2"][*at], "k"))
                .collect();
            let result = resolve(&mgr, &headers).await;

            let chosen = match held.first() {
                Some(_) if exclusive && held.len() > 1 => Err("auth.ambiguous_credential"),
                Some(first) => Ok(branches[*first]),
                None if has_fallback => Ok("token-review"),
                None => Err("auth.unrecognized_credential"),
            };
            let expected = match chosen {
                Err(code) => Some(code),
                Ok("decliner") => Some("auth.unrecognized_credential"),
                Ok("bad-sk-key") => Some("auth.key_unknown"),
                Ok("erring-key" | "idle-key") => Some("auth.resolver_unavailable"),
                Ok(_) => None,
            };
            let context = format!("{entries}{headers:?}");
            assert_eq!(denial(&result), expected, "{context}");
            assert_eq!(result.is_denied(), expected.is_some(), "{context}");
            let mut ran = ran(&ledger);
            ran.retain(|name| name != "client-key");
            let expected: Vec<&str> = chosen
                .ok()
                .filter(|name| *name != "idle-key")
                .into_iter()
                .collect();
            assert_eq!(ran, expected, "{context}");
            if !result.is_denied() {
                assert_eq!(subject(&result).as_deref(), chosen.ok(), "{context}");
            }
        }
    }
}

/// One resolver that does not accept, first or second in its branch, in the
/// first or the second group. The rest of the list accepts the request.
#[tokio::test]
async fn every_resolver_of_every_chosen_group_has_to_accept() {
    const UNAVAILABLE: &str = "auth.resolver_unavailable";
    let faults = [
        ("bad-sk-key", "auth.key_unknown"),
        ("decliner", "auth.unrecognized_credential"),
        (
            "{ name: header-key, config: { outcome: decline } }",
            "auth.unrecognized_credential",
        ),
        ("erring-key", UNAVAILABLE),
        ("idle-key", UNAVAILABLE),
        ("{ name: idle-key, config: { tag: own } }", UNAVAILABLE),
        (
            "{ name: header-key, config: { init: broken } }",
            UNAVAILABLE,
        ),
        // Unregistered below.
        ("header-key", UNAVAILABLE),
        // Fills no slot, and is registered again in audit mode below.
        ("bearer-key", UNAVAILABLE),
    ];
    let group = |run: &str| {
        format!("      - first_applicable:\n          steps:\n            - do: [{run}]\n")
    };
    let list =
        |first: &str, second: &str| format!("{}{}      - fallback\n", group(first), group(second));

    let (mgr, _) = engine(&list("client-key", "custom-supplier")).await;
    let result = resolve(&mgr, &[]).await;
    assert_eq!(subject(&result).as_deref(), Some("fallback"));

    for (fault, code) in faults {
        for branch in [
            format!("{fault}, client-key"),
            format!("client-key, {fault}"),
        ] {
            for entries in [
                list(&branch, "custom-supplier"),
                list("custom-supplier", &branch),
            ] {
                let (mgr, ledger) = engine(&entries).await;
                if let "header-key" | "bearer-key" = fault {
                    let removed = mgr.unregister(fault).expect("the resolver was registered");
                    if fault == "bearer-key" {
                        let mut cfg = removed.trusted_config().clone();
                        cfg.mode = praxis_policy_core::plugin::PluginMode::Audit;
                        let resolver = ScriptedResolver {
                            cfg: cfg.clone(),
                            ledger,
                        };
                        mgr.register_handler::<IdentityHook, _>(Arc::new(resolver), cfg)
                            .expect("the handler registers");
                    }
                }
                let result = resolve(&mgr, &[]).await;
                assert!(result.is_denied(), "{entries}");
                assert_eq!(denial(&result), Some(code), "{entries}");
            }
        }
    }
}

#[tokio::test]
async fn a_decline_in_a_chosen_branch_is_final() {
    let (mgr, ledger) = engine(
        "      - first_applicable:
          steps:
            - when: \"http.authorization.scheme == 'bearer'\"
              do: [decliner]
      - fallback
",
    )
    .await;

    let result = resolve(&mgr, &[("Authorization", "Bearer x")]).await;

    assert_eq!(
        denial(&result),
        Some("auth.unrecognized_credential"),
        "a decline in the chosen branch denies the request"
    );
    assert_eq!(
        ran(&ledger),
        ["decliner"],
        "no resolver runs after the chosen branch declines"
    );
}

#[tokio::test]
async fn a_decline_in_a_when_do_step_still_falls_through() {
    let (mgr, ledger) = engine(
        "      - when: \"http.authorization.scheme == 'bearer'\"
        do: [decliner]
      - fallback
",
    )
    .await;

    let result = resolve(&mgr, &[("Authorization", "Bearer x")]).await;

    assert_eq!(
        denial(&result),
        None,
        "a decline in a `when:`/`do:` step does not deny"
    );
    assert_eq!(
        ran(&ledger),
        ["decliner", "fallback"],
        "the standalone decline falls through to the fallback"
    );
    assert_eq!(
        subject(&result).as_deref(),
        Some("fallback"),
        "the fallback fills the subject"
    );
}

#[tokio::test]
async fn a_client_decline_in_a_when_do_step_is_not_excused_by_a_subject() {
    let (mgr, ledger) = engine(
        "      - fallback
      - when: \"exists(http.request_headers['x-partner-key'])\"
        do: [partner-key]
",
    )
    .await;

    let result = resolve(&mgr, &[("x-partner-key", "x")]).await;

    assert_eq!(
        denial(&result),
        Some("auth.unrecognized_credential"),
        "a declined client credential leaves the client unauthenticated"
    );
    assert_eq!(ran(&ledger), ["fallback", "partner-key"]);

    let result = resolve(&mgr, &[]).await;
    assert_eq!(
        subject(&result).as_deref(),
        Some("fallback"),
        "without the header the step does not run"
    );
}

#[tokio::test]
async fn a_custom_role_decline_is_excused_by_a_resolver_that_supplies_its_token() {
    let (mgr, ledger) = engine(
        "      - custom-refuser
      - custom-supplier
",
    )
    .await;

    let result = resolve(&mgr, &[]).await;

    assert_eq!(
        denial(&result),
        None,
        "a supplied token for the custom role authenticates it after another resolver declined"
    );
    assert_eq!(ran(&ledger), ["custom-refuser", "custom-supplier"]);

    let (mgr, _) = engine("      - custom-refuser\n      - fallback\n").await;
    assert_eq!(
        denial(&resolve(&mgr, &[]).await),
        Some("auth.unrecognized_credential"),
        "a subject does not excuse a custom role no resolver supplied"
    );
}

#[tokio::test]
async fn an_earlier_decline_is_not_charged_to_a_branch_that_resolves() {
    let (mgr, ledger) = engine(
        "      - decliner
      - first_applicable:
          steps:
            - fallback
",
    )
    .await;

    let result = resolve(&mgr, &[]).await;

    assert_eq!(
        denial(&result),
        None,
        "a decline before the group does not deny a branch that resolves"
    );
    assert_eq!(
        ran(&ledger),
        ["decliner", "fallback"],
        "the group's branch runs after the earlier decline"
    );
    assert_eq!(
        subject(&result).as_deref(),
        Some("fallback"),
        "the group's branch fills the subject"
    );
}

#[tokio::test]
async fn a_false_condition_skips_its_resolvers_and_later_entries_run() {
    let (mgr, ledger) = engine(
        "      - when: \"exists(http.request_headers['x-workload-token'])\"
        do: [token-review]
      - fallback
",
    )
    .await;

    let result = resolve(&mgr, &[]).await;
    assert_eq!(denial(&result), None, "a false condition does not deny");
    assert_eq!(
        ran(&ledger),
        ["fallback"],
        "a false condition skips its resolver and later entries run"
    );

    let result = resolve(&mgr, &[("x-workload-token", "t")]).await;
    assert_eq!(
        denial(&result),
        None,
        "a true condition resolves without denial"
    );
    assert_eq!(
        ran(&ledger),
        ["token-review", "fallback"],
        "a true condition runs its resolver, then later entries"
    );
}

#[tokio::test]
async fn a_condition_error_denies_before_any_resolver_runs() {
    for entries in [
        "      - when: \"http.method > 1 & http.path == '/admin'\"
        do: [token-review]
      - fallback
",
        "      - first_applicable:
          steps:
            - when: \"http.path == '/health' | http.method > 1\"
              do: [token-review]
            - fallback
",
        "      - fallback
      - when: \"http.path == '/other'\"
        do: [token-review]
      - when: \"http.method > 1\"
        do: [token-review]
",
        "      - first_applicable:
          steps:
            - when: \"http.path == '/other'\"
              do: [token-review]
            - when: \"http.method > 1\"
              do: [token-review]
            - fallback
",
    ] {
        let (mgr, ledger) = engine(entries).await;

        let result = resolve(&mgr, &[]).await;

        assert_eq!(denial(&result), Some("auth.condition_error"), "{entries}");
        assert!(ran(&ledger).is_empty(), "{entries}");
        assert_eq!(
            result.decision_log.notes().last().unwrap().code(),
            "authentication.condition_error",
            "the log notes the condition error last for {entries}"
        );
    }
}

#[tokio::test]
async fn an_ambiguous_authorization_header_is_a_condition_error() {
    let (mgr, ledger) = engine(&maas("good-sk-key")).await;

    let result = resolve(
        &mgr,
        &[
            ("Authorization", "Bearer sk-oai-a"),
            ("authorization", "Bearer sk-oai-b"),
        ],
    )
    .await;

    assert_eq!(
        denial(&result),
        Some("auth.condition_error"),
        "two `Authorization` headers make `http.authorization` an error"
    );
    assert!(
        ran(&ledger).is_empty(),
        "no resolver runs on an ambiguous authorization header"
    );
}

#[tokio::test]
async fn the_choice_is_made_per_request_on_a_cached_route() {
    let (mgr, ledger) = engine(&maas("good-sk-key")).await;

    resolve(&mgr, &[("x-api-key", "k")]).await;
    resolve(&mgr, &[("Authorization", "Bearer eyJ.k8s")]).await;

    assert_eq!(
        ran(&ledger),
        ["header-key", "token-review"],
        "each request picks its own branch on the cached route"
    );
}

#[tokio::test]
async fn conditional_entries_run_without_the_apl_runtime() {
    let ledger: Ledger = Arc::new(Mutex::new(Vec::new()));
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("scripted", Box::new(ScriptedFactory(Arc::clone(&ledger))));
    mgr.load_config_yaml(&config(&maas("good-sk-key")))
        .expect("conditions need nothing installed");
    mgr.initialize().await.expect("initialize");

    let result = resolve(&mgr, &[("x-api-key", "k")]).await;

    assert_eq!(
        denial(&result),
        None,
        "conditions resolve without the APL runtime installed"
    );
    assert_eq!(
        ran(&ledger),
        ["header-key"],
        "the header branch runs without the APL runtime"
    );
}

#[tokio::test]
async fn a_slot_filled_twice_in_a_list_with_a_group_is_a_collision() {
    // Before the group: its branch would replace `fallback`'s subject, so it
    // is refused before its resolver runs. After the group: `fallback`
    // replaces the subject the branch filled.
    for (entries, expected_ran, reason) in [
        (
            format!("      - fallback\n{}", maas("good-sk-key")),
            &["fallback"][..],
            "`subject` was already filled when branch `header` of the `first_applicable:` group \
             at entry 1",
        ),
        (
            format!("{}      - fallback\n", maas("good-sk-key")),
            &["header-key", "fallback"][..],
            "`fallback` replaced the `subject` an earlier resolver filled",
        ),
    ] {
        let (mgr, ledger) = engine(&entries).await;

        let result = resolve(&mgr, &[("x-api-key", "k")]).await;

        assert_eq!(denial(&result), Some("auth.slot_collision"), "{entries}");
        assert!(
            result.violation.as_ref().unwrap().reason.contains(reason),
            "{:?}",
            result.violation
        );
        assert_eq!(ran(&ledger), expected_ran, "{entries}");
    }
}

#[tokio::test]
async fn a_branch_that_leaves_its_groups_slot_empty_is_denied_as_unfilled() {
    let (mgr, ledger) = engine(
        "      - first_applicable:
          fills: subject
          steps:
            - id: wrong-slot
              do: [client-key]
",
    )
    .await;

    let result = resolve(&mgr, &[]).await;

    assert_eq!(
        denial(&result),
        Some("auth.slot_unfilled"),
        "a branch that fills only `client` leaves `subject` unfilled"
    );
    assert!(
        result
            .violation
            .as_ref()
            .unwrap()
            .reason
            .contains("branch `wrong-slot` of the `first_applicable:` group at entry 0 finished without filling `subject`"),
        "{:?}",
        result.violation
    );
    assert_eq!(
        ran(&ledger),
        ["client-key"],
        "the branch's resolver runs before the slot is checked"
    );
}

/// A group whose `keyed` branch runs `resolver` for a request carrying
/// `x-api-key`, and whose fallback runs `fallback`.
fn keyed_or_fallback(resolver: &str) -> String {
    format!(
        "      - first_applicable:
          fills: subject
          steps:
            - id: keyed
              when: \"exists(http.request_headers['x-api-key'])\"
              do: [{resolver}]
            - do: [fallback]
"
    )
}

/// The `keyed` branch is denied with `auth.resolver_unavailable` and a reason
/// containing `reason`, after `ran` ran; the fallback branch still resolves.
async fn the_keyed_branch_is_unavailable(resolver: &str, reason: &str, ran_first: &[&str]) {
    let (mgr, ledger) = engine(&keyed_or_fallback(resolver)).await;

    let result = resolve(&mgr, &[("x-api-key", "k")]).await;
    assert_eq!(
        denial(&result),
        Some("auth.resolver_unavailable"),
        "{resolver}: the chosen branch did not run as configured"
    );
    let violation = result.violation.as_ref().unwrap();
    assert!(
        violation.reason.contains(reason) && violation.reason.contains("branch `keyed`"),
        "{resolver}: {violation:?}"
    );
    assert_eq!(
        ran(&ledger),
        ran_first,
        "{resolver}: no other resolver stands in"
    );

    let result = resolve(&mgr, &[]).await;
    assert_eq!(
        denial(&result),
        None,
        "{resolver}: the fallback branch still runs"
    );
    assert_eq!(subject(&result).as_deref(), Some("fallback"), "{resolver}");
}

/// With no `identity.resolve` handler left, the dispatch fast path would let
/// the request through before the group could deny.
#[tokio::test]
async fn a_group_whose_only_resolver_is_unregistered_still_denies() {
    let (mgr, _ledger) = engine(
        "      - first_applicable:
          fills: subject
          steps:
            - id: keyed
              when: \"exists(http.request_headers['x-api-key'])\"
              do: [header-key]
",
    )
    .await;
    assert!(
        mgr.unregister("header-key").is_some(),
        "the resolver was registered"
    );
    assert!(
        mgr.has_hooks_for("identity.resolve"),
        "a configured group still needs dispatch"
    );

    let result = resolve(&mgr, &[("x-api-key", "k")]).await;
    assert_eq!(
        denial(&result),
        Some("auth.resolver_unavailable"),
        "the chosen branch's resolver is gone, so the group denies"
    );
}

#[tokio::test]
async fn a_chosen_branch_whose_resolver_fails_under_on_error_ignore_is_denied() {
    the_keyed_branch_is_unavailable(
        "erring-key",
        "resolver `erring-key` of branch",
        &["erring-key"],
    )
    .await;
}

/// A `config:` override keeps its base's name. An ignored error from a
/// standalone override must not count against a group running the base.
#[tokio::test]
async fn a_same_name_error_outside_the_branch_does_not_deny_it() {
    let entries = "      - name: erring-key
        config: { outcome: subject }
      - first_applicable: { fills: subject, steps: [erring-key] }
";
    let yaml =
        config(entries).replace("config: { outcome: error }", "config: { outcome: subject }");
    let yaml = yaml.replacen(
        "      - name: erring-key\n        config: { outcome: subject }",
        "      - name: erring-key\n        config: { outcome: error }",
        1,
    );
    let ledger: Ledger = Arc::new(Mutex::new(Vec::new()));
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("scripted", Box::new(ScriptedFactory(Arc::clone(&ledger))));
    mgr.load_config_yaml(&yaml)
        .expect("the configuration loads");
    mgr.initialize().await.expect("initialize");

    let result = resolve(&mgr, &[]).await;
    assert_eq!(
        denial(&result),
        None,
        "the branch's own resolver completed: {:?}",
        result.violation
    );
    assert_eq!(subject(&result).as_deref(), Some("erring-key"));
    assert_eq!(ran(&ledger), ["erring-key", "erring-key"]);
}

/// With no `fills:`, only the branch's own resolver shows that it kept to the
/// branch. A payload of another type is dropped, so the resolver did not
/// complete, whatever its `on_error` says.
#[tokio::test]
async fn a_chosen_branch_whose_resolver_returns_another_type_is_denied() {
    for (resolver, code) in [
        ("foreign-key", "plugin_error"),
        ("shrugging-key", "auth.resolver_unavailable"),
    ] {
        let (mgr, ledger) = engine(&format!(
            "      - first_applicable:
          steps:
            - id: keyed
              when: \"exists(http.request_headers['x-api-key'])\"
              do: [{resolver}]
            - do: [fallback]
"
        ))
        .await;
        let result = resolve(&mgr, &[("x-api-key", "k")]).await;
        assert_eq!(
            denial(&result),
            Some(code),
            "{resolver}: {:?}",
            result.violation
        );
        assert_eq!(
            ran(&ledger),
            [resolver],
            "{resolver}: no other resolver stands in"
        );
        assert!(
            result
                .modified_payload
                .as_ref()
                .is_none_or(|payload| payload.as_any().is::<IdentityPayload>()),
            "{resolver}: the host reads no payload of another type"
        );
    }
}

#[tokio::test]
async fn a_chosen_branch_whose_resolver_is_disabled_is_denied() {
    the_keyed_branch_is_unavailable("idle-key", "`idle-key`", &[]).await;
}

#[tokio::test]
async fn a_chosen_branch_whose_override_cannot_be_built_is_denied() {
    the_keyed_branch_is_unavailable(
        "{ name: header-key, config: { init: broken } }",
        "the `config:` override of resolver `header-key` could not be built",
        &[],
    )
    .await;
}

/// A factory that refuses an override is not left to a request to find out.
#[test]
fn an_override_the_factory_refuses_fails_the_load() {
    let rejected = "{ name: header-key, config: { reject: true } }";
    for entries in [
        keyed_or_fallback(rejected),
        keyed_when_then_fallback(rejected),
    ] {
        let error = load_error(&entries);
        assert!(
            error.contains("rejects the step's `config:` override")
                && error.contains("refuses `reject: true`"),
            "{error}"
        );
    }
}

#[test]
fn a_branch_resolver_that_cannot_block_fails_the_load() {
    let error = load_error(&keyed_or_fallback("shaping-key"));

    assert!(
        error.contains("plugin 'shaping-key' in a `first_applicable:` branch in mode `transform`"),
        "{error}"
    );
}

#[test]
fn a_branch_resolver_with_no_identity_handler_fails_the_load() {
    let error = load_error(&keyed_or_fallback("hookless-key"));

    assert!(
        error.contains("plugin 'hookless-key' is listed under `authentication:` but serves no `identity.resolve` handler"),
        "{error}"
    );
}

/// A `when:` step that runs `resolver` for a request carrying `x-api-key`,
/// then `fallback` on every request.
fn keyed_when_then_fallback(resolver: &str) -> String {
    format!(
        "      - id: keyed
        when: \"exists(http.request_headers['x-api-key'])\"
        do: [{resolver}]
      - fallback
"
    )
}

#[tokio::test]
async fn a_matching_when_step_whose_override_cannot_be_built_is_denied() {
    let (mgr, ledger) = engine(&keyed_when_then_fallback(
        "{ name: header-key, config: { init: broken } }",
    ))
    .await;

    let result = resolve(&mgr, &[("x-api-key", "k")]).await;
    assert_eq!(
        denial(&result),
        Some("auth.resolver_unavailable"),
        "the base resolver does not stand in for an override that failed"
    );
    let violation = result.violation.as_ref().unwrap();
    assert!(
        violation.reason.contains("`when:` step `keyed`")
            && violation
                .reason
                .contains("the `config:` override of resolver `header-key` could not be built"),
        "{violation:?}"
    );
    assert!(ran(&ledger).is_empty(), "no resolver runs");

    let result = resolve(&mgr, &[]).await;
    assert_eq!(
        denial(&result),
        None,
        "a step that does not match is skipped"
    );
    assert_eq!(
        subject(&result).as_deref(),
        Some("fallback"),
        "the rest of the list runs"
    );
}

/// The fallback's handler keeps dispatch running, so the plan must deny
/// rather than count the step as run.
#[tokio::test]
async fn a_matching_when_step_whose_resolver_is_unregistered_is_denied() {
    let (mgr, ledger) = engine(&keyed_when_then_fallback("header-key")).await;
    assert!(
        mgr.unregister("header-key").is_some(),
        "the resolver was registered"
    );

    let result = resolve(&mgr, &[("x-api-key", "k")]).await;
    assert_eq!(
        denial(&result),
        Some("auth.resolver_unavailable"),
        "the matching step's resolver is gone, so the request is denied"
    );
    assert!(
        result
            .violation
            .as_ref()
            .unwrap()
            .reason
            .contains("resolver `header-key` has no `identity.resolve` handler"),
        "{:?}",
        result.violation
    );
    assert!(ran(&ledger).is_empty(), "the fallback does not stand in");

    let result = resolve(&mgr, &[]).await;
    assert_eq!(
        subject(&result).as_deref(),
        Some("fallback"),
        "a step that does not match is skipped"
    );
}

#[test]
fn a_when_resolver_with_no_identity_handler_fails_the_load() {
    let error = load_error(&keyed_when_then_fallback("hookless-key"));

    assert!(
        error.contains("plugin 'hookless-key' is listed under `authentication:` but serves no `identity.resolve` handler"),
        "{error}"
    );
}

/// Left out, it would leave the route open to every request.
#[test]
fn a_plain_resolver_with_no_identity_handler_fails_the_load() {
    for entries in [
        "      - hookless-key\n",
        "      - hookless-key\n      - fallback\n",
        "      - { name: hookless-key, config: { tag: own } }\n",
    ] {
        let error = load_error(entries);
        assert!(
            error.contains("plugin 'hookless-key' is listed under `authentication:` but serves no `identity.resolve` handler"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn a_list_whose_plain_resolver_is_unregistered_denies() {
    let when = "      - { when: \"exists(http.request_headers['x-none'])\", do: [client-key] }\n";
    for entries in [
        "      - header-key\n",
        "      - header-key\n      - fallback\n",
        "      - fallback\n      - header-key\n",
        "      - { name: header-key, config: { tag: own } }\n",
        &format!("      - header-key\n{when}"),
        "      - header-key\n      - first_applicable: { steps: [client-key] }\n",
    ] {
        let (mgr, ledger) = engine(entries).await;
        assert_eq!(denial(&resolve(&mgr, &[]).await), None, "{entries}");
        ran(&ledger);

        mgr.unregister("header-key")
            .expect("the resolver was registered");
        assert!(mgr.has_hooks_for(HOOK_IDENTITY_RESOLVE), "{entries}");
        let result = resolve(&mgr, &[]).await;
        assert!(result.is_denied(), "{entries}");
        assert_eq!(
            denial(&result),
            Some("auth.resolver_unavailable"),
            "{entries}"
        );
        assert!(ran(&ledger).is_empty(), "no resolver runs: {entries}");
    }
}

/// The executor skips a disabled resolver, which would leave the route open. So
/// an entry that every request needs may not be disabled, and a `when:` step
/// that is denies the requests that choose it.
#[tokio::test]
async fn a_disabled_resolver_that_a_request_needs_denies() {
    for entries in [
        "      - idle-key\n",
        "      - idle-key\n      - fallback\n",
        "      - fallback\n      - idle-key\n",
        "      - { name: idle-key, config: { tag: own } }\n",
    ] {
        let error = load_error(entries);
        assert!(
            error.contains("plugin 'idle-key', which has `mode: disabled`"),
            "every request needs it, so the list does not load: {entries}: {error}"
        );
    }

    let (mgr, ledger) = engine(&keyed_when_then_fallback("idle-key")).await;
    let result = resolve(&mgr, &[("x-api-key", "k")]).await;
    assert_eq!(denial(&result), Some("auth.resolver_unavailable"));
    assert!(
        result
            .violation
            .as_ref()
            .unwrap()
            .reason
            .contains("resolver `idle-key` is disabled"),
        "{:?}",
        result.violation
    );
    assert!(ran(&ledger).is_empty(), "no resolver runs");

    let result = resolve(&mgr, &[]).await;
    assert_eq!(
        subject(&result).as_deref(),
        Some("fallback"),
        "a step that does not match is skipped"
    );
}

/// A mode or `on_error` that ignores a refusal would let the request on.
#[tokio::test]
async fn a_resolver_registered_again_that_cannot_refuse_denies() {
    use praxis_policy_core::plugin::{OnError, PluginMode};

    for (mode, on_error, reason) in [
        (PluginMode::Sequential, OnError::Fail, None),
        (PluginMode::Audit, OnError::Fail, Some("mode `audit`")),
        (
            PluginMode::Transform,
            OnError::Fail,
            Some("mode `transform`"),
        ),
        (
            PluginMode::Concurrent,
            OnError::Fail,
            Some("mode `concurrent`"),
        ),
        (PluginMode::Disabled, OnError::Fail, Some("mode `disabled`")),
        (
            PluginMode::Sequential,
            OnError::Ignore,
            Some("`on_error: ignore`"),
        ),
    ] {
        for entries in [
            "      - header-key\n".to_owned(),
            keyed_when_then_fallback("header-key"),
            keyed_or_fallback("header-key"),
        ] {
            let (mgr, ledger) = engine(&entries).await;
            let mut cfg = mgr
                .unregister("header-key")
                .expect("the resolver was registered")
                .trusted_config()
                .clone();
            cfg.mode = mode;
            cfg.on_error = on_error;
            mgr.register_handler::<IdentityHook, _>(
                Arc::new(ScriptedResolver {
                    cfg: cfg.clone(),
                    ledger: Arc::clone(&ledger),
                }),
                cfg,
            )
            .expect("the handler registers");

            let result = resolve(&mgr, &[("x-api-key", "k")]).await;
            assert_eq!(
                denial(&result),
                reason.map(|_| "auth.resolver_unavailable"),
                "{mode} {on_error}: {entries}"
            );
            if let Some(reason) = reason {
                let violation = result.violation.as_ref().unwrap();
                assert!(violation.reason.contains(reason), "{violation:?}");
                assert!(ran(&ledger).is_empty(), "no resolver runs: {entries}");
            }
        }
    }
}

/// The second request finds the route in the cache.
#[tokio::test]
async fn a_resolver_turned_off_after_the_load_denies() {
    let (mgr, ledger) = engine("      - header-key\n").await;
    assert_eq!(denial(&resolve(&mgr, &[]).await), None);
    ran(&ledger);

    mgr.get_plugin("header-key")
        .expect("the resolver is registered")
        .disable();
    let result = resolve(&mgr, &[]).await;
    assert_eq!(denial(&result), Some("auth.resolver_unavailable"));
    assert!(ran(&ledger).is_empty(), "no resolver runs");
}

/// The first request builds the override. Until then, the other resolver has been
/// chosen but has not run.
#[tokio::test]
async fn a_resolver_turned_off_while_a_request_waits_denies() {
    let slow = "{ name: fallback, config: { init: slow } }";
    for turned_off in [true, false] {
        for (resolver, entries) in [
            (
                "header-key",
                format!("      - header-key\n      - {slow}\n"),
            ),
            (
                "header-key",
                format!(
                    "      - when: \"exists(http.request_headers['x-api-key'])\"\n        \
                     do: [header-key]\n      - {slow}\n"
                ),
            ),
            (
                "client-key",
                format!(
                    "      - first_applicable:\n          steps:\n            \
                     - do: [client-key, {slow}]\n"
                ),
            ),
        ] {
            let (mgr, ledger) = engine(&entries).await;
            let headers = [("x-api-key", "k")];
            let (result, ()) = tokio::join!(resolve(&mgr, &headers), async {
                assert_eq!(ran(&ledger), ["init fallback"], "the request waits");
                if turned_off {
                    mgr.get_plugin(resolver).expect("registered").disable();
                }
            });

            let code = turned_off.then_some("auth.resolver_unavailable");
            assert_eq!(denial(&result), code, "{entries}");
        }
    }
}

#[test]
fn a_transform_resolver_beside_a_group_fails_the_load() {
    for entries in [
        format!("{}      - shaping-key\n", keyed_or_fallback("header-key")),
        format!(
            "      - when: \"exists(http.request_headers['x-api-key'])\"
        do: [shaping-key]
{}",
            keyed_or_fallback("header-key")
        ),
    ] {
        let error = load_error(&entries);

        assert!(
            error.contains("runs plugin 'shaping-key' in mode `transform`"),
            "{entries}: {error}"
        );
    }
}

/// Load checks the configured modes; a host can still register a handler in
/// mode `transform` afterwards, and the guarded list must not run it.
#[tokio::test]
async fn a_transform_handler_registered_beside_a_group_is_denied() {
    let (mgr, ledger) = engine(&format!(
        "{}      - client-key\n",
        keyed_or_fallback("header-key")
    ))
    .await;
    let mut cfg = mgr
        .unregister("client-key")
        .expect("the resolver was registered")
        .trusted_config()
        .clone();
    cfg.mode = praxis_policy_core::plugin::PluginMode::Transform;
    mgr.register_handler::<IdentityHook, _>(
        Arc::new(ScriptedResolver {
            cfg: cfg.clone(),
            ledger: Arc::clone(&ledger),
        }),
        cfg,
    )
    .expect("the handler registers");

    let result = resolve(&mgr, &[("x-api-key", "k")]).await;
    assert_eq!(denial(&result), Some("auth.resolver_unavailable"));
    assert!(
        result
            .violation
            .as_ref()
            .unwrap()
            .reason
            .contains("resolver `client-key` runs in mode `transform`"),
        "{:?}",
        result.violation
    );
    assert!(ran(&ledger).is_empty(), "no resolver runs");
}

/// Load requires a branch's resolvers to run `sequential`; a handler
/// registered afterwards in another mode makes only its branch unavailable.
#[tokio::test]
async fn a_branch_resolver_registered_in_audit_mode_is_unavailable() {
    let (mgr, ledger) = engine(&keyed_or_fallback("header-key")).await;
    let mut cfg = mgr
        .unregister("header-key")
        .expect("the resolver was registered")
        .trusted_config()
        .clone();
    cfg.mode = praxis_policy_core::plugin::PluginMode::Audit;
    mgr.register_handler::<IdentityHook, _>(
        Arc::new(ScriptedResolver {
            cfg: cfg.clone(),
            ledger: Arc::clone(&ledger),
        }),
        cfg,
    )
    .expect("the handler registers");

    let result = resolve(&mgr, &[("x-api-key", "k")]).await;
    assert_eq!(denial(&result), Some("auth.resolver_unavailable"));
    assert!(
        result
            .violation
            .as_ref()
            .unwrap()
            .reason
            .contains("resolver `header-key` runs in mode `audit`"),
        "{:?}",
        result.violation
    );
    assert!(ran(&ledger).is_empty(), "no resolver runs");

    let result = resolve(&mgr, &[]).await;
    assert_eq!(
        subject(&result).as_deref(),
        Some("fallback"),
        "the other branch still runs"
    );
}

#[tokio::test]
async fn a_transform_resolver_in_a_list_without_a_group_still_loads() {
    let (mgr, _ledger) = engine(&keyed_when_then_fallback("shaping-key")).await;

    let result = resolve(&mgr, &[]).await;
    assert_eq!(
        subject(&result).as_deref(),
        Some("fallback"),
        "a list without a group keeps its behaviour"
    );
}

#[tokio::test]
async fn resolvers_filling_different_slots_beside_a_group_pass() {
    // A plain entry beside the group, and a branch running two resolvers whose
    // first fills the group's slot: `fills:` is checked once the branch ends.
    for entries in [
        format!("{}      - client-key\n", maas("good-sk-key")),
        "      - first_applicable:
          fills: subject
          steps:
            - do: [header-key, client-key]
"
        .to_owned(),
    ] {
        let (mgr, ledger) = engine(&entries).await;

        let result = resolve(&mgr, &[("x-api-key", "k")]).await;

        assert_eq!(denial(&result), None, "{entries}");
        assert_eq!(ran(&ledger), ["header-key", "client-key"], "{entries}");
        assert_eq!(subject(&result).as_deref(), Some("header-key"), "{entries}");
    }
}

#[tokio::test]
async fn a_list_without_a_group_keeps_its_slot_collisions() {
    let (mgr, ledger) = engine(
        "      - fallback
      - when: \"exists(http.request_headers['x-api-key'])\"
        do: [header-key]
",
    )
    .await;

    let result = resolve(&mgr, &[("x-api-key", "k")]).await;

    assert_eq!(
        denial(&result),
        None,
        "plain and `when:` lists are not checked"
    );
    assert_eq!(
        ran(&ledger),
        ["fallback", "header-key"],
        "both resolvers run in a list without a group"
    );
}

#[test]
fn two_groups_declaring_the_same_slot_fail_the_load() {
    let error = load_error(&format!("{}{}", maas("good-sk-key"), maas("bad-sk-key")));

    assert!(
        error.contains("route tool:get_weather:")
            && error.contains("two `first_applicable:` groups declaring `fills: subject`"),
        "{error}"
    );
}

/// A secret-only reload keeps the configuration, so a warm route keeps the
/// override instances it already initialized.
#[tokio::test]
async fn a_secret_only_reload_keeps_initialized_overrides() {
    let dir = std::env::temp_dir().join(format!("ppe-conditional-reload-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("first.key"), "first").unwrap();
    std::fs::write(dir.join("second.key"), "second").unwrap();
    let secrets = |file: &str| {
        format!(
            "secrets:\n  providers:\n    local: {{ kind: file, base_dir: {} }}\n  values:\n    \
             key: {{ provider: local, ref: {file} }}\n",
            dir.display()
        )
    };
    let entries = keyed_or_fallback("{ name: header-key, config: { init: counted } }");
    let ledger: Ledger = Arc::new(Mutex::new(Vec::new()));
    let mgr = Arc::new(PolicyEngine::default());
    mgr.register_factory("scripted", Box::new(ScriptedFactory(Arc::clone(&ledger))));
    assert!(mgr.set_secret_providers(
        praxis_policy_core::secrets::SecretProviderRegistry::with_builtin_backends()
    ));
    mgr.load_config_yaml(&format!("{}{}", secrets("first.key"), config(&entries)))
        .expect("the configuration loads");
    mgr.initialize().await.expect("initialize");

    resolve(&mgr, &[("x-api-key", "k")]).await;
    assert_eq!(
        ran(&ledger),
        ["init header-key", "header-key"],
        "the first request initializes the override"
    );

    let reloaded = praxis_policy_core::config::parse_config(&format!(
        "{}{}",
        secrets("second.key"),
        config(&entries)
    ))
    .unwrap()
    .secrets;
    mgr.reload_secrets(reloaded)
        .await
        .expect("the secrets reload");
    let result = resolve(&mgr, &[("x-api-key", "k")]).await;
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(subject(&result).as_deref(), Some("header-key"));
    assert_eq!(
        ran(&ledger),
        ["header-key"],
        "the reload keeps the initialized override"
    );
}

/// An override is built when a request first chooses it, so one that never
/// initializes stalls only the requests that choose it, and only until
/// `plugin_timeout`.
#[tokio::test(start_paused = true)]
async fn an_override_is_built_only_when_chosen_and_within_the_deadline() {
    let (mgr, ledger) = engine(&keyed_or_fallback("good-sk-key").replace(
        "do: [fallback]",
        "do: [{ name: header-key, config: { init: pending } }]",
    ))
    .await;

    let result = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        resolve(&mgr, &[("x-api-key", "k")]),
    )
    .await
    .expect("an unchosen override does not delay the request");
    assert_eq!(subject(&result).as_deref(), Some("good-sk-key"));
    assert_eq!(ran(&ledger), ["good-sk-key"], "nothing else is built");

    let started = tokio::time::Instant::now();
    let result = resolve(&mgr, &[]).await;
    assert_eq!(denial(&result), Some("auth.resolver_unavailable"));
    assert_eq!(
        started.elapsed(),
        std::time::Duration::from_secs(30),
        "the build gives up at the default plugin_timeout"
    );
    assert_eq!(ran(&ledger), ["init header-key"]);
}

/// A failed build denies until a retry after the backoff succeeds, and the
/// built instance is then kept.
#[tokio::test(start_paused = true)]
async fn a_failed_override_is_retried_after_a_backoff() {
    let (mgr, ledger) = engine(&keyed_or_fallback(
        "{ name: header-key, config: { init: flaky } }",
    ))
    .await;
    let keyed = [("x-api-key", "k")];

    OUTAGE.store(true, std::sync::atomic::Ordering::SeqCst);
    let result = resolve(&mgr, &keyed).await;
    OUTAGE.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(denial(&result), Some("auth.resolver_unavailable"));
    assert_eq!(ran(&ledger), ["init header-key"]);

    let result = resolve(&mgr, &keyed).await;
    assert_eq!(
        denial(&result),
        Some("auth.resolver_unavailable"),
        "the request is denied while the failure backs off"
    );
    assert!(ran(&ledger).is_empty(), "no build is attempted");

    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    let result = resolve(&mgr, &keyed).await;
    assert_eq!(subject(&result).as_deref(), Some("header-key"));
    assert_eq!(ran(&ledger), ["init header-key", "header-key"]);

    resolve(&mgr, &keyed).await;
    assert_eq!(ran(&ledger), ["header-key"], "the built instance is kept");
}

/// The host-defined role the `decline-custom` and `custom-token` outcomes use.
fn custom_role() -> TokenRole {
    TokenRole::Custom("partner".to_owned())
}
