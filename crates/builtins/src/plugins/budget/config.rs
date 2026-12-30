// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::{BTreeSet, HashSet};

use serde::{Deserialize, Serialize};

use super::backend::SubjectKind;
use crate::session::valkey::ValkeyConfig;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The most groups one request may carry when `max` is not set.
pub const DEFAULT_MAX_GROUPS: usize = 50;

/// The longest tenant accepted, per the RFC 1123 subdomain shape.
const MAX_TENANT_BYTES: usize = 253;

/// The longest label of a tenant, per the RFC 1123 subdomain shape.
const MAX_TENANT_LABEL_BYTES: usize = 63;

/// The only `from:` source a tenant will accept, once the engine writes it.
const TENANT_ID_SOURCE: &str = "tenant.id";

// -----------------------------------------------------------------------------
// Configuration
// -----------------------------------------------------------------------------

/// What operators write under `plugins[<name>].config:` for `budget/admission`.
///
/// Unknown keys are rejected: a typo in an optional field would otherwise
/// fall back to a default and could silently fail open.
///
/// ```
/// use praxis_policy_builtins::plugins::budget::config::{BudgetConfig, OnErrorMode};
///
/// let cfg: BudgetConfig = serde_json::from_str(
///     r#"{
///         "connection": { "endpoint": "localhost:6379" },
///         "identity": { "tenant": { "value": "team-alpha" } }
///     }"#,
/// )?;
///
/// assert_eq!(cfg.identity.tenant_value(), Some("team-alpha"));
/// assert_eq!(cfg.on_error, OnErrorMode::Allow);
/// assert_eq!(cfg.identity.subjects.len(), 3);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetConfig {
    /// The Metering Service's flag store, read with its read-only credential.
    pub connection: Connection,
    /// The tenant and where each identity subject comes from.
    pub identity: IdentityConfig,
    /// What a missing model or provider does.
    #[serde(default)]
    pub on_missing_dimension: MissingDimensionMode,
    /// What a transient read failure does. Permanent failures always deny.
    #[serde(default)]
    pub on_error: OnErrorMode,
}

/// The connection to the Metering Service's flag store.
///
/// Not the session store: the flag store belongs to the Metering Service and
/// is read with its shared read-only credential. Keys go to the store
/// verbatim, so there is no key prefix. TLS is required off localhost, and a
/// password may be inline, `{ env: NAME }` or `{ file: PATH }`, read at load.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "RawConnection")]
pub struct Connection(ValkeyConfig);

impl Connection {
    /// The validated connection settings.
    #[must_use]
    pub fn settings(&self) -> &ValkeyConfig {
        &self.0
    }
}

// Strict on its own keys, then validated by the shared Valkey config, which
// ignores unknown keys and carries session-only fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConnection {
    command_timeout_ms: Option<u64>,
    connect_timeout_ms: Option<u64>,
    endpoint: String,
    password: Option<serde_yaml::Value>,
    tls: Option<bool>,
    username: Option<String>,
}

impl TryFrom<RawConnection> for Connection {
    type Error = String;

    fn try_from(raw: RawConnection) -> Result<Self, Self::Error> {
        let mut block = serde_yaml::Mapping::new();
        let mut set = |key: &str, value: serde_yaml::Value| {
            block.insert(serde_yaml::Value::from(key), value);
        };
        set("endpoint", raw.endpoint.into());
        if let Some(ms) = raw.command_timeout_ms {
            set("command_timeout_ms", ms.into());
        }
        if let Some(ms) = raw.connect_timeout_ms {
            set("connect_timeout_ms", ms.into());
        }
        if let Some(password) = raw.password {
            set("password", password);
        }
        if let Some(tls) = raw.tls {
            set("tls", tls.into());
        }
        if let Some(username) = raw.username {
            set("username", username.into());
        }
        ValkeyConfig::from_value(&serde_yaml::Value::Mapping(block))
            .map(Self)
            .map_err(|error| format!("connection: {error}"))
    }
}

/// The tenant every read is scoped to, and the subject bindings.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// The bindings, one per subject kind; an explicit list replaces the
    /// defaults entirely.
    #[serde(default = "default_subjects")]
    pub subjects: Vec<SubjectBinding>,
    /// The tenant. Required: without one there is no key to read, and an
    /// unattributable request must never become an unbudgeted one.
    pub tenant: TenantSource,
}

impl IdentityConfig {
    /// The configured tenant, when it is given as a literal value.
    #[must_use]
    pub fn tenant_value(&self) -> Option<&str> {
        match &self.tenant {
            TenantSource::From(_) => None,
            TenantSource::Value(tenant) => Some(tenant),
        }
    }
}

/// Where the tenant comes from. It is never read from the request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantSource {
    /// `from: tenant.id`, the document's tenant. Refused until the engine
    /// provides it.
    From(String),
    /// `value: <tenant>`: a literal RFC 1123 subdomain, the gateway's own
    /// tenant.
    Value(String),
}

/// Where one subject kind's value comes from.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectBinding {
    /// The source, or an ordered list of candidates; the first present wins.
    pub from: Sources,
    /// The subject kind this binding fills.
    pub kind: SubjectKind,
    /// For `group` only: the most groups one request may carry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<usize>,
}

impl SubjectBinding {
    /// The group cap this binding enforces, if it binds groups.
    #[must_use]
    pub fn max_groups(&self) -> Option<usize> {
        (self.kind == SubjectKind::Group).then(|| self.max.unwrap_or(DEFAULT_MAX_GROUPS))
    }
}

/// One source reference, or an ordered candidate list of them.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(try_from = "RawSources", untagged)]
pub enum Sources {
    /// Candidates tried in order.
    Candidates(Vec<SourceRef>),
    /// A single source.
    One(SourceRef),
}

impl Sources {
    /// The sources in the order they are tried.
    #[must_use]
    pub fn as_slice(&self) -> &[SourceRef] {
        match self {
            Self::Candidates(candidates) => candidates,
            Self::One(source) => std::slice::from_ref(source),
        }
    }
}

// Parsed as plain strings first so an unknown source keeps its message;
// an untagged enum of `SourceRef` would report only "no variant matched".
#[derive(Deserialize)]
#[serde(untagged)]
enum RawSources {
    Candidates(Vec<String>),
    One(String),
}

impl TryFrom<RawSources> for Sources {
    type Error = String;

    fn try_from(raw: RawSources) -> Result<Self, Self::Error> {
        match raw {
            RawSources::Candidates(candidates) => candidates
                .into_iter()
                .map(SourceRef::try_from)
                .collect::<Result<_, _>>()
                .map(Self::Candidates),
            RawSources::One(source) => SourceRef::try_from(source).map(Self::One),
        }
    }
}

/// A value in the settled, capability-gated request context.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(into = "String", try_from = "String")]
pub enum SourceRef {
    /// `claim.<name>`: a subject claim.
    Claim(String),
    /// `client.claim.<name>`: an OAuth client claim.
    ClientClaim(String),
    /// `client.client_id`: the OAuth client id.
    ClientId,
    /// `subject.id`: the authenticated subject id.
    SubjectId,
    /// `subject.teams`: the subject's team memberships.
    SubjectTeams,
}

impl SourceRef {
    /// The capability a plugin must declare to read this source.
    #[must_use]
    pub const fn capability(&self) -> &'static str {
        match self {
            Self::Claim(_) => "read_claims",
            Self::ClientClaim(_) | Self::ClientId => "read_client",
            Self::SubjectId => "read_subject",
            Self::SubjectTeams => "read_teams",
        }
    }

    /// Whether this source yields a set rather than a single value.
    #[must_use]
    pub const fn is_set(&self) -> bool {
        matches!(self, Self::SubjectTeams)
    }
}

impl TryFrom<String> for SourceRef {
    type Error = String;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        if let Some(name) = raw.strip_prefix("client.claim.") {
            return named(name, &raw).map(Self::ClientClaim);
        }
        if let Some(name) = raw.strip_prefix("claim.") {
            return named(name, &raw).map(Self::Claim);
        }
        if raw.starts_with("metadata.") {
            return Err(format!(
                "source '{raw}': metadata sources are not supported yet, because the fetched \
                 record does not reach ratelimit.llm_input"
            ));
        }
        match raw.as_str() {
            "client.client_id" => Ok(Self::ClientId),
            "subject.id" => Ok(Self::SubjectId),
            "subject.teams" => Ok(Self::SubjectTeams),
            _ => Err(format!(
                "unknown source '{raw}'; expected subject.id, subject.teams, claim.<name>, \
                 client.client_id or client.claim.<name>"
            )),
        }
    }
}

impl From<SourceRef> for String {
    fn from(source: SourceRef) -> Self {
        match source {
            SourceRef::Claim(name) => format!("claim.{name}"),
            SourceRef::ClientClaim(name) => format!("client.claim.{name}"),
            SourceRef::ClientId => "client.client_id".to_owned(),
            SourceRef::SubjectId => "subject.id".to_owned(),
            SourceRef::SubjectTeams => "subject.teams".to_owned(),
        }
    }
}

/// How a transient admission read failure is resolved.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OnErrorMode {
    /// Admit the request; metering is cost control, not a security boundary.
    #[default]
    Allow,
    /// Refuse the request.
    Deny,
}

/// How a request missing its model or provider is resolved.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingDimensionMode {
    /// Read without the missing dimension.
    Allow,
    /// Refuse the request.
    #[default]
    Deny,
}

impl BudgetConfig {
    /// Rejects bindings that would silently drop a subject at request time.
    ///
    /// `capabilities` is the plugin's declared set; capability filtering hands
    /// a plugin an empty value rather than an error, so an uncovered source
    /// is refused here.
    ///
    /// # Errors
    ///
    /// A message when the tenant is not a literal RFC 1123 subdomain, or
    /// naming the offending binding when a kind repeats, a binding has no
    /// source, `max` is set on a kind other than `group` or is zero, a
    /// set-valued source feeds a single-valued kind, or a source's capability
    /// is not declared.
    pub fn validate(&self, capabilities: &HashSet<String>) -> Result<(), String> {
        validate_tenant(&self.identity.tenant)?;

        let mut seen = BTreeSet::new();
        for binding in &self.identity.subjects {
            let kind = binding.kind.as_str();
            if !seen.insert(binding.kind) {
                return Err(format!(
                    "budget: subject kind '{kind}' is bound more than once"
                ));
            }
            validate_binding(binding, kind, capabilities)?;
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

fn default_subjects() -> Vec<SubjectBinding> {
    vec![
        SubjectBinding {
            from: Sources::One(SourceRef::SubjectId),
            kind: SubjectKind::User,
            max: None,
        },
        SubjectBinding {
            from: Sources::One(SourceRef::SubjectTeams),
            kind: SubjectKind::Group,
            max: Some(DEFAULT_MAX_GROUPS),
        },
        SubjectBinding {
            from: Sources::Candidates(vec![SourceRef::Claim("org_id".to_owned())]),
            kind: SubjectKind::Organization,
            max: None,
        },
    ]
}

fn validate_tenant(source: &TenantSource) -> Result<(), String> {
    let tenant = match source {
        TenantSource::From(raw) if raw == TENANT_ID_SOURCE => {
            return Err(format!(
                "budget: identity.tenant `from: {TENANT_ID_SOURCE}` needs the document's \
                 tenant section, which this engine does not provide yet; use `value:`"
            ));
        },
        TenantSource::From(raw) => {
            return Err(format!(
                "budget: identity.tenant `from: {raw}` is refused; the tenant never comes from \
                 the request, and `from:` will accept only {TENANT_ID_SOURCE}"
            ));
        },
        TenantSource::Value(tenant) => tenant,
    };

    let valid_label = |label: &str| {
        !label.is_empty()
            && label.len() <= MAX_TENANT_LABEL_BYTES
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if tenant.len() <= MAX_TENANT_BYTES && tenant.split('.').all(valid_label) {
        return Ok(());
    }
    Err(format!(
        "budget: identity.tenant '{tenant}' is not an RFC 1123 subdomain"
    ))
}

fn named(name: &str, raw: &str) -> Result<String, String> {
    if name.is_empty() {
        return Err(format!("source '{raw}' names no field"));
    }
    Ok(name.to_owned())
}

fn validate_binding(
    binding: &SubjectBinding,
    kind: &str,
    capabilities: &HashSet<String>,
) -> Result<(), String> {
    match (binding.kind, binding.max) {
        (SubjectKind::Group, Some(0)) => {
            return Err("budget: subject 'group' max must be greater than zero".to_owned());
        },
        (SubjectKind::Organization | SubjectKind::User, Some(_)) => {
            return Err(format!(
                "budget: subject '{kind}' does not take max; only group does"
            ));
        },
        _ => {},
    }

    let sources = binding.from.as_slice();
    if sources.is_empty() {
        return Err(format!("budget: subject '{kind}' has an empty source list"));
    }

    for source in sources {
        let name = String::from(source.clone());
        if source.is_set() && binding.kind != SubjectKind::Group {
            return Err(format!(
                "budget: subject '{kind}' takes one value, but '{name}' is a set"
            ));
        }
        let capability = source.capability();
        if !capabilities.contains(capability) {
            return Err(format!(
                "budget: subject '{kind}' reads '{name}', which needs the '{capability}' \
                 capability"
            ));
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests assert parsed configuration")]
mod tests {
    use std::collections::HashSet;

    use serde_json::{Value, json};

    use super::{BudgetConfig, MissingDimensionMode, OnErrorMode, SourceRef, TenantSource};
    use crate::plugins::budget::backend::SubjectKind;

    #[test]
    fn defaults_match_the_proposal() -> Result<(), serde_json::Error> {
        let cfg: BudgetConfig = parse(json!({}))?;

        assert_eq!(
            cfg.on_error,
            OnErrorMode::Allow,
            "transient failures admit by default"
        );
        assert_eq!(
            cfg.on_missing_dimension,
            MissingDimensionMode::Deny,
            "a missing dimension denies by default"
        );
        let bound: Vec<(SubjectKind, Vec<String>, Option<usize>)> = cfg
            .identity
            .subjects
            .iter()
            .map(|b| {
                let sources = b
                    .from
                    .as_slice()
                    .iter()
                    .cloned()
                    .map(String::from)
                    .collect();
                (b.kind, sources, b.max_groups())
            })
            .collect();
        assert_eq!(
            bound,
            vec![
                (SubjectKind::User, vec!["subject.id".to_owned()], None),
                (
                    SubjectKind::Group,
                    vec!["subject.teams".to_owned()],
                    Some(50)
                ),
                (
                    SubjectKind::Organization,
                    vec!["claim.org_id".to_owned()],
                    None
                ),
            ],
            "the default bindings are user, capped group and organization"
        );
        Ok(())
    }

    #[test]
    fn defaults_validate_with_the_documented_capabilities() -> Result<(), String> {
        let cfg = defaults().map_err(|e| e.to_string())?;

        cfg.validate(&caps(&["read_subject", "read_teams", "read_claims"]))
    }

    #[test]
    fn default_group_without_read_teams_is_refused() {
        let err = defaults()
            .map_err(|e| e.to_string())
            .and_then(|cfg| cfg.validate(&caps(&["read_subject", "read_claims"])));

        assert_eq!(
            err,
            Err(
                "budget: subject 'group' reads 'subject.teams', which needs the 'read_teams' \
                 capability"
                    .to_owned()
            ),
            "an uncovered source would silently drop every group"
        );
    }

    #[test]
    fn unknown_fields_are_refused() {
        for config in [
            json!({ "onError": "deny" }),
            json!({ "identity": { "subject": [] } }),
            json!({ "identity": { "subjects": [{ "kind": "user", "from": "subject.id", "cap": 1 }] } }),
        ] {
            assert!(parse(config.clone()).is_err(), "{config} must be refused");
        }
    }

    #[test]
    fn unknown_kinds_and_modes_are_refused() {
        for config in [
            json!({ "identity": { "subjects": [{ "kind": "tenant", "from": "claim.tenant" }] } }),
            json!({ "on_error": "ignore" }),
            json!({ "on_missing_dimension": "skip" }),
        ] {
            assert!(parse(config.clone()).is_err(), "{config} must be refused");
        }
    }

    #[test]
    fn source_vocabulary_round_trips() -> Result<(), String> {
        for raw in [
            "subject.id",
            "subject.teams",
            "claim.org_id",
            "client.client_id",
            "client.claim.tenant_group",
        ] {
            let source = SourceRef::try_from(raw.to_owned())?;
            assert_eq!(String::from(source), raw, "{raw} must round-trip");
        }
        Ok(())
    }

    #[test]
    fn unknown_and_unsupported_sources_are_refused() {
        for raw in [
            "subject.name",
            "claim.",
            "client.claim.",
            "header.x-org",
            "metadata.org.id",
        ] {
            assert!(
                SourceRef::try_from(raw.to_owned()).is_err(),
                "{raw} must be refused"
            );
        }
    }

    #[test]
    fn an_unknown_source_in_config_is_named_in_the_error() {
        let err = parse(json!({
            "identity": { "subjects": [{ "kind": "user", "from": ["subject.id", "subject.nmae"] }] }
        }));

        assert!(
            err.as_ref()
                .is_err_and(|e| e.to_string().contains("'subject.nmae'")),
            "the load error must name the typo'd entry: {:?}",
            err.err()
        );
    }

    #[test]
    fn metadata_sources_name_the_missing_carry_over() {
        let err = SourceRef::try_from("metadata.org_lookup.org_id".to_owned());

        assert!(
            err.as_ref()
                .is_err_and(|e| e.contains("ratelimit.llm_input")),
            "the refusal must say why metadata is unsupported: {err:?}"
        );
    }

    #[test]
    fn candidate_lists_parse_in_order() -> Result<(), serde_json::Error> {
        let cfg: BudgetConfig = parse(json!({
            "identity": { "subjects": [
                { "kind": "organization", "from": ["claim.org_id", "client.claim.org_id"] }
            ] }
        }))?;

        let sources: Vec<String> = cfg
            .identity
            .subjects
            .iter()
            .flat_map(|b| b.from.as_slice().iter().cloned().map(String::from))
            .collect();
        assert_eq!(
            sources,
            ["claim.org_id", "client.claim.org_id"],
            "candidate order is kept"
        );
        Ok(())
    }

    #[test]
    fn invalid_bindings_are_refused_naming_the_subject() -> Result<(), serde_json::Error> {
        let all = caps(&["read_subject", "read_teams", "read_claims", "read_client"]);
        let cases = [
            (
                json!([
                    { "kind": "user", "from": "subject.id" },
                    { "kind": "user", "from": "claim.email" }
                ]),
                "subject kind 'user' is bound more than once",
            ),
            (
                json!([{ "kind": "user", "from": [] }]),
                "subject 'user' has an empty source list",
            ),
            (
                json!([{ "kind": "organization", "from": "claim.org_id", "max": 3 }]),
                "subject 'organization' does not take max",
            ),
            (
                json!([{ "kind": "group", "from": "subject.teams", "max": 0 }]),
                "max must be greater than zero",
            ),
            (
                json!([{ "kind": "user", "from": "subject.teams" }]),
                "'subject.teams' is a set",
            ),
        ];

        for (subjects, expected) in cases {
            let cfg: BudgetConfig = parse(json!({ "identity": { "subjects": subjects } }))?;
            let err = cfg.validate(&all);
            assert!(
                err.as_ref().is_err_and(|e| e.contains(expected)),
                "expected an error containing {expected:?}, got {err:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn client_sources_need_read_client() -> Result<(), serde_json::Error> {
        let cfg: BudgetConfig = parse(json!({
            "identity": { "subjects": [{ "kind": "user", "from": "client.client_id" }] }
        }))?;

        let err = cfg.validate(&caps(&["read_subject"]));

        assert!(
            err.as_ref().is_err_and(|e| e.contains("'read_client'")),
            "client sources are gated by read_client: {err:?}"
        );
        Ok(())
    }

    #[test]
    fn an_empty_subject_list_is_valid() -> Result<(), String> {
        let cfg: BudgetConfig =
            parse(json!({ "identity": { "subjects": [] } })).map_err(|e| e.to_string())?;

        assert!(
            cfg.identity.subjects.is_empty(),
            "an explicit empty list replaces the defaults"
        );
        cfg.validate(&HashSet::new())
    }

    #[test]
    fn a_missing_tenant_is_refused() {
        let err = serde_json::from_value::<BudgetConfig>(json!({ "identity": { "subjects": [] } }));

        assert!(
            err.as_ref()
                .is_err_and(|e| e.to_string().contains("tenant")),
            "without a tenant there is nothing to key the read on: {:?}",
            err.err()
        );
    }

    #[test]
    fn a_tenant_must_be_an_rfc_1123_subdomain() -> Result<(), serde_json::Error> {
        for valid in ["team-alpha", "a", "acme.prod-1"] {
            let cfg = parse(json!({ "identity": { "tenant": { "value": valid } } }))?;
            assert_eq!(cfg.validate(&all_caps()), Ok(()), "{valid} is valid");
        }
        let long_label = "a".repeat(64);
        for invalid in [
            "",
            "Team",
            "-a",
            "a-",
            "a..b",
            "a_b",
            " a",
            long_label.as_str(),
        ] {
            let cfg = parse(json!({ "identity": { "tenant": { "value": invalid } } }))?;
            assert!(
                cfg.validate(&all_caps())
                    .is_err_and(|e| e.contains("RFC 1123")),
                "{invalid:?} must be refused"
            );
        }
        Ok(())
    }

    #[test]
    fn tenant_from_is_refused_until_the_engine_provides_tenant_id() -> Result<(), serde_json::Error>
    {
        let cases = [
            ("tenant.id", "does not provide yet"),
            ("claim.tenant", "never comes from the request"),
        ];

        for (source, expected) in cases {
            let cfg = parse(json!({ "identity": { "tenant": { "from": source } } }))?;
            assert_eq!(
                cfg.identity.tenant,
                TenantSource::From(source.to_owned()),
                "from parses"
            );
            assert_eq!(
                cfg.identity.tenant_value(),
                None,
                "from is not a literal tenant"
            );
            let err = cfg.validate(&all_caps());
            assert!(
                err.as_ref().is_err_and(|e| e.contains(expected)),
                "{source}: expected {expected:?} in {err:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_tenant_with_both_forms_is_refused() {
        let err = parse(json!({
            "identity": { "tenant": { "value": "team-alpha", "from": "tenant.id" } }
        }));

        assert!(err.is_err(), "value and from are mutually exclusive");
    }

    #[test]
    fn connection_is_required_and_strict() {
        let missing = serde_json::from_value::<BudgetConfig>(json!({
            "identity": { "tenant": { "value": "team-alpha" } }
        }));
        let prefixed = parse(json!({
            "connection": { "endpoint": "localhost:6379", "key_prefix": "budget:" }
        }));
        let ttl =
            parse(json!({ "connection": { "endpoint": "localhost:6379", "ttl_seconds": 5 } }));

        assert!(missing.is_err(), "the flag store connection is required");
        assert!(prefixed.is_err(), "a key prefix would make every read miss");
        assert!(ttl.is_err(), "session-store fields are refused");
    }

    #[test]
    fn connection_enforces_the_shared_valkey_rules() {
        let plaintext = parse(json!({ "connection": { "endpoint": "valkey.metering.svc:6379" } }));
        let tls = parse(json!({
            "connection": {
                "endpoint": "valkey.metering.svc:6379",
                "tls": true,
                "username": "praxis-ro",
                "password": "secret",
                "command_timeout_ms": 100
            }
        }));

        assert!(
            plaintext
                .as_ref()
                .is_err_and(|e| e.to_string().contains("TLS")),
            "TLS is required off localhost: {:?}",
            plaintext.err()
        );
        let cfg = tls.expect("a TLS endpoint with credentials parses");
        assert!(cfg.connection.settings().tls_enabled(), "TLS is on");
        assert_eq!(
            cfg.connection.settings().command_timeout_ms,
            100,
            "timeouts pass through"
        );
    }

    #[test]
    fn connection_errors_never_show_the_password() {
        let err = parse(json!({
            "connection": {
                "endpoint": "redis://praxis-ro:hunter2@valkey.metering.svc:6379",
                "password": "hunter2"
            }
        }));

        assert!(
            err.as_ref()
                .is_err_and(|e| !e.to_string().contains("hunter2")),
            "credentials are redacted: {:?}",
            err.err()
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Parses `config`, adding the test tenant and connection when absent.
    fn parse(mut config: Value) -> Result<BudgetConfig, serde_json::Error> {
        if let Some(root) = config.as_object_mut() {
            let identity = root.entry("identity").or_insert_with(|| json!({}));
            if let Some(identity) = identity.as_object_mut() {
                identity
                    .entry("tenant")
                    .or_insert_with(|| json!({ "value": "team-alpha" }));
            }
            root.entry("connection")
                .or_insert_with(|| json!({ "endpoint": "localhost:6379" }));
        }
        serde_json::from_value(config)
    }

    fn defaults() -> Result<BudgetConfig, serde_json::Error> {
        parse(json!({}))
    }

    fn all_caps() -> HashSet<String> {
        caps(&["read_subject", "read_teams", "read_claims", "read_client"])
    }

    fn caps(names: &[&str]) -> HashSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }
}
