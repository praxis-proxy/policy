// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::{BTreeSet, HashSet};

use serde::{Deserialize, Serialize};

use super::backend::SubjectKind;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The most groups one request may carry when `max` is not set.
pub const DEFAULT_MAX_GROUPS: usize = 50;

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
/// let cfg: BudgetConfig = serde_json::from_str("{}")?;
///
/// assert_eq!(cfg.on_error, OnErrorMode::Allow);
/// assert_eq!(cfg.identity.subjects.len(), 3);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetConfig {
    /// Where each identity subject comes from.
    #[serde(default)]
    pub identity: IdentityConfig,
    /// What a missing model or provider does.
    #[serde(default)]
    pub on_missing_dimension: MissingDimensionMode,
    /// What a transient read failure does. Permanent failures always deny.
    #[serde(default)]
    pub on_error: OnErrorMode,
}

/// The subject bindings, one per subject kind.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// The bindings; an explicit list replaces the defaults entirely.
    #[serde(default = "default_subjects")]
    pub subjects: Vec<SubjectBinding>,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            subjects: default_subjects(),
        }
    }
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
    /// A message naming the offending binding when a kind repeats, a binding
    /// has no source, `max` is set on a kind other than `group` or is zero, a
    /// set-valued source feeds a single-valued kind, or a source's capability
    /// is not declared.
    pub fn validate(&self, capabilities: &HashSet<String>) -> Result<(), String> {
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
mod tests {
    use std::collections::HashSet;

    use serde_json::json;

    use super::{BudgetConfig, MissingDimensionMode, OnErrorMode, SourceRef};
    use crate::plugins::budget::backend::SubjectKind;

    #[test]
    fn defaults_match_the_proposal() -> Result<(), serde_json::Error> {
        let cfg: BudgetConfig = serde_json::from_value(json!({}))?;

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
        let cfg = BudgetConfig::default();

        cfg.validate(&caps(&["read_subject", "read_teams", "read_claims"]))
    }

    #[test]
    fn default_group_without_read_teams_is_refused() {
        let err = BudgetConfig::default().validate(&caps(&["read_subject", "read_claims"]));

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
            assert!(
                serde_json::from_value::<BudgetConfig>(config.clone()).is_err(),
                "{config} must be refused"
            );
        }
    }

    #[test]
    fn unknown_kinds_and_modes_are_refused() {
        for config in [
            json!({ "identity": { "subjects": [{ "kind": "tenant", "from": "claim.tenant" }] } }),
            json!({ "on_error": "ignore" }),
            json!({ "on_missing_dimension": "skip" }),
        ] {
            assert!(
                serde_json::from_value::<BudgetConfig>(config.clone()).is_err(),
                "{config} must be refused"
            );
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
        let err = serde_json::from_value::<BudgetConfig>(json!({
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
        let cfg: BudgetConfig = serde_json::from_value(json!({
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
            let cfg: BudgetConfig =
                serde_json::from_value(json!({ "identity": { "subjects": subjects } }))?;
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
        let cfg: BudgetConfig = serde_json::from_value(json!({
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
        let cfg: BudgetConfig = serde_json::from_value(json!({ "identity": { "subjects": [] } }))
            .map_err(|e| e.to_string())?;

        assert!(
            cfg.identity.subjects.is_empty(),
            "an explicit empty list replaces the defaults"
        );
        cfg.validate(&HashSet::new())
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    fn caps(names: &[&str]) -> HashSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }
}
