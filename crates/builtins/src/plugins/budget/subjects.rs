// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::BTreeSet;

use praxis_policy_core::extensions::Extensions;
use serde_json::Value;

use super::backend::{ResourceDimensions, Subject, SubjectKind};
use super::config::{SourceRef, SubjectBinding};
use super::normalize::{NormalizeError, normalize};

// -----------------------------------------------------------------------------
// Subjects
// -----------------------------------------------------------------------------

/// The subjects bound for one request, and the ones that could not be.
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct BoundSubjects {
    pub(super) gaps: Vec<Gap>,
    pub(super) subjects: Vec<Subject>,
}

/// A subject that is missing, or read without its own budget.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct Gap {
    pub(super) kind: SubjectKind,
    pub(super) reason: GapReason,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum GapReason {
    /// No source produced a value.
    Missing,
    /// The value was refused by `normalize()`.
    Rejected(NormalizeError),
    /// A group name containing `/`: read, but no policy can budget it yet.
    SlashInGroup,
    /// The source holds a value of the wrong shape, such as a number or a
    /// list for a single-valued kind.
    Unsupported,
}

/// Group bindings that deny the request rather than leave a gap: skipping a
/// group would silently skip its budget.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum BindError {
    GroupRejected(NormalizeError),
    /// The source holds something other than a string or a list of strings,
    /// such as `["eng", 42]`.
    GroupUnsupported,
    TooManyGroups {
        count: usize,
        max: usize,
    },
}

/// Binds every configured subject from the settled request context.
pub(super) fn bind_subjects(
    bindings: &[SubjectBinding],
    extensions: &Extensions,
) -> Result<BoundSubjects, BindError> {
    let mut bound = BoundSubjects::default();
    for binding in bindings {
        let raw = binding
            .from
            .as_slice()
            .iter()
            .filter_map(|source| read(source, extensions))
            .find(Raw::is_present);
        match binding.max_groups() {
            Some(max) => bind_groups(raw, max, &mut bound)?,
            None => bind_single(binding.kind, raw, &mut bound),
        }
    }
    Ok(bound)
}

// -----------------------------------------------------------------------------
// Resource
// -----------------------------------------------------------------------------

/// The resource dimensions of one request, with any that are missing.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct BoundResource {
    pub(super) dimensions: ResourceDimensions,
    pub(super) missing_model: bool,
    pub(super) missing_provider: bool,
}

/// Reads the model and provider from the request's llm extension. A value
/// `normalize()` refuses is a missing dimension.
pub(super) fn bind_resource(extensions: &Extensions) -> BoundResource {
    let llm = extensions.llm.as_deref();
    let model = llm.and_then(|llm| normalized(llm.model_id.as_deref()));
    let provider = llm.and_then(|llm| normalized(llm.provider.as_deref()));
    BoundResource {
        missing_model: model.is_none(),
        missing_provider: provider.is_none(),
        dimensions: ResourceDimensions { model, provider },
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// A source's value before normalization.
enum Raw<'a> {
    Many(Vec<&'a str>),
    One(&'a str),
    Unsupported,
}

impl Raw<'_> {
    fn is_present(&self) -> bool {
        match self {
            Self::Many(values) => !values.is_empty(),
            Self::One(value) => !value.trim().is_empty(),
            Self::Unsupported => true,
        }
    }
}

fn read<'a>(source: &SourceRef, extensions: &'a Extensions) -> Option<Raw<'a>> {
    let security = extensions.security.as_deref()?;
    match source {
        SourceRef::Claim(name) => security.subject.as_ref()?.claims.get(name).map(claim),
        SourceRef::ClientClaim(name) => security.client.as_ref()?.claims.get(name).map(claim),
        SourceRef::ClientId => Some(Raw::One(&security.client.as_ref()?.client_id)),
        SourceRef::SubjectId => security.subject.as_ref()?.id.as_deref().map(Raw::One),
        SourceRef::SubjectTeams => {
            let teams = &security.subject.as_ref()?.teams;
            Some(Raw::Many(teams.iter().map(String::as_str).collect()))
        },
    }
}

fn claim(value: &Value) -> Raw<'_> {
    match value {
        Value::String(value) => Raw::One(value),
        Value::Array(values) => values
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()
            .map_or(Raw::Unsupported, Raw::Many),
        Value::Null => Raw::Many(Vec::new()),
        Value::Bool(_) | Value::Number(_) | Value::Object(_) => Raw::Unsupported,
    }
}

fn bind_single(kind: SubjectKind, raw: Option<Raw<'_>>, bound: &mut BoundSubjects) {
    let gap = |reason| Gap { kind, reason };
    match raw {
        None => bound.gaps.push(gap(GapReason::Missing)),
        Some(Raw::Many(_) | Raw::Unsupported) => bound.gaps.push(gap(GapReason::Unsupported)),
        Some(Raw::One(value)) => match normalize(value) {
            Ok(Some(id)) => bound.subjects.push(Subject {
                id: id.to_owned(),
                kind,
            }),
            Ok(None) => bound.gaps.push(gap(GapReason::Missing)),
            Err(error) => bound.gaps.push(gap(GapReason::Rejected(error))),
        },
    }
}

fn bind_groups(
    raw: Option<Raw<'_>>,
    max: usize,
    bound: &mut BoundSubjects,
) -> Result<(), BindError> {
    let gap = |reason| Gap {
        kind: SubjectKind::Group,
        reason,
    };
    let values = match raw {
        None => Vec::new(),
        Some(Raw::Unsupported) => return Err(BindError::GroupUnsupported),
        Some(Raw::One(value)) => vec![value],
        Some(Raw::Many(values)) => values,
    };

    let mut groups = BTreeSet::new();
    for value in values {
        if let Some(group) = normalize(value).map_err(BindError::GroupRejected)? {
            groups.insert(group);
        }
    }

    if groups.len() > max {
        return Err(BindError::TooManyGroups {
            count: groups.len(),
            max,
        });
    }
    if groups.is_empty() {
        bound.gaps.push(gap(GapReason::Missing));
    }
    if groups.iter().any(|group| group.contains('/')) {
        bound.gaps.push(gap(GapReason::SlashInGroup));
    }

    bound.subjects.extend(groups.into_iter().map(|id| Subject {
        id: id.to_owned(),
        kind: SubjectKind::Group,
    }));
    Ok(())
}

fn normalized(raw: Option<&str>) -> Option<String> {
    normalize(raw?).ok().flatten().map(str::to_owned)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests assert binding outcomes")]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use praxis_policy_core::extensions::{
        ClientExtension, Extensions, LLMExtension, SecurityExtension, SubjectExtension,
    };
    use serde_json::{Value, json};

    use super::{BindError, Gap, GapReason, bind_resource, bind_subjects};
    use crate::plugins::budget::backend::{Subject, SubjectKind};
    use crate::plugins::budget::config::{BudgetConfig, SubjectBinding};
    use crate::plugins::budget::normalize::NormalizeError;

    #[test]
    fn full_identity_binds_four_subjects() -> Result<(), BindError> {
        let ext = extensions(Some("alice"), &["eng", "ops"], json!({ "org_id": "acme" }));

        let bound = bind_subjects(&defaults(), &ext)?;

        assert_eq!(
            bound.subjects,
            vec![
                subject(SubjectKind::User, "alice"),
                subject(SubjectKind::Group, "eng"),
                subject(SubjectKind::Group, "ops"),
                subject(SubjectKind::Organization, "acme"),
            ],
            "a user, two groups and an organization become four subjects"
        );
        assert!(
            bound.gaps.is_empty(),
            "nothing is missing: {:?}",
            bound.gaps
        );
        Ok(())
    }

    #[test]
    fn absent_organization_adds_no_subject_and_records_a_gap() -> Result<(), BindError> {
        let ext = extensions(Some("alice"), &["eng"], json!({}));

        let bound = bind_subjects(&defaults(), &ext)?;

        assert!(
            bound
                .subjects
                .iter()
                .all(|s| s.kind != SubjectKind::Organization),
            "no organization subject without the claim"
        );
        assert_eq!(
            bound.gaps,
            vec![gap(SubjectKind::Organization, GapReason::Missing)],
            "the missing organization is counted"
        );
        Ok(())
    }

    #[test]
    fn no_identity_binds_nothing_and_never_denies() -> Result<(), BindError> {
        let bound = bind_subjects(&defaults(), &Extensions::default())?;

        assert!(bound.subjects.is_empty(), "nothing to bind");
        assert_eq!(
            bound.gaps.len(),
            3,
            "every kind is counted missing: {:?}",
            bound.gaps
        );
        Ok(())
    }

    #[test]
    fn groups_pass_unqualified_and_trimmed() -> Result<(), BindError> {
        let ext = extensions(None, &[" eng "], json!({ "org_id": "acme" }));

        let bound = bind_subjects(&defaults(), &ext)?;

        assert!(
            bound.subjects.contains(&subject(SubjectKind::Group, "eng")),
            "the group is not qualified with the organization: {:?}",
            bound.subjects
        );
        Ok(())
    }

    #[test]
    fn group_cap_allows_max_and_denies_one_more() -> Result<(), BindError> {
        let max = 50;
        let at_cap: Vec<String> = (0..max).map(|i| format!("g{i}")).collect();
        let over_cap: Vec<String> = (0..=max).map(|i| format!("g{i}")).collect();

        let allowed = bind_subjects(&defaults(), &extensions(None, &refs(&at_cap), json!({})))?;
        let denied = bind_subjects(&defaults(), &extensions(None, &refs(&over_cap), json!({})));

        assert_eq!(
            allowed.subjects.len(),
            max,
            "exactly max groups are read normally"
        );
        assert_eq!(
            denied,
            Err(BindError::TooManyGroups {
                count: max + 1,
                max
            }),
            "one group over the cap denies rather than truncates"
        );
        Ok(())
    }

    #[test]
    fn a_rejected_group_denies() {
        let ext = extensions(None, &["eng\u{0}"], json!({}));

        assert_eq!(
            bind_subjects(&defaults(), &ext),
            Err(BindError::GroupRejected(NormalizeError::ControlCharacter)),
            "skipping the group would skip its budget"
        );
    }

    #[test]
    fn a_slash_group_is_read_and_counted() -> Result<(), BindError> {
        let ext = extensions(None, &["research/eng"], json!({}));

        let bound = bind_subjects(&defaults(), &ext)?;

        assert!(
            bound
                .subjects
                .contains(&subject(SubjectKind::Group, "research/eng")),
            "the group is read verbatim"
        );
        assert!(
            bound
                .gaps
                .contains(&gap(SubjectKind::Group, GapReason::SlashInGroup)),
            "it has no budget of its own yet, so it is counted"
        );
        Ok(())
    }

    #[test]
    fn a_rejected_user_is_a_gap_not_a_denial() -> Result<(), BindError> {
        let ext = extensions(Some("al\u{7}ice"), &[], json!({}));

        let bound = bind_subjects(&defaults(), &ext)?;

        assert!(
            bound.gaps.contains(&gap(
                SubjectKind::User,
                GapReason::Rejected(NormalizeError::ControlCharacter)
            )),
            "a rejected user is counted: {:?}",
            bound.gaps
        );
        Ok(())
    }

    #[test]
    fn candidates_use_the_first_present_source() -> Result<(), BindError> {
        let bindings = bindings(json!([
            { "kind": "organization", "from": ["claim.org_id", "client.claim.org_id"] }
        ]));
        let mut ext = extensions(None, &[], json!({ "org_id": "  " }));
        with_client(&mut ext, json!({ "org_id": "from-client" }));

        let bound = bind_subjects(&bindings, &ext)?;

        assert_eq!(
            bound.subjects,
            vec![subject(SubjectKind::Organization, "from-client")],
            "a blank first candidate falls through to the next"
        );
        Ok(())
    }

    #[test]
    fn a_group_claim_of_the_wrong_shape_denies() {
        let bindings = bindings(json!([{ "kind": "group", "from": "claim.groups" }]));

        for groups in [
            json!(["blocked-group", 42]),
            json!(7),
            json!({ "eng": true }),
        ] {
            let ext = extensions(None, &[], json!({ "groups": groups }));

            assert_eq!(
                bind_subjects(&bindings, &ext),
                Err(BindError::GroupUnsupported),
                "dropping {groups} would skip its groups' budgets"
            );
        }
    }

    #[test]
    fn claim_arrays_bind_groups_and_are_unsupported_for_single_kinds() -> Result<(), BindError> {
        let bindings = bindings(json!([
            { "kind": "group", "from": "claim.groups" },
            { "kind": "user", "from": "claim.groups" },
            { "kind": "organization", "from": "claim.org_number" }
        ]));
        let ext = extensions(None, &[], json!({ "groups": ["a", "b"], "org_number": 42 }));

        let bound = bind_subjects(&bindings, &ext)?;

        assert_eq!(
            bound.subjects,
            vec![
                subject(SubjectKind::Group, "a"),
                subject(SubjectKind::Group, "b")
            ],
            "a string array binds groups"
        );
        assert_eq!(
            bound.gaps,
            vec![
                gap(SubjectKind::User, GapReason::Unsupported),
                gap(SubjectKind::Organization, GapReason::Unsupported),
            ],
            "numbers are never stringified and lists never pick one element"
        );
        Ok(())
    }

    #[test]
    fn client_id_binds_from_the_client() -> Result<(), BindError> {
        let bindings = bindings(json!([{ "kind": "user", "from": "client.client_id" }]));
        let mut ext = extensions(None, &[], json!({}));
        with_client(&mut ext, json!({}));

        let bound = bind_subjects(&bindings, &ext)?;

        assert_eq!(
            bound.subjects,
            vec![subject(SubjectKind::User, "agent-app")],
            "the client id binds"
        );
        Ok(())
    }

    #[test]
    fn resource_reads_model_and_provider() {
        let ext = with_llm(Some(" gpt-4o "), Some("openai"));

        let bound = bind_resource(&ext);

        assert_eq!(
            bound.dimensions.model.as_deref(),
            Some("gpt-4o"),
            "model is normalized"
        );
        assert_eq!(
            bound.dimensions.provider.as_deref(),
            Some("openai"),
            "provider is read"
        );
        assert!(
            !bound.missing_model && !bound.missing_provider,
            "nothing is missing"
        );
    }

    #[test]
    fn missing_or_rejected_dimensions_are_reported() {
        let none = bind_resource(&Extensions::default());
        let rejected = bind_resource(&with_llm(Some("gpt\u{0}"), None));

        assert!(
            none.missing_model && none.missing_provider,
            "no llm extension: both missing"
        );
        assert!(
            rejected.missing_model && rejected.dimensions.model.is_none(),
            "a rejected model is a missing dimension"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    fn defaults() -> Vec<SubjectBinding> {
        parse(json!({ "tenant": { "value": "team-alpha" } }))
    }

    fn bindings(subjects: Value) -> Vec<SubjectBinding> {
        parse(json!({ "subjects": subjects, "tenant": { "value": "team-alpha" } }))
    }

    fn parse(identity: Value) -> Vec<SubjectBinding> {
        serde_json::from_value::<BudgetConfig>(json!({
            "connection": { "endpoint": "localhost:6379" },
            "identity": identity
        }))
        .expect("test bindings parse")
        .identity
        .subjects
    }

    fn extensions(id: Option<&str>, teams: &[&str], claims: Value) -> Extensions {
        let claims: HashMap<String, Value> = serde_json::from_value(claims).unwrap_or_default();
        Extensions {
            security: Some(Arc::new(SecurityExtension {
                subject: Some(SubjectExtension {
                    claims,
                    id: id.map(str::to_owned),
                    teams: teams.iter().map(|t| (*t).to_owned()).collect(),
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    fn with_client(ext: &mut Extensions, claims: Value) {
        let mut security = ext.security.as_deref().cloned().unwrap_or_default();
        security.client = Some(ClientExtension {
            claims: serde_json::from_value(claims).unwrap_or_default(),
            client_id: "agent-app".to_owned(),
            ..Default::default()
        });
        ext.security = Some(Arc::new(security));
    }

    fn with_llm(model: Option<&str>, provider: Option<&str>) -> Extensions {
        Extensions {
            llm: Some(Arc::new(LLMExtension {
                model_id: model.map(str::to_owned),
                provider: provider.map(str::to_owned),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    fn refs(values: &[String]) -> Vec<&str> {
        values.iter().map(String::as_str).collect()
    }

    fn subject(kind: SubjectKind, id: &str) -> Subject {
        Subject {
            id: id.to_owned(),
            kind,
        }
    }

    fn gap(kind: SubjectKind, reason: GapReason) -> Gap {
        Gap { kind, reason }
    }
}
