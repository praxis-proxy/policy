// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The `assertions.request.credential` block: a table translating a router's
// credential reference into a declared secret and a presentation, and the
// per-level narrowing of which rows a route may use.
//
// Declaring the table binds nothing. A route or bundle opts in with `allow:`,
// and every later contribution can only shrink what it allowed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use serde::Serialize;
use thiserror::Error;

use super::AssertionLevel;
use super::config::{CALLER_CREDENTIAL_HEADERS, Presentation, SigV4Presentation};
use super::floor;
use crate::assertions::Direction;
use crate::config::{ConfigScope, unknown_keys_in, unknown_keys_message};
use crate::secrets::SecretsConfig;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The longest Secret name and data key Kubernetes accepts.
const MAX_SUBDOMAIN: usize = 253;

/// The longest namespace Kubernetes accepts.
const MAX_LABEL: usize = 63;

/// The provider kind whose references are filesystem paths.
const FILE_PROVIDER: &str = "file";

// -----------------------------------------------------------------------------
// Credential Reference
// -----------------------------------------------------------------------------

/// A credential as a router names it, before any secret is chosen.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum CredentialReference {
    /// A key of a Kubernetes Secret.
    KubernetesSecret(KubernetesSecretRef),
}

impl CredentialReference {
    /// Reference a key of a Kubernetes Secret.
    ///
    /// ```
    /// use praxis_policy_core::assertions::CredentialReference;
    ///
    /// let reference = CredentialReference::kubernetes_secret("openai-provider", "grid", "API_KEY")?;
    /// assert_eq!(reference.to_string(), "kubernetes_secret grid/openai-provider/API_KEY");
    /// assert!(CredentialReference::kubernetes_secret("OpenAI", "grid", "token").is_err());
    /// # Ok::<(), praxis_policy_core::assertions::CredentialReferenceError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`CredentialReferenceError`] naming the first field Kubernetes
    /// would not accept.
    pub fn kubernetes_secret(
        name: impl Into<String>,
        namespace: impl Into<String>,
        key: impl Into<String>,
    ) -> Result<Self, CredentialReferenceError> {
        KubernetesSecretRef::new(name, namespace, key).map(Self::KubernetesSecret)
    }

    /// The `<name>/<key>` tail a mounted Secret's file path ends in.
    fn mount_suffix(&self) -> String {
        match self {
            Self::KubernetesSecret(secret) => format!("{}/{}", secret.name, secret.key),
        }
    }
}

impl fmt::Display for CredentialReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KubernetesSecret(secret) => write!(
                f,
                "kubernetes_secret {}/{}/{}",
                secret.namespace, secret.name, secret.key
            ),
        }
    }
}

/// The location of one value in a Kubernetes Secret.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct KubernetesSecretRef {
    name: String,
    namespace: String,
    key: String,
}

impl KubernetesSecretRef {
    /// Build a reference from its three validated fields.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialReferenceError`] naming the first field Kubernetes
    /// would not accept.
    pub fn new(
        name: impl Into<String>,
        namespace: impl Into<String>,
        key: impl Into<String>,
    ) -> Result<Self, CredentialReferenceError> {
        let (name, namespace, key) = (name.into(), namespace.into(), key.into());
        for (field, value, valid, rule) in [
            (
                "name",
                &name,
                is_dns_subdomain(&name),
                "a DNS-1123 subdomain of at most 253 bytes",
            ),
            (
                "namespace",
                &namespace,
                is_dns_label(&namespace) && namespace.len() <= MAX_LABEL,
                "a DNS-1123 label of at most 63 bytes",
            ),
            (
                "key",
                &key,
                is_secret_key(&key),
                "a Secret data key of at most 253 bytes: letters, digits, `-`, `_` and `.`, and \
                 not `.`, `..` or a name starting with `..`",
            ),
        ] {
            if !valid {
                return Err(CredentialReferenceError {
                    field,
                    length: value.len(),
                    rule,
                });
            }
        }
        Ok(Self {
            name,
            namespace,
            key,
        })
    }

    /// The Secret's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The data key inside the Secret.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The Secret's namespace.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
}

/// A credential reference field Kubernetes would not accept.
///
/// Carries the field and its length, never the rejected text, because a
/// publisher may have received it from outside.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("credential reference `{field}` ({length} bytes) must be {rule}")]
pub struct CredentialReferenceError {
    field: &'static str,
    length: usize,
    rule: &'static str,
}

impl CredentialReferenceError {
    /// The field that was refused.
    #[must_use]
    pub fn field(&self) -> &'static str {
        self.field
    }
}

// -----------------------------------------------------------------------------
// Authored Block
// -----------------------------------------------------------------------------

/// One level's `credential:` block.
#[derive(Debug, Clone, Default, Serialize)]
#[non_exhaustive]
pub struct CredentialBlock {
    /// The secrets this level lets a request bind. Present means the level
    /// opts in, even when empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<BTreeSet<String>>,

    /// Whether a routing decision that requires no credential may proceed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_uncredentialed: Option<bool>,

    /// The table this level declares. One level owns it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping: Option<Vec<Arc<CredentialMapping>>>,

    /// Caller credential headers to remove beyond the ones always removed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strip: Vec<String>,
}

/// One row of the table: the secret a reference stands for, where it may be
/// sent, and how it is written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct CredentialMapping {
    /// The clusters this credential may be sent to.
    pub clusters: BTreeSet<String>,

    /// How the secret is written onto the request.
    pub present: Presentation,

    /// The reference a router names.
    #[serde(rename = "ref")]
    pub reference: CredentialReference,

    /// The declared secret the reference stands for.
    pub secret: String,
}

impl CredentialBlock {
    /// Read a `credential:` block. `where_` locates it for a diagnostic.
    pub(crate) fn parse(raw: &serde_yaml::Value, where_: &str) -> Result<Self, String> {
        let map = closed_mapping(raw, ConfigScope::AssertionCredential, where_)?;
        let mapping = match map.get("mapping") {
            None => None,
            Some(value) => {
                let rows = value
                    .as_sequence()
                    .filter(|rows| !rows.is_empty())
                    .ok_or_else(|| format!("{where_}.mapping must be a non-empty list of rows"))?;
                Some(
                    rows.iter()
                        .enumerate()
                        .map(|(i, row)| {
                            CredentialMapping::parse(row, &format!("{where_}.mapping[{i}]"))
                                .map(Arc::new)
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                )
            },
        };
        let allow = match map.get("allow") {
            None => None,
            Some(value) => Some(
                string_list(value, &format!("{where_}.allow"))?
                    .into_iter()
                    .collect(),
            ),
        };
        let allow_uncredentialed = match map.get("allow_uncredentialed") {
            None => None,
            Some(value) => Some(
                value
                    .as_bool()
                    .ok_or_else(|| format!("{where_}.allow_uncredentialed must be a boolean"))?,
            ),
        };
        let strip = match map.get("strip") {
            None => Vec::new(),
            Some(value) => string_list(value, &format!("{where_}.strip"))?,
        };
        Ok(Self {
            allow,
            allow_uncredentialed,
            mapping,
            strip,
        })
    }

    /// Check what one block can get wrong on its own.
    pub(crate) fn validate(&self, where_: &str, secrets: &SecretsConfig) -> Result<(), String> {
        for name in &self.strip {
            if let Some(defect) = super::config::field_name_defect(name) {
                return Err(format!("{where_}.strip entry `{name}` {defect}"));
            }
            if name.contains('*') {
                return Err(format!(
                    "{where_}.strip entry `{name}` is a pattern; name each caller credential \
                     header here, or put the pattern in `{}.strip`",
                    Direction::Request.label()
                ));
            }
            if floor::is_floor(Direction::Request, name) {
                return Err(format!(
                    "{where_}.strip entry `{name}` is in the request protocol floor and cannot be \
                     removed"
                ));
            }
        }
        if self.allow_uncredentialed.is_some() && self.allow.is_none() {
            return Err(format!(
                "{where_}.allow_uncredentialed needs `allow:` beside it; only a level that opts in \
                 decides whether a keyless candidate may proceed"
            ));
        }
        if let Some(rows) = &self.mapping {
            validate_rows(rows, where_, secrets)?;
        }
        Ok(())
    }

    /// Every header this block removes from a caller's request, lowercase.
    ///
    /// The Praxis `policy` filter reads it to check its pipeline at load.
    #[must_use]
    pub fn caller_headers(&self) -> BTreeSet<String> {
        self.strip
            .iter()
            .map(String::as_str)
            .chain(
                self.mapping
                    .iter()
                    .flatten()
                    .flat_map(|row| row.present.headers()),
            )
            .chain(CALLER_CREDENTIAL_HEADERS)
            .map(str::to_lowercase)
            .collect()
    }
}

impl CredentialMapping {
    /// Read one `mapping:` row.
    fn parse(raw: &serde_yaml::Value, where_: &str) -> Result<Self, String> {
        let map = closed_mapping(raw, ConfigScope::CredentialMapping, where_)?;
        let reference = parse_reference(required(map, "ref", where_)?, &format!("{where_}.ref"))?;
        let secret = required(map, "secret", where_)?
            .as_str()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| format!("{where_}.secret must name a `secrets.values` entry"))?
            .to_owned();
        let present = Presentation::parse(required(map, "present", where_)?, where_)?;
        let listed = string_list(
            required(map, "clusters", where_)?,
            &format!("{where_}.clusters"),
        )?;
        if listed.is_empty() {
            return Err(format!(
                "{where_}.clusters is empty, so the credential could never be sent; name the \
                 clusters of the provider it belongs to"
            ));
        }
        let mut clusters = BTreeSet::new();
        for cluster in listed {
            if clusters.contains(&cluster) {
                return Err(format!("{where_}.clusters names `{cluster}` twice"));
            }
            clusters.insert(cluster);
        }
        Ok(Self {
            clusters,
            present,
            reference,
            secret,
        })
    }
}

/// Check a table's rows against the declared secrets and against each other.
fn validate_rows(
    rows: &[Arc<CredentialMapping>],
    where_: &str,
    secrets: &SecretsConfig,
) -> Result<(), String> {
    let mut by_secret: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_reference: BTreeMap<&CredentialReference, (usize, &Presentation)> = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        let at = format!("{where_}.mapping[{i}]");
        row.present.check_target(&at)?;
        if let Presentation::SigV4(sigv4) = &row.present {
            validate_sigv4(sigv4, &at, secrets)?;
        }
        if !secrets.values.contains_key(&row.secret) {
            return Err(format!(
                "{at}.secret names `{}`, which `secrets.values` does not declare",
                row.secret
            ));
        }
        if let Some(first) = by_secret.insert(&row.secret, i) {
            return Err(format!(
                "{at} maps secret `{}`, which mapping[{first}] already maps; a secret stands for \
                 one reference",
                row.secret
            ));
        }
        match by_reference.get(&row.reference) {
            Some((first, present)) if !present.same_as(&row.present) => {
                return Err(format!(
                    "{at} presents {} as {}, but mapping[{first}] presents it as {present}; rows \
                     sharing a reference must share a presentation",
                    row.reference, row.present
                ));
            },
            Some(_) => {},
            None => {
                by_reference.insert(&row.reference, (i, &row.present));
            },
        }
    }
    Ok(())
}

/// Check a `sigv4` row's companion secrets, and that this process can sign.
///
/// Under `fips`, HMAC needs the FIPS provider as the OpenSSL default. Checking
/// at load refuses the row before any request instead of failing each one.
fn validate_sigv4(
    sigv4: &SigV4Presentation,
    at: &str,
    secrets: &SecretsConfig,
) -> Result<(), String> {
    #[cfg(feature = "fips")]
    if let Err(error) = crate::crypto::require_fips_default() {
        return Err(format!(
            "{at}: `present: sigv4` signs with HMAC-SHA256, which under the `fips` feature \
             needs the OpenSSL FIPS provider as the process default: {error}"
        ));
    }
    for (key, name) in [
        ("access_key_id", Some(&sigv4.access_key_id)),
        ("session_token", sigv4.session_token.as_ref()),
    ] {
        if let Some(name) = name
            && !secrets.values.contains_key(name)
        {
            return Err(format!(
                "{at}.present.sigv4.{key} names `{name}`, which `secrets.values` does not declare"
            ));
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Resolution
// -----------------------------------------------------------------------------

/// The routed credential contract in force for one opted-in route.
#[derive(Debug, Clone)]
pub struct ResolvedCredential {
    allowed: BTreeSet<String>,
    allow_uncredentialed: bool,
    declared_in: String,
    removals: BTreeSet<String>,
    table: Vec<Arc<CredentialMapping>>,
}

impl ResolvedCredential {
    /// Whether a routing decision that requires no credential may proceed.
    #[must_use]
    pub fn allow_uncredentialed(&self) -> bool {
        self.allow_uncredentialed
    }

    /// The level that declared the table.
    #[must_use]
    pub fn declared_in(&self) -> &str {
        &self.declared_in
    }

    /// The caller headers to remove, lowercase.
    #[must_use]
    pub fn removals(&self) -> &BTreeSet<String> {
        &self.removals
    }

    /// The rows this route may bind, in table order.
    pub fn selectable(&self) -> impl Iterator<Item = &Arc<CredentialMapping>> {
        self.table
            .iter()
            .filter(|row| self.allowed.contains(&row.secret))
    }

    /// Every declared row, whether or not this route may bind it.
    #[must_use]
    pub fn table(&self) -> &[Arc<CredentialMapping>] {
        &self.table
    }
}

/// Accumulates the `credential:` blocks of one scope, broadest level first.
///
/// Shared by the load check and by request-time resolution, so a widening the
/// first refuses is never one the second applies.
#[derive(Debug, Default)]
pub(crate) struct CredentialAccumulator {
    allowed: Option<Allowed>,
    strip: BTreeSet<String>,
    table: Option<(String, Vec<Arc<CredentialMapping>>)>,
}

/// What the levels read so far allow.
#[derive(Debug)]
struct Allowed {
    level: AssertionLevel,
    secrets: BTreeSet<String>,
    uncredentialed: bool,
}

impl CredentialAccumulator {
    /// Add one level's block.
    ///
    /// # Errors
    ///
    /// Returns a reason when the block would widen or redefine what the levels
    /// before it declared, or opts in at a level that may not.
    pub(crate) fn add(
        &mut self,
        block: &CredentialBlock,
        level: AssertionLevel,
        declared_in: &str,
    ) -> Result<(), String> {
        self.strip
            .extend(block.strip.iter().map(|name| name.to_lowercase()));
        if let Some(rows) = &block.mapping {
            if let Some((owner, _)) = &self.table {
                return Err(format!(
                    "declares `credential.mapping`, which {owner} already declares; one level owns \
                     the table, and the others narrow it with `allow:`"
                ));
            }
            self.table = Some((declared_in.to_owned(), rows.clone()));
        }
        let Some(allow) = &block.allow else {
            return Ok(());
        };
        if matches!(
            level,
            AssertionLevel::Global | AssertionLevel::EntityDefault
        ) {
            return Err(
                "declares `credential.allow`, which would opt in every route it reaches; opt in \
                 on a route or a group"
                    .to_owned(),
            );
        }
        let Some((_, rows)) = &self.table else {
            return Err(
                "declares `credential.allow`, but no level above it declares `credential.mapping`"
                    .to_owned(),
            );
        };
        // Bundles have no order among themselves, so one is not "inside"
        // another: each narrows the table, and the results intersect.
        let inherited = self
            .allowed
            .as_ref()
            .filter(|held| held.level != AssertionLevel::Bundle || level != AssertionLevel::Bundle);
        let outside: Vec<&str> = allow
            .iter()
            .map(String::as_str)
            .filter(|name| match inherited {
                Some(held) => !held.secrets.contains(*name),
                None => !rows.iter().any(|row| row.secret == *name),
            })
            .collect();
        if !outside.is_empty() {
            return Err(format!(
                "declares `credential.allow` naming {}, outside the set it inherits; a lower level \
                 may only narrow",
                outside.join(", ")
            ));
        }
        if block.allow_uncredentialed == Some(true)
            && inherited.is_some_and(|held| !held.uncredentialed)
        {
            return Err(
                "sets `credential.allow_uncredentialed: true` where the level above it does not; a \
                 lower level may only turn it off"
                    .to_owned(),
            );
        }
        self.allowed = Some(match self.allowed.take() {
            None => Allowed {
                level,
                secrets: allow.clone(),
                uncredentialed: block.allow_uncredentialed.unwrap_or(false),
            },
            Some(held) => Allowed {
                uncredentialed: held.uncredentialed
                    && block
                        .allow_uncredentialed
                        .unwrap_or(level != AssertionLevel::Bundle),
                secrets: held.secrets.intersection(allow).cloned().collect(),
                level,
            },
        });
        Ok(())
    }

    /// The contract in force, or `None` when no level opted in.
    pub(crate) fn finish(self) -> Option<ResolvedCredential> {
        let allowed = self.allowed?;
        let (declared_in, table) = self.table?;
        let mut removals = self.strip;
        removals.extend(
            table
                .iter()
                .flat_map(|row| row.present.headers())
                .map(str::to_lowercase),
        );
        removals.extend(CALLER_CREDENTIAL_HEADERS.map(str::to_owned));
        Some(ResolvedCredential {
            allow_uncredentialed: allowed.uncredentialed,
            allowed: allowed.secrets,
            declared_in,
            removals,
            table,
        })
    }
}

// -----------------------------------------------------------------------------
// Findings
// -----------------------------------------------------------------------------

/// A row whose `file` secret does not follow its reference's mount layout.
///
/// Not a refusal, because a projected mount may use any layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnpairedReference {
    /// The reference the row names.
    pub reference: String,
    /// The secret it maps to.
    pub secret: String,
    /// The provider reference that secret reads.
    pub provider_ref: String,
    /// The path tail the reference suggests.
    pub expected_suffix: String,
}

/// Check one row's pairing, or `None` when it follows the layout or reads a
/// provider whose references are not paths.
pub(crate) fn unpaired_reference(
    row: &CredentialMapping,
    secrets: &SecretsConfig,
) -> Option<UnpairedReference> {
    let value = secrets.values.get(&row.secret)?;
    let provider = secrets.providers.get(&value.provider)?;
    let expected_suffix = row.reference.mount_suffix();
    if provider.kind != FILE_PROVIDER
        || std::path::Path::new(&value.reference).ends_with(&expected_suffix)
    {
        return None;
    }
    Some(UnpairedReference {
        expected_suffix,
        provider_ref: value.reference.clone(),
        reference: row.reference.to_string(),
        secret: row.secret.clone(),
    })
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// A mapping holding only the keys its scope accepts.
fn closed_mapping<'a>(
    raw: &'a serde_yaml::Value,
    scope: ConfigScope,
    where_: &str,
) -> Result<&'a serde_yaml::Mapping, String> {
    let map = raw
        .as_mapping()
        .ok_or_else(|| format!("{where_} must be a mapping"))?;
    let unknown = unknown_keys_in(scope, map, &[]);
    if unknown.is_empty() {
        return Ok(map);
    }
    Err(format!(
        "{where_} has {}",
        unknown_keys_message(scope, &unknown)
    ))
}

/// A key the mapping must carry.
fn required<'a>(
    map: &'a serde_yaml::Mapping,
    key: &str,
    where_: &str,
) -> Result<&'a serde_yaml::Value, String> {
    map.get(key)
        .ok_or_else(|| format!("{where_} needs a `{key}:`"))
}

/// A list of non-blank strings, as written.
fn string_list(raw: &serde_yaml::Value, where_: &str) -> Result<Vec<String>, String> {
    let items = raw
        .as_sequence()
        .ok_or_else(|| format!("{where_} must be a list of names"))?;
    items
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|name| !name.trim().is_empty())
                .map(str::to_owned)
                .ok_or_else(|| format!("{where_} entries must be non-empty names"))
        })
        .collect()
}

/// Read a row's `ref:`.
fn parse_reference(raw: &serde_yaml::Value, where_: &str) -> Result<CredentialReference, String> {
    let map = closed_mapping(raw, ConfigScope::CredentialReference, where_)?;
    let raw = required(map, "kubernetes_secret", where_)?;
    let where_ = format!("{where_}.kubernetes_secret");
    let map = closed_mapping(raw, ConfigScope::KubernetesSecretReference, &where_)?;
    let field = |key: &str| {
        required(map, key, &where_)?
            .as_str()
            .ok_or_else(|| format!("{where_}.{key} must be a string"))
    };
    CredentialReference::kubernetes_secret(field("name")?, field("namespace")?, field("key")?)
        .map_err(|cause| format!("{where_}: {cause}"))
}

/// Whether a name is a DNS-1123 subdomain.
fn is_dns_subdomain(name: &str) -> bool {
    name.len() <= MAX_SUBDOMAIN && name.split('.').all(is_dns_label)
}

/// Whether a name has DNS-1123 label form, whatever its length.
fn is_dns_label(name: &str) -> bool {
    let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let bytes = name.as_bytes();
    bytes.first().is_some_and(|byte| alphanumeric(*byte))
        && bytes.last().is_some_and(|byte| alphanumeric(*byte))
        && bytes
            .iter()
            .all(|byte| alphanumeric(*byte) || *byte == b'-')
}

/// Whether a name is a Secret data key.
fn is_secret_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_SUBDOMAIN
        && key != "."
        && !key.starts_with("..")
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;
    use crate::config::{parse_config, unpaired_credential_references};

    #[test]
    fn a_reference_accepts_what_kubernetes_accepts() {
        let long = "a".repeat(MAX_SUBDOMAIN);
        let label = "n".repeat(MAX_LABEL);
        for (name, namespace, key) in [
            ("openai-provider", "grid-demo", "API_KEY"),
            ("openai.provider.v2", "0", "api-key"),
            ("a", "ns", "token.v2"),
            ("a", "ns", ".dockerconfigjson"),
            (long.as_str(), label.as_str(), long.as_str()),
        ] {
            let reference = CredentialReference::kubernetes_secret(name, namespace, key)
                .expect("a legal reference");
            let CredentialReference::KubernetesSecret(secret) = reference;
            assert_eq!(
                (secret.name(), secret.namespace(), secret.key()),
                (name, namespace, key)
            );
        }
    }

    #[test]
    fn a_reference_refuses_each_illegal_field_without_echoing_it() {
        let long = "a".repeat(MAX_SUBDOMAIN + 1);
        let label = "n".repeat(MAX_LABEL + 1);
        for (name, namespace, key, field) in [
            ("", "ns", "k", "name"),
            ("OpenAI", "ns", "k", "name"),
            ("a_b", "ns", "k", "name"),
            ("-a", "ns", "k", "name"),
            ("a..b", "ns", "k", "name"),
            (long.as_str(), "ns", "k", "name"),
            ("a", "", "k", "namespace"),
            ("a", "a.b", "k", "namespace"),
            ("a", "ns-", "k", "namespace"),
            ("a", label.as_str(), "k", "namespace"),
            ("a", "ns", "", "key"),
            ("a", "ns", ".", "key"),
            ("a", "ns", "..", "key"),
            ("a", "ns", "..data", "key"),
            ("a", "ns", "a/b", "key"),
            ("a", "ns", "a b", "key"),
            ("a", "ns", "cl\u{e9}", "key"),
            ("a", "ns", long.as_str(), "key"),
        ] {
            let error = CredentialReference::kubernetes_secret(name, namespace, key)
                .expect_err("an illegal reference");
            assert_eq!(error.field(), field, "{name:?} {namespace:?} {key:?}");
            assert!(
                !error.to_string().contains(&long) && !error.to_string().contains("..data"),
                "{error}"
            );
        }
    }

    #[test]
    fn a_file_secret_outside_the_reference_layout_is_found() {
        let found = |reads: &str| {
            let config = parse_config(&format!(
                "
engine_settings: {{ dispatch: policy }}
secrets:
  providers:
    mounts: {{ kind: file, base_dir: /secrets }}
    shell: {{ kind: env }}
  values:
    openai: {reads}
    openai_premium: {{ provider: mounts, ref: premium/openai-provider/token }}
global:
  assertions:
    request:
      credential:
        mapping:
          - ref: {{ kubernetes_secret: {{ name: openai-provider, namespace: grid, key: token }} }}
            secret: openai
            clusters: [openai]
            present: bearer
          - ref: {{ kubernetes_secret: {{ name: openai-provider, namespace: grid, key: token }} }}
            secret: openai_premium
            clusters: [openai]
            present: bearer
"
            ))
            .expect("a mispaired row still loads");
            unpaired_credential_references(&config)
        };

        for paired in [
            "{ provider: mounts, ref: openai-provider/token }",
            "{ provider: mounts, ref: basic/openai-provider/token }",
            "{ provider: shell, ref: OPENAI_KEY }",
        ] {
            assert!(found(paired).is_empty(), "{paired}");
        }
        for swapped in ["anthropic-provider/api-key", "not-openai-provider/token"] {
            let findings = found(&format!("{{ provider: mounts, ref: {swapped} }}"));
            assert_eq!(findings.len(), 1, "only the swapped row is reported");
            let (row, finding) = findings.first().expect("one finding");
            assert!(
                row.contains("global") && row.contains("mapping[0]"),
                "{row}"
            );
            assert_eq!(finding.secret, "openai");
            assert_eq!(finding.provider_ref, swapped);
            assert_eq!(finding.expected_suffix, "openai-provider/token");
        }
    }
}
