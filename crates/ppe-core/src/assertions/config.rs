// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// The typed `assertions:` block, and the checks that make a bad one a load
// error rather than a projection that silently does nothing.
//
// Every nested mapping carries a closed key table, enforced here because these
// shapes are only reachable through this deserializer. A misspelled key is the
// failure this is for: `replace_inherted: true` would otherwise load with the
// flag false and quietly stack what its author meant to drop, which is the bug
// the `authentication:` block was bitten by.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize, Serializer};

use super::{Direction, credential::CredentialBlock, floor, source::SourcePath};
use crate::config::{ConfigScope, Pattern, unknown_keys_in, unknown_keys_message};
use crate::secrets::SecretsConfig;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The header an API-key presentation writes when none is named.
pub(crate) const API_KEY_HEADER: &str = "x-api-key";

/// The header a bearer presentation writes.
pub(crate) const BEARER_HEADER: &str = "authorization";

/// The caller credential headers removed wherever a provider credential is
/// presented.
pub const CALLER_CREDENTIAL_HEADERS: [&str; 2] = [BEARER_HEADER, API_KEY_HEADER];

/// What a request or response contract asserts and removes.
///
/// Both directions are optional and independent: a level may declare one and
/// leave the other to the levels above it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AssertionsConfig {
    /// The contract applied toward the upstream, on a pre-phase hook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<DirectionBlock>,

    /// The contract applied toward the client, on a post-phase hook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<DirectionBlock>,
}

/// One direction's contract: what to assert, and what to remove beyond it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DirectionBlock {
    /// The routed provider credential, in the request direction only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialBlock>,

    /// The headers this level asserts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<HeaderEntry>,

    /// Header names and trailing-glob patterns to remove beyond the names the
    /// entries target, which are removed whether or not this list exists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strip: Vec<StripPattern>,

    /// Drop what accumulated from the levels above, for this direction only.
    /// A routed credential is not dropped: levels may only narrow it.
    #[serde(default)]
    pub replace_inherited: bool,
}

/// One asserted header: its name, where its value comes from, and what happens
/// when the source resolves to nothing.
#[derive(Debug, Clone, Serialize)]
pub struct HeaderEntry {
    /// The target header name, as written.
    pub name: String,

    /// The one source, or the named members of a JSON object.
    #[serde(flatten)]
    pub source: AuthoredSource,

    /// What an absent source does.
    #[serde(default)]
    pub on_missing: OnMissing,

    /// How a value that is not a scalar renders into one header value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encode: Option<Encoding>,

    /// Explicit trust promotion for credential-bearing target names.
    #[serde(default)]
    pub allow_credential_target: bool,

    /// How a declared secret is written into the header. Only a request entry
    /// reading `from: secret.<name>` may carry one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub present: Option<Presentation>,
}

/// The header a credential is written to and the form it takes there.
///
/// Written as `bearer`, `api_key` for the default `x-api-key` header,
/// `{ api_key: <header> }`, or `{ sigv4: { ... } }` on a routed credential row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum Presentation {
    /// `Authorization: Bearer <secret>`.
    Bearer,

    /// The secret alone, in the named header.
    ApiKey(String),

    /// An AWS Signature Version 4 over the final request, with the secret as
    /// the secret access key. The host signs through a [`RequestSigner`].
    ///
    /// [`RequestSigner`]: crate::sigv4::RequestSigner
    #[serde(rename = "sigv4")]
    SigV4(SigV4Presentation),
}

impl Presentation {
    /// Whether two presentations write the same header in the same form.
    /// Header names compare case-insensitively.
    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Bearer, Self::Bearer) => true,
            (Self::ApiKey(a), Self::ApiKey(b)) => a.eq_ignore_ascii_case(b),
            (Self::SigV4(a), Self::SigV4(b)) => a == b,
            _ => false,
        }
    }

    /// The header this presentation writes, as configured.
    #[must_use]
    pub fn header(&self) -> &str {
        match self {
            Self::Bearer | Self::SigV4(_) => BEARER_HEADER,
            Self::ApiKey(header) => header,
        }
    }

    /// Every header this presentation writes: [`Self::header`], and for
    /// `sigv4` the `x-amz-*` headers the signer sets. `host` is not among them.
    pub fn headers(&self) -> impl Iterator<Item = &str> {
        let signed: &[&str] = match self {
            Self::SigV4(_) => &crate::sigv4::SIGNER_HEADERS,
            Self::Bearer | Self::ApiKey(_) => &[],
        };
        std::iter::once(self.header()).chain(signed.iter().copied())
    }

    /// The text written ahead of the secret.
    pub(crate) fn prefix(&self) -> &'static str {
        match self {
            Self::Bearer => "Bearer ",
            Self::ApiKey(_) | Self::SigV4(_) => "",
        }
    }

    /// Read a `present:` value. `where_` locates it for a diagnostic.
    pub(crate) fn parse(raw: &serde_yaml::Value, where_: &str) -> Result<Self, String> {
        const SHAPES: &str =
            "accepts `bearer`, `api_key`, `{ api_key: <header> }`, or `{ sigv4: { ... } }`";
        if let Some(name) = raw.as_str() {
            return match name {
                "bearer" => Ok(Self::Bearer),
                "api_key" => Ok(Self::ApiKey(API_KEY_HEADER.to_owned())),
                _ => Err(format!("{where_}: `present:` {SHAPES}")),
            };
        }
        let Some(map) = raw.as_mapping() else {
            return Err(format!("{where_}: `present:` {SHAPES}"));
        };
        let unknown = unknown_keys_in(ConfigScope::CredentialPresentation, map, &[]);
        if !unknown.is_empty() {
            return Err(format!(
                "{where_}: `present:` has {}",
                unknown_keys_message(ConfigScope::CredentialPresentation, &unknown)
            ));
        }
        if map.len() != 1 {
            return Err(format!("{where_}: `present:` {SHAPES}"));
        }
        if let Some(sigv4) = map.get("sigv4") {
            return SigV4Presentation::parse(sigv4, where_).map(Self::SigV4);
        }
        let header = map
            .get("api_key")
            .and_then(serde_yaml::Value::as_str)
            .ok_or_else(|| format!("{where_}: `present:` {SHAPES}"))?;
        if let Some(defect) = field_name_defect(header) {
            return Err(format!("{where_}: `present:` header `{header}` {defect}"));
        }
        Ok(Self::ApiKey(header.to_owned()))
    }

    /// Refuse a target that cannot safely carry a credential.
    pub(crate) fn check_target(&self, where_: &str) -> Result<(), String> {
        let header = self.header();
        // Legal in a header name, but a removal would read it as a wildcard.
        if header.contains('*') {
            return Err(format!(
                "{where_}: `present:` header `{header}` must be one exact name, without `*`"
            ));
        }
        if let Some(refused) = floor::presentation_refusal(header) {
            return Err(format!(
                "{where_}: `present:` cannot write `{header}`: {refused}"
            ));
        }
        if matches!(self, Self::ApiKey(_)) && header.eq_ignore_ascii_case(BEARER_HEADER) {
            return Err(format!(
                "{where_}: `present:` cannot write `{header}` as an API key, which would send the \
                 secret with no authentication scheme; use `present: bearer`"
            ));
        }
        Ok(())
    }
}

impl std::fmt::Display for Presentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer => f.write_str("bearer"),
            Self::ApiKey(header) => write!(f, "api_key in {header}"),
            Self::SigV4(sigv4) => write!(f, "sigv4 for {} in {}", sigv4.service, sigv4.region),
        }
    }
}

/// What a `sigv4` row signs with besides its secret access key, and the scope
/// and host the signature is made for. Secrets are named, never held.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct SigV4Presentation {
    /// The declared secret holding the access key ID.
    pub access_key_id: String,

    /// The host the request is signed for. The signer sets `Host` to it.
    pub host: String,

    /// The region in the signing scope, such as `us-east-1`.
    pub region: String,

    /// The service in the signing scope, such as `bedrock`. For `s3` the path
    /// is signed as sent, without normalization.
    pub service: String,

    /// The declared secret holding a session token, for temporary credentials.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
}

impl SigV4Presentation {
    /// Read a `sigv4:` presentation.
    fn parse(raw: &serde_yaml::Value, where_: &str) -> Result<Self, String> {
        let where_ = format!("{where_}: `present.sigv4`");
        let map = raw
            .as_mapping()
            .ok_or_else(|| format!("{where_} must be a mapping"))?;
        let unknown = unknown_keys_in(ConfigScope::SigV4Presentation, map, &[]);
        if !unknown.is_empty() {
            return Err(format!(
                "{where_} has {}",
                unknown_keys_message(ConfigScope::SigV4Presentation, &unknown)
            ));
        }
        let field = |key: &str| -> Result<Option<String>, String> {
            match map.get(key) {
                None => Ok(None),
                Some(value) => value
                    .as_str()
                    .filter(|text| !text.is_empty())
                    .map(|text| Some(text.to_owned()))
                    .ok_or_else(|| format!("{where_}.{key} must be a non-empty string")),
            }
        };
        let required = |key: &str| field(key)?.ok_or_else(|| format!("{where_} needs `{key}:`"));
        let scoped = |key: &str| {
            let value = required(key)?;
            if value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            {
                Ok(value)
            } else {
                Err(format!(
                    "{where_}.{key} `{value}` may hold only lowercase letters, digits and `-`"
                ))
            }
        };
        let host = required("host")?;
        if !is_signing_host(&host) {
            return Err(format!(
                "{where_}.host `{host}` must be a lowercase host name, optionally with `:<port>`"
            ));
        }
        Ok(Self {
            access_key_id: required("access_key_id")?,
            host,
            region: scoped("region")?,
            service: scoped("service")?,
            session_token: field("session_token")?,
        })
    }
}

/// Whether `host` is a lowercase DNS name or IPv4 address, with an optional
/// port, as a signed `Host` header carries it.
fn is_signing_host(host: &str) -> bool {
    let (name, port) = host.split_once(':').unwrap_or((host, "80"));
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
        && port.parse::<u16>().is_ok_and(|port| port > 0)
}

/// An entry's source, as authored. Parsed at resolution rather than here so a
/// bad path is reported with the config level it was written at.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredSource {
    /// One slot path, rendered as this header's whole value.
    From(String),

    /// Named members, rendered as one JSON object. Keys are operator chosen
    /// and ordered, so the rendered object's bytes are stable.
    Members(BTreeMap<String, String>),
}

/// What an entry does when its source resolves to nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OnMissing {
    /// Emit no header. The default: a slot the request did not carry is the
    /// ordinary case, not a fault.
    #[default]
    Omit,

    /// Deny the request. For a header the upstream's behavior turns on, where
    /// leaving the decision to its default is not the gateway's call.
    Deny,
}

/// How a value that is not a scalar renders into one header value.
///
/// Absent, a scalar renders bare and a structured value renders as compact
/// JSON. A statically collection-valued source must say which it wants, so
/// that a set does not reach an upstream in a shape nobody chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    /// Compact JSON. A string renders quoted, which is what keeps it
    /// distinguishable from a structured value that spells the same text.
    Json,

    /// A comma-joined list. A scalar renders bare and an empty list renders
    /// as the empty string.
    Csv,
}

/// A header name or trailing-glob pattern a `strip:` entry names.
///
/// Compiled once at load, and lowercased before compiling, because removal
/// matches header names case-insensitively.
#[derive(Debug, Clone)]
pub struct StripPattern {
    /// The pattern as written, for a diagnostic and for the artifact.
    pattern: String,

    /// The compiled matcher, over the lowercased pattern.
    matcher: Pattern,
}

impl StripPattern {
    /// Compile a pattern as written.
    #[must_use]
    pub fn new(pattern: impl Into<String>) -> Self {
        let pattern = pattern.into();
        let matcher = Pattern::new(pattern.to_lowercase());
        Self { pattern, matcher }
    }

    /// The pattern as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    /// Whether this pattern removes a header name. The name is lowercased by
    /// the caller so one fold covers a whole map.
    #[must_use]
    pub fn matches_lowercase(&self, lowercase_name: &str) -> bool {
        self.matcher.matches(lowercase_name)
    }
}

impl Serialize for StripPattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.pattern)
    }
}

impl<'de> Deserialize<'de> for AssertionsConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let raw = serde_yaml::Value::deserialize(deserializer)?;
        parse_assertions(&raw).map_err(D::Error::custom)
    }
}

/// Parse an `assertions:` block from raw YAML.
///
/// Two-stage rather than derived so each nested mapping is checked against its
/// scope's key table, which is what reports a typo instead of dropping it.
fn parse_assertions(raw: &serde_yaml::Value) -> Result<AssertionsConfig, String> {
    let Some(map) = raw.as_mapping() else {
        return Err(
            "`assertions:` must be a mapping carrying `request:` and/or `response:`".to_owned(),
        );
    };
    let unknown = unknown_keys_in(ConfigScope::Assertions, map, &[]);
    if !unknown.is_empty() {
        return Err(format!(
            "`assertions:` has {}",
            unknown_keys_message(ConfigScope::Assertions, &unknown)
        ));
    }
    let mut parsed = AssertionsConfig::default();
    for direction in [Direction::Request, Direction::Response] {
        let key = serde_yaml::Value::String(direction_key(direction).to_owned());
        let Some(value) = map.get(&key) else { continue };
        if value.is_null() {
            continue;
        }
        let block = parse_direction(value, direction)?;
        match direction {
            Direction::Request => parsed.request = Some(block),
            Direction::Response => parsed.response = Some(block),
        }
    }
    Ok(parsed)
}

/// The YAML key one direction is written under.
const fn direction_key(direction: Direction) -> &'static str {
    match direction {
        Direction::Request => "request",
        Direction::Response => "response",
    }
}

/// Parse one direction's contract.
fn parse_direction(
    raw: &serde_yaml::Value,
    direction: Direction,
) -> Result<DirectionBlock, String> {
    let label = direction.label();
    let Some(map) = raw.as_mapping() else {
        return Err(format!(
            "`{label}` must be a mapping carrying `headers:`, `strip:`, `credential:`, or \
             `replace_inherited:`"
        ));
    };
    // Before either list is read, so a block with both a typo and a bad
    // `headers:` shape is told about the typo.
    let unknown = unknown_keys_in(ConfigScope::AssertionsDirection, map, &[]);
    if !unknown.is_empty() {
        return Err(format!(
            "`{label}` has {}",
            unknown_keys_message(ConfigScope::AssertionsDirection, &unknown)
        ));
    }

    let replace_inherited = match map.get(serde_yaml::Value::String("replace_inherited".to_owned()))
    {
        None | Some(serde_yaml::Value::Null) => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("`{label}.replace_inherited` must be a boolean"))?,
    };

    let mut headers = Vec::new();
    match map.get(serde_yaml::Value::String("headers".to_owned())) {
        None | Some(serde_yaml::Value::Null) => {},
        Some(value) => {
            let items = value
                .as_sequence()
                .ok_or_else(|| format!("`{label}.headers` must be a list of header entries"))?;
            for (index, item) in items.iter().enumerate() {
                headers.push(parse_entry(item, index, label)?);
            }
        },
    }

    let mut strip = Vec::new();
    match map.get(serde_yaml::Value::String("strip".to_owned())) {
        None | Some(serde_yaml::Value::Null) => {},
        Some(value) => {
            let items = value.as_sequence().ok_or_else(|| {
                format!("`{label}.strip` must be a list of header names or glob patterns")
            })?;
            for item in items {
                let pattern = item.as_str().ok_or_else(|| {
                    format!("`{label}.strip` entries must be header names or glob patterns")
                })?;
                if pattern.is_empty() {
                    return Err(format!("`{label}.strip` carries an empty entry"));
                }
                strip.push(StripPattern::new(pattern));
            }
        },
    }

    let credential = match map.get("credential") {
        None => None,
        Some(_) if direction == Direction::Response => {
            return Err(format!(
                "`{label}.credential` is not accepted; a provider credential is presented to the \
                 upstream, never to the client"
            ));
        },
        Some(value) => Some(CredentialBlock::parse(
            value,
            &format!("`{label}.credential`"),
        )?),
    };

    Ok(DirectionBlock {
        credential,
        headers,
        strip,
        replace_inherited,
    })
}

/// Parse one `headers:` entry.
fn parse_entry(raw: &serde_yaml::Value, index: usize, label: &str) -> Result<HeaderEntry, String> {
    let Some(map) = raw.as_mapping() else {
        return Err(format!(
            "`{label}.headers[{index}]` must be a mapping carrying `name:` and either `from:` or \
             `members:`"
        ));
    };
    let unknown = unknown_keys_in(ConfigScope::AssertionHeader, map, &[]);
    if !unknown.is_empty() {
        return Err(format!(
            "`{label}.headers[{index}]` has {}",
            unknown_keys_message(ConfigScope::AssertionHeader, &unknown)
        ));
    }

    let name = map
        .get(serde_yaml::Value::String("name".to_owned()))
        .and_then(serde_yaml::Value::as_str)
        .ok_or_else(|| format!("`{label}.headers[{index}]` needs a `name:` naming the header"))?;
    if let Some(defect) = field_name_defect(name) {
        return Err(format!("`{label}.headers[{index}]` name `{name}` {defect}"));
    }

    let from = map.get(serde_yaml::Value::String("from".to_owned()));
    let members = map.get(serde_yaml::Value::String("members".to_owned()));
    let source = match (from, members) {
        (Some(from), None) => AuthoredSource::From(
            from.as_str()
                .ok_or_else(|| format!("`{label}` header `{name}`: `from:` must be a slot path"))?
                .to_owned(),
        ),
        (None, Some(members)) => {
            let map = members.as_mapping().ok_or_else(|| {
                format!(
                    "`{label}` header `{name}`: `members:` must be a mapping of member name to \
                     slot path"
                )
            })?;
            let mut parsed = BTreeMap::new();
            for (key, value) in map {
                let key = key.as_str().ok_or_else(|| {
                    format!("`{label}` header `{name}`: a `members:` key must be a string")
                })?;
                let path = value.as_str().ok_or_else(|| {
                    format!("`{label}` header `{name}`: member `{key}` must name a slot path")
                })?;
                if parsed.insert(key.to_owned(), path.to_owned()).is_some() {
                    return Err(format!(
                        "`{label}` header `{name}` names member `{key}` twice"
                    ));
                }
            }
            if parsed.is_empty() {
                return Err(format!(
                    "`{label}` header `{name}`: `members:` is empty, so the entry can only render \
                     an empty object"
                ));
            }
            AuthoredSource::Members(parsed)
        },
        (Some(_), Some(_)) => {
            return Err(format!(
                "`{label}` header `{name}` declares both `from:` and `members:`; an entry takes \
                 one source or a set of named members, never both"
            ));
        },
        (None, None) => {
            return Err(format!(
                "`{label}` header `{name}` declares neither `from:` nor `members:`"
            ));
        },
    };

    let on_missing = match map.get(serde_yaml::Value::String("on_missing".to_owned())) {
        None | Some(serde_yaml::Value::Null) => OnMissing::Omit,
        Some(value) => match value.as_str() {
            Some("omit") => OnMissing::Omit,
            Some("deny") => OnMissing::Deny,
            _ => {
                return Err(format!(
                    "`{label}` header `{name}`: `on_missing:` accepts `omit` or `deny`"
                ));
            },
        },
    };

    let encode = match map.get(serde_yaml::Value::String("encode".to_owned())) {
        None | Some(serde_yaml::Value::Null) => None,
        Some(value) => match value.as_str() {
            Some("json") => Some(Encoding::Json),
            Some("csv") => Some(Encoding::Csv),
            _ => {
                return Err(format!(
                    "`{label}` header `{name}`: `encode:` accepts `json` or `csv`"
                ));
            },
        },
    };

    let allow_credential_target = match map.get(serde_yaml::Value::String(
        "allow_credential_target".to_owned(),
    )) {
        None | Some(serde_yaml::Value::Null) => false,
        Some(value) => value.as_bool().ok_or_else(|| {
            format!("`{label}` header `{name}`: `allow_credential_target:` must be a boolean")
        })?,
    };

    let present = match map.get("present") {
        None => None,
        Some(value) => Some(Presentation::parse(
            value,
            &format!("`{label}` header `{name}`"),
        )?),
    };
    if matches!(present, Some(Presentation::SigV4(_))) {
        return Err(format!(
            "`{label}` header `{name}`: `present: sigv4` signs the whole request, so it is \
             accepted only on a `credential.mapping` row"
        ));
    }

    Ok(HeaderEntry {
        name: name.to_owned(),
        source,
        on_missing,
        encode,
        allow_credential_target,
        present,
    })
}

/// Why a header name is not an HTTP field name, or `None` when it is one.
///
/// A name outside the token set cannot be emitted, so a config carrying one
/// declares a projection that could never happen.
pub(crate) fn field_name_defect(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        return Some("is empty");
    }
    if !name.bytes().all(is_token_byte) {
        return Some(
            "is not an HTTP field name: a field name carries letters, digits, and any of \
             !#$%&'*+-.^_`|~",
        );
    }
    None
}

/// Whether a byte is legal in an HTTP field name.
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

impl AssertionsConfig {
    /// Whether either direction declares a contract.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.request.is_none() && self.response.is_none()
    }

    /// Check both contracts, naming the level they were written at.
    ///
    /// Run over every declared block at config load, before any request is
    /// served, so a source that names nothing, a collection with no declared
    /// encoding, and a glob that would remove a floor header are all refusals
    /// rather than surprises.
    ///
    /// `secrets` is the document's own `secrets:` block, which every
    /// `secret.<name>` source is checked against here. Checking at load is what
    /// makes an unknown name a config error rather than a header that silently
    /// never renders, and it is why the render path can treat a name the store
    /// does not hold as an ordinary absent slot.
    ///
    /// # Errors
    ///
    /// Returns the first defect, naming the level, the direction, and the
    /// header entry, since a bare path is not locatable in a large config.
    pub fn validate(&self, level: &str, secrets: &SecretsConfig) -> Result<(), String> {
        for direction in [Direction::Request, Direction::Response] {
            if let Some(block) = direction.block_of(self) {
                validate_block(block, direction, level, secrets)?;
            }
        }
        Ok(())
    }
}

/// Check that a parsed source is usable in this direction and, for a secret,
/// that the document declares it.
///
/// Both refusals keep a declared secret pointed at the party it authenticates
/// to. A request entry asserts toward the upstream, which is who the credential
/// is for, and the name has to resolve to something an operator declared. A
/// response entry asserts toward the client, so a secret there would hand the
/// caller the credential the engine exists to hold on its behalf.
///
/// The direction is about the audience rather than about where a value comes
/// from: a response entry injects engine-originated state too, which is why
/// `claim.tenant` is a legitimate response source and a secret is not.
fn validate_source(
    parsed: &SourcePath,
    direction: Direction,
    secrets: &SecretsConfig,
    where_: &str,
) -> Result<(), String> {
    let SourcePath::Secret(name) = parsed else {
        return Ok(());
    };
    if direction == Direction::Response {
        return Err(format!(
            "{where_}: `secret.{name}` is a request-direction source only; a response entry \
             asserts toward the client, and a declared secret is a credential for the upstream, \
             so asserting one there would hand it to the caller"
        ));
    }
    if !secrets.values.contains_key(name) {
        let declared = {
            let mut names: Vec<&str> = secrets.values.keys().map(String::as_str).collect();
            names.sort_unstable();
            if names.is_empty() {
                "the document declares no `secrets.values` entries".to_owned()
            } else {
                format!("the declared secrets are {}", names.join(", "))
            }
        };
        return Err(format!(
            "{where_}: `secret.{name}` names no declared secret; {declared}. A source names a \
             value under `secrets.values`, never a provider and never a raw reference, so the \
             set of secrets a route can reach stays readable from the document"
        ));
    }
    Ok(())
}

/// Check an entry's `present:` against its source, direction and target.
fn validate_presentation(
    entry: &HeaderEntry,
    direction: Direction,
    where_: &str,
) -> Result<(), String> {
    let Some(present) = entry.present.as_ref() else {
        return Ok(());
    };
    if direction == Direction::Response {
        return Err(format!(
            "{where_}: `present:` is for the request direction only; a credential is presented to \
             the upstream, never to the client"
        ));
    }
    let reads_a_secret = matches!(
        &entry.source,
        AuthoredSource::From(path) if matches!(SourcePath::parse(path), Ok(SourcePath::Secret(_)))
    );
    if !reads_a_secret {
        return Err(format!(
            "{where_}: `present:` needs `from: secret.<name>`; only a declared secret is presented \
             as a credential"
        ));
    }
    if entry.encode.is_some() {
        return Err(format!(
            "{where_}: `encode:` cannot be set beside `present:`, which already decides the form"
        ));
    }
    present.check_target(where_)?;
    if !entry.name.eq_ignore_ascii_case(present.header()) {
        return Err(format!(
            "{where_}: `present:` writes `{}`, but the entry targets `{}`; the two must name the \
             same header",
            present.header(),
            entry.name
        ));
    }
    Ok(())
}

/// Check one direction's contract.
fn validate_block(
    block: &DirectionBlock,
    direction: Direction,
    level: &str,
    secrets: &SecretsConfig,
) -> Result<(), String> {
    let label = direction.label();
    // Who is deprived of a floor header, and what they cannot read without it.
    let (side, deprived) = match direction {
        Direction::Request => ("request", "the upstream"),
        Direction::Response => ("response", "the client"),
    };
    let mut targeted: Vec<String> = Vec::new();
    for entry in &block.headers {
        let lower = entry.name.to_lowercase();
        if targeted.contains(&lower) {
            return Err(format!(
                "{level}: `{label}` targets header `{}` twice; two entries on one header in one \
                 block leave which value is asserted to declaration order",
                entry.name
            ));
        }
        targeted.push(lower.clone());

        validate_presentation(
            entry,
            direction,
            &format!("{level}: `{label}` header `{}`", entry.name),
        )?;

        if direction == Direction::Response && lower == "proxy-authorization" {
            return Err(format!(
                "{level}: `{label}` header `{}` cannot be asserted toward the client; \
                 Proxy-Authorization carries credentials for the next inbound proxy hop",
                entry.name
            ));
        }

        if is_credential_target(&lower) {
            if !entry.allow_credential_target {
                return Err(format!(
                    "{level}: `{label}` header `{}` is a credential target; set `allow_credential_target: true` on this exact entry to acknowledge the trust promotion",
                    entry.name
                ));
            }
            tracing::warn!(
                alarm = "assertion_credential_target_configured",
                header = %entry.name,
                source = ?entry.source,
                "an assertion is configured to replace a credential-bearing header"
            );
        } else if entry.allow_credential_target {
            return Err(format!(
                "{level}: `{label}` header `{}` sets `allow_credential_target: true`, but the target is not Authorization, Proxy-Authorization, Cookie, or Set-Cookie",
                entry.name
            ));
        }

        // An entry whose source resolves to nothing still removes its target,
        // so an entry aimed at a floor header could remove one without a
        // `strip:` entry naming it. True in either direction, so the check runs
        // in both against that direction's own floor.
        if let Some(floor_name) = floor::floor_for(direction).iter().find(|f| f.name == lower) {
            return Err(format!(
                "{level}: `{label}` asserts header `{}`, which is in the {side} protocol floor \
                 ({}); an entry removes its target before injecting, so a request whose source \
                 resolved to nothing would leave {deprived} without it",
                entry.name, floor_name.reason
            ));
        }

        match &entry.source {
            AuthoredSource::From(path) => {
                let parsed = SourcePath::parse(path).map_err(|cause| {
                    format!("{level}: `{label}` header `{}`: {cause}", entry.name)
                })?;
                validate_source(
                    &parsed,
                    direction,
                    secrets,
                    &format!("{level}: `{label}` header `{}`", entry.name),
                )?;
                if parsed.is_collection() && entry.encode.is_none() {
                    return Err(format!(
                        "{level}: `{label}` header `{}` reads `{path}`, a collection, into a \
                         single-value header without saying how it encodes; write `encode: json` \
                         or `encode: csv`, or read it under `members:`",
                        entry.name
                    ));
                }
            },
            // A members entry needs no encoding: a JSON object holds a
            // collection natively, which is what `members:` is for. Declaring
            // one anyway is refused rather than ignored, because the renderer
            // always emits an object here: `encode: csv` would load and then
            // not happen.
            AuthoredSource::Members(members) => {
                if entry.encode.is_some() {
                    return Err(format!(
                        "{level}: `{label}` header `{}` reads `members:`, which always renders as \
                         a JSON object, so `encode:` cannot change it; drop `encode:`, or read a \
                         single collection under `from:` to choose its encoding",
                        entry.name
                    ));
                }
                for (member, path) in members {
                    let parsed = SourcePath::parse(path).map_err(|cause| {
                        format!(
                            "{level}: `{label}` header `{}` member `{member}`: {cause}",
                            entry.name
                        )
                    })?;
                    validate_source(
                        &parsed,
                        direction,
                        secrets,
                        &format!(
                            "{level}: `{label}` header `{}` member `{member}`",
                            entry.name
                        ),
                    )?;
                }
            },
        }
    }

    if let Some(credential) = &block.credential {
        credential.validate(&format!("{level}: `{label}.credential`"), secrets)?;
    }

    // `strip:` removes headers the engine did not originate and cannot
    // enumerate, which is the argument for a floor and is true both ways round.
    for pattern in &block.strip {
        if let Some(floor_name) = floor::glob_would_match_floor(direction, pattern.as_str()) {
            return Err(format!(
                "{level}: `{label}.strip` entry `{}` would remove `{floor_name}`, which is in the \
                 {side} protocol floor and cannot be removed: {deprived} needs it in order to \
                 interpret the {side} at all",
                pattern.as_str()
            ));
        }
    }
    Ok(())
}

/// Whether a normalized header name conventionally carries credentials.
pub(crate) fn is_credential_target(lowercase: &str) -> bool {
    matches!(
        lowercase,
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
    )
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;
    use crate::config::{PolicyConfig, parse_config};

    // A config change must fail this fixture's load test instead of leaving
    // the documented example stale.
    const WORKED_EXAMPLE: &str =
        include_str!("../../tests/fixtures/assertions_worked_example.yaml");

    fn load(yaml: &str) -> PolicyConfig {
        parse_config(yaml).expect("the config loads")
    }

    fn refuse(yaml: &str) -> String {
        parse_config(yaml)
            .expect_err("the config must not load")
            .to_string()
    }

    fn global(yaml: &str) -> String {
        format!("engine_settings:\n  dispatch: policy\nglobal:\n  assertions:\n{yaml}")
    }

    /// The same, over a document declaring one secret.
    ///
    /// Load checks shape only and reads no backend, so the variable this names
    /// need not exist for the document to load.
    fn with_secret(yaml: &str) -> String {
        format!(
            "engine_settings:
  dispatch: policy
secrets:
  providers:
    shell: {{ kind: env }}
  values:
    legacy_api_key: {{ provider: shell, ref: LEGACY_API_KEY }}
global:
  assertions:
{yaml}"
        )
    }

    #[test]
    fn the_worked_example_loads() {
        let config = load(WORKED_EXAMPLE);
        let request = config
            .global
            .assertions
            .as_ref()
            .and_then(|a| a.request.as_ref())
            .expect("the global request contract");
        assert_eq!(
            request
                .headers
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            vec!["x-auth-user-id", "x-auth-tenant-id", "x-auth-attributes"]
        );
        assert_eq!(
            request
                .strip
                .iter()
                .map(StripPattern::as_str)
                .collect::<Vec<_>>(),
            vec!["x-auth-*", "x-user-id", "x-tenant-id"]
        );
        assert_eq!(request.headers[1].on_missing, OnMissing::Deny);
        assert!(matches!(
            request.headers[2].source,
            AuthoredSource::Members(_)
        ));
        assert!(
            config
                .global
                .defaults
                .get("http")
                .and_then(|http| http.assertions.as_ref())
                .is_some(),
            "the entity default declares a contract"
        );
        assert!(
            config
                .global
                .bundles
                .get("files-backend")
                .and_then(|bundle| bundle.assertions.as_ref())
                .is_some(),
            "the bundle declares a contract"
        );
    }

    #[test]
    fn on_missing_defaults_to_omit_and_deny_parses() {
        let config = load(&global(
            "    request:
      headers:
        - name: x-a
          from: subject.id
        - name: x-b
          from: claim.tenant
          on_missing: deny
",
        ));
        let headers = &config
            .global
            .assertions
            .as_ref()
            .and_then(|a| a.request.as_ref())
            .expect("a request contract")
            .headers;
        assert_eq!(headers[0].on_missing, OnMissing::Omit);
        assert_eq!(headers[1].on_missing, OnMissing::Deny);
    }

    #[test]
    fn credential_targets_need_an_exact_case_insensitive_opt_in() {
        for name in [
            "Authorization",
            "PROXY-AUTHORIZATION",
            "Cookie",
            "set-cookie",
        ] {
            let refused = refuse(&global(&format!(
                "    request:\n      headers:\n        - name: {name}\n          from: subject.id\n"
            )));
            assert!(
                refused.contains("allow_credential_target: true"),
                "{refused}"
            );

            load(&global(&format!(
                "    request:\n      headers:\n        - name: {name}\n          from: subject.id\n          allow_credential_target: true\n"
            )));
        }
    }

    /// A proxy consumes `Proxy-Authorization`; forwarding one in a response
    /// would aim credentials at the wrong hop per [RFC 9110 Section 11.7.2].
    ///
    /// [RFC 9110 Section 11.7.2]: https://datatracker.ietf.org/doc/html/rfc9110#section-11.7.2
    #[test]
    fn rfc_9110_section_11_7_2_refuses_response_proxy_authorization() {
        let refused = refuse(&global(
            "    response:\n      headers:\n        - name: Proxy-Authorization\n          from: subject.id\n          allow_credential_target: true\n",
        ));
        assert!(
            refused.contains("cannot be asserted toward the client"),
            "{refused}"
        );
    }

    #[test]
    fn credential_opt_in_is_rejected_on_an_unrelated_target() {
        let refused = refuse(&global(
            "    request:\n      headers:\n        - name: x-account\n          from: subject.id\n          allow_credential_target: true\n",
        ));
        assert!(refused.contains("target is not Authorization"), "{refused}");
    }

    fn presenting(name: &str, extra: &str, present: &str) -> String {
        with_secret(&format!(
            "    request:
      headers:
        - name: {name}
          from: secret.legacy_api_key
          present: {present}
{extra}"
        ))
    }

    const ACKNOWLEDGED: &str = "          allow_credential_target: true\n";

    #[test]
    fn a_secret_entry_loads_with_each_presentation() {
        for (name, extra, present, expected) in [
            (
                "Authorization",
                ACKNOWLEDGED,
                "bearer",
                Presentation::Bearer,
            ),
            (
                "x-api-key",
                "",
                "api_key",
                Presentation::ApiKey("x-api-key".to_owned()),
            ),
            (
                "Api-Key",
                "",
                "{ api_key: api-key }",
                Presentation::ApiKey("api-key".to_owned()),
            ),
        ] {
            let config = load(&presenting(name, extra, present));
            let request = config
                .global
                .assertions
                .as_ref()
                .and_then(|a| a.request.as_ref())
                .expect("a request contract");
            assert_eq!(request.headers[0].present, Some(expected), "{present}");
        }
    }

    #[test]
    fn a_presentation_needs_a_secret_source_toward_the_upstream() {
        let refused = refuse(&global(
            "    request:
      headers:
        - name: x-api-key
          from: subject.id
          present: api_key
",
        ));
        assert!(
            refused.contains("global") && refused.contains("x-api-key"),
            "names the level and the header: {refused}"
        );
        assert!(refused.contains("from: secret.<name>"), "{refused}");

        let refused = refuse(&with_secret(
            "    response:
      headers:
        - name: x-api-key
          from: secret.legacy_api_key
          present: api_key
",
        ));
        assert!(refused.contains("request direction only"), "{refused}");
    }

    #[test]
    fn a_presentation_writes_the_header_its_entry_targets() {
        for (name, present) in [
            ("x-api-key", "bearer"),
            ("x-account-key", "api_key"),
            ("x-api-key", "{ api_key: api-key }"),
        ] {
            let refused = refuse(&presenting(name, "", present));
            assert!(refused.contains("the same header"), "{present}: {refused}");
        }
    }

    #[test]
    fn a_presentation_refuses_targets_that_cannot_carry_a_credential() {
        for name in [
            "connection",
            "Keep-Alive",
            "te",
            "trailer",
            "upgrade",
            "host",
            "transfer-encoding",
            "Proxy-Authorization",
        ] {
            let refused = refuse(&presenting(
                name,
                ACKNOWLEDGED,
                &format!("{{ api_key: {name} }}"),
            ));
            assert!(refused.contains("cannot write"), "{name}: {refused}");
        }
        let refused = refuse(&presenting(
            "Authorization",
            ACKNOWLEDGED,
            "{ api_key: Authorization }",
        ));
        assert!(refused.contains("present: bearer"), "{refused}");
    }

    #[test]
    fn a_malformed_presentation_is_refused() {
        for present in [
            "basic",
            "[bearer]",
            "",
            "{}",
            "{ api_key: }",
            "{ api_key: 'x key' }",
        ] {
            let refused = refuse(&presenting("x-api-key", "", present));
            assert!(refused.contains("`present:`"), "{present}: {refused}");
        }
        let refused = refuse(&presenting(
            "x-api-key",
            "          encode: json\n",
            "api_key",
        ));
        assert!(refused.contains("`encode:`"), "{refused}");
    }

    /// The flag is read per direction, so a level can replace what it inherits
    /// one way while still stacking the other.
    #[test]
    fn replace_inherited_defaults_to_false_and_is_read_per_direction() {
        let config = load(&global(
            "    request:
      replace_inherited: true
      headers: []
    response:
      strip: [x-a]
",
        ));
        let assertions = config.global.assertions.as_ref().expect("a block");
        assert!(
            assertions
                .request
                .as_ref()
                .expect("request")
                .replace_inherited
        );
        assert!(
            !assertions
                .response
                .as_ref()
                .expect("response")
                .replace_inherited
        );
    }

    #[test]
    fn an_absent_block_leaves_every_level_none() {
        let config = load(
            "engine_settings:\n  dispatch: policy\nglobal:\n  defaults:\n    tool: {}\ngroups:\n  \
             hr: {}\nroutes:\n  - tool: get_weather\n    groups: hr\n",
        );
        assert!(config.global.assertions.is_none());
        assert!(config.global.defaults["tool"].assertions.is_none());
        assert!(config.global.bundles["hr"].assertions.is_none());
        assert!(config.routes[0].assertions.is_none());
    }

    #[test]
    fn one_direction_present_leaves_the_other_none() {
        let request_only = load(&global("    request:\n      strip: [x-a]\n"));
        let block = request_only.global.assertions.as_ref().expect("a block");
        assert!(block.request.is_some());
        assert!(block.response.is_none());

        let response_only = load(&global("    response:\n      strip: [x-a]\n"));
        let block = response_only.global.assertions.as_ref().expect("a block");
        assert!(block.request.is_none());
        assert!(block.response.is_some());
    }

    /// An empty list is a declared direction that contributes nothing, which is
    /// not the same as the direction being absent: the first still counts as a
    /// level having spoken.
    #[test]
    fn empty_lists_parse_as_a_declared_direction() {
        let config = load(&global(
            "    request:\n      headers: []\n      strip: []\n",
        ));
        let block = config
            .global
            .assertions
            .as_ref()
            .and_then(|a| a.request.as_ref())
            .expect("the direction is declared");
        assert!(block.headers.is_empty());
        assert!(block.strip.is_empty());
    }

    #[test]
    fn a_block_under_an_entity_default_parses() {
        let config = load(
            "
engine_settings:
  dispatch: policy
global:
  defaults:
    http:
      assertions:
        request:
          headers:
            - name: x-served-by
              from: claim.namespace
",
        );
        assert!(config.global.defaults["http"].assertions.is_some());
    }

    #[test]
    fn an_entry_declaring_both_a_source_and_members_is_refused_naming_the_header() {
        let err = refuse(&global(
            "    request:
      headers:
        - name: x-auth-attributes
          from: subject.id
          members:
            roles: subject.roles
",
        ));
        assert!(err.contains("x-auth-attributes"), "{err}");
        assert!(err.contains("never both"), "{err}");
    }

    #[test]
    fn an_entry_declaring_no_source_is_refused() {
        let err = refuse(&global(
            "    request:\n      headers:\n        - name: x-a\n",
        ));
        assert!(err.contains("neither"), "{err}");
    }

    #[test]
    fn a_header_name_that_is_not_a_field_name_is_refused() {
        for name in ["x auth", "x:auth", "x/auth", ""] {
            let err = refuse(&global(&format!(
                "    request:\n      headers:\n        - name: \"{name}\"\n          from: \
                 subject.id\n"
            )));
            assert!(
                err.contains("field name") || err.contains("is empty"),
                "{name:?}: {err}"
            );
        }
    }

    #[test]
    fn an_unknown_on_missing_or_encode_spelling_is_refused() {
        for (key, value) in [("on_missing", "reject"), ("encode", "yaml")] {
            let err = refuse(&global(&format!(
                "    request:
      headers:
        - name: x-a
          from: subject.id
          {key}: {value}
"
            )));
            assert!(err.contains(key), "{err}");
        }
    }

    #[test]
    fn an_empty_members_mapping_is_refused() {
        let err = refuse(&global(
            "    request:\n      headers:\n        - name: x-a\n          members: {}\n",
        ));
        assert!(err.contains("empty"), "{err}");
    }

    #[test]
    fn a_credential_source_is_refused_naming_the_level_and_the_header() {
        let err = refuse(&global(
            "    request:
      headers:
        - name: x-auth-token
          from: raw_credentials.inbound
",
        ));
        assert!(err.contains("global"), "the level: {err}");
        assert!(err.contains("x-auth-token"), "the header: {err}");
        assert!(err.contains("never usable"), "the refusal: {err}");
    }

    /// A collection has to say how it encodes into one header value. Under
    /// `members:` it does not: a JSON object holds a collection natively.
    #[test]
    fn a_collection_into_a_single_value_header_needs_a_declared_encoding() {
        let err = refuse(&global(
            "    request:
      headers:
        - name: x-auth-roles
          from: subject.roles
",
        ));
        assert!(err.contains("encode"), "{err}");
        load(&global(
            "    request:
      headers:
        - name: x-auth-roles
          from: subject.roles
          encode: csv
",
        ));
        load(&global(
            "    request:
      headers:
        - name: x-auth-attributes
          members:
            roles: subject.roles
",
        ));
    }

    /// `encode:` on a `members:` entry never took effect: the renderer emits a
    /// JSON object either way. Refused at load rather than ignored, so an
    /// operator writing `encode: csv` is not told by the absence of CSV.
    #[test]
    fn an_encoding_on_a_members_entry_is_refused() {
        let err = refuse(&global(
            "    request:
      headers:
        - name: x-auth-attributes
          members:
            roles: subject.roles
          encode: csv
",
        ));
        assert!(err.contains("global"), "the level: {err}");
        assert!(err.contains("x-auth-attributes"), "the header: {err}");
        assert!(err.contains("encode"), "the refusal: {err}");
        // Same for `json`, which is what a members entry already renders: the
        // key is inert either way, so neither spelling loads.
        let err = refuse(&global(
            "    response:
      headers:
        - name: x-served-attributes
          members:
            tenant: claim.tenant
          encode: json
",
        ));
        assert!(err.contains("x-served-attributes"), "{err}");
    }

    #[test]
    fn two_entries_on_one_header_in_one_block_are_refused() {
        let err = refuse(&global(
            "    request:
      headers:
        - name: x-auth-user-id
          from: subject.id
        - name: X-Auth-User-Id
          from: claim.tenant
",
        ));
        assert!(err.contains("twice"), "{err}");
    }

    #[test]
    fn a_route_block_names_the_route_in_its_error() {
        let err = refuse(
            "
engine_settings:
  dispatch: policy
routes:
  - tool: get_weather
    assertions:
      request:
        headers:
          - name: x-a
            from: subject.nonexistent
",
        );
        assert!(err.contains("tool:get_weather"), "{err}");
    }

    #[test]
    fn a_member_source_is_checked_and_names_the_member() {
        let err = refuse(&global(
            "    request:
      headers:
        - name: x-auth-attributes
          members:
            tokens: raw_credentials.inbound
",
        ));
        assert!(err.contains("tokens"), "{err}");
        assert!(err.contains("never usable"), "{err}");
    }

    /// A response entry removes its target before injecting, so one aimed at a
    /// floor header would take it off a response whose source resolved to
    /// nothing.
    #[test]
    fn a_response_entry_targeting_a_floor_header_is_refused() {
        let err = refuse(&global(
            "    response:
      headers:
        - name: content-type
          from: claim.tenant
",
        ));
        assert!(err.contains("content-type"), "{err}");
        assert!(err.contains("floor"), "{err}");
    }

    #[test]
    fn a_response_strip_glob_reaching_the_floor_is_refused_naming_the_header() {
        let err = refuse(&global("    response:\n      strip: [content-*]\n"));
        assert!(err.contains("content-type"), "{err}");
        load(&global(
            "    response:\n      strip: [x-backend-*, server, set-cookie]\n",
        ));
    }

    /// The request direction has a floor too. `strip:` removes headers the
    /// engine did not originate and cannot enumerate, which is the argument for
    /// a floor and does not care which way the traffic is going.
    #[test]
    fn a_request_strip_glob_reaching_the_floor_is_refused_naming_the_header() {
        for (pattern, named) in [
            ("content-*", "content-type"),
            ("\"*\"", "host"),
            ("host", "host"),
            ("transfer-encoding", "transfer-encoding"),
        ] {
            let err = refuse(&global(&format!(
                "    request:\n      strip: [{pattern}]\n"
            )));
            assert!(
                err.contains(named),
                "`{pattern}` should name {named}: {err}"
            );
            assert!(err.contains("floor"), "`{pattern}`: {err}");
        }
    }

    /// `authorization` is outside the request floor on purpose: an upstream
    /// reached on a delegated credential should not also receive the client's
    /// own bearer, so removing it stays legal.
    #[test]
    fn a_request_strip_may_still_remove_the_clients_own_credential() {
        load(&global(
            "    request:\n      strip: [authorization, cookie, x-auth-*, x-user-id]\n",
        ));
    }

    /// An entry removes its target before injecting, so one aimed at a request
    /// floor header would take framing off a request whose source resolved to
    /// nothing. Same reason as the response side.
    #[test]
    fn a_request_entry_targeting_a_floor_header_is_refused() {
        let err = refuse(&global(
            "    request:
      headers:
        - name: host
          from: claim.tenant
",
        ));
        assert!(err.contains("host"), "{err}");
        assert!(err.contains("floor"), "{err}");
    }

    /// The floors are per direction, not one shared list: `etag` is a response
    /// concern and says nothing about what a request may strip, and `host` the
    /// other way round.
    #[test]
    fn each_direction_is_bound_by_its_own_floor_only() {
        load(&global(
            "    request:\n      strip: [etag, cache-control]\n",
        ));
        load(&global("    response:\n      strip: [host]\n"));
    }

    /// A target behind a static API key needs no token delegator: the engine
    /// renders the header from a declared value, and nothing else holds it.
    #[test]
    fn a_declared_secret_loads_as_a_request_source() {
        let config = load(&with_secret(
            "    request:
      headers:
        - name: X-API-Key
          from: secret.legacy_api_key
",
        ));
        let headers = &config
            .global
            .assertions
            .as_ref()
            .and_then(|a| a.request.as_ref())
            .expect("a request contract")
            .headers;
        assert!(matches!(
            &headers[0].source,
            AuthoredSource::From(path) if path == "secret.legacy_api_key"
        ));
    }

    /// An unknown name is a config error rather than a header that silently
    /// never renders, and the message lists what is declared so a typo is
    /// visible next to the thing it was meant to be.
    #[test]
    fn a_secret_no_values_entry_declares_is_refused_naming_it() {
        let err = refuse(&with_secret(
            "    request:
      headers:
        - name: X-API-Key
          from: secret.typo_key
",
        ));
        assert!(err.contains("global"), "the level: {err}");
        assert!(err.contains("X-API-Key"), "the header: {err}");
        assert!(err.contains("secret.typo_key"), "the name: {err}");
        assert!(err.contains("legacy_api_key"), "what is declared: {err}");
    }

    /// A document with no `secrets:` block says so rather than listing an empty
    /// set, since the fix there is to declare the value, not to correct a name.
    #[test]
    fn a_secret_source_against_a_document_declaring_none_says_so() {
        let err = refuse(&global(
            "    request:
      headers:
        - name: X-API-Key
          from: secret.legacy_api_key
",
        ));
        assert!(err.contains("no `secrets.values`"), "{err}");
    }

    /// A response entry asserts toward the client, so a secret named in one
    /// would hand the caller the credential meant for the upstream.
    #[test]
    fn a_response_entry_naming_a_secret_is_refused() {
        let err = refuse(&with_secret(
            "    response:
      headers:
        - name: X-API-Key
          from: secret.legacy_api_key
",
        ));
        assert!(err.contains("request-direction"), "{err}");
        assert!(err.contains("secret.legacy_api_key"), "{err}");
    }

    /// Both checks run over a member path too, and name the member, since a
    /// bad source inside an object is no easier to find than a bad `from:`.
    #[test]
    fn a_secret_under_members_is_checked_the_same_way() {
        load(&with_secret(
            "    request:
      headers:
        - name: x-upstream
          members:
            key: secret.legacy_api_key
",
        ));
        let wrong_direction = refuse(&with_secret(
            "    response:
      headers:
        - name: x-upstream
          members:
            key: secret.legacy_api_key
",
        ));
        assert!(
            wrong_direction.contains("key"),
            "the member: {wrong_direction}"
        );
        assert!(
            wrong_direction.contains("request-direction"),
            "{wrong_direction}"
        );
        let undeclared = refuse(&with_secret(
            "    request:
      headers:
        - name: x-upstream
          members:
            key: secret.nope
",
        ));
        assert!(undeclared.contains("secret.nope"), "{undeclared}");
    }

    /// A secret is one opaque string, so it loads into a single-value header
    /// with no `encode:`, unlike a collection.
    #[test]
    fn a_secret_needs_no_declared_encoding() {
        load(&with_secret(
            "    request:
      headers:
        - name: X-API-Key
          from: secret.legacy_api_key
",
        ));
    }

    /// A malformed declaration is reported against the `secrets:` block that
    /// holds it rather than against whichever route first named it, which is
    /// why the secrets walk runs ahead of this one.
    #[test]
    fn a_malformed_secret_declaration_is_reported_before_the_source_that_names_it() {
        let err = refuse(
            "engine_settings:
  dispatch: policy
secrets:
  providers:
    shell: { kind: env }
  values:
    bad.name: { provider: shell, ref: LEGACY_API_KEY }
global:
  assertions:
    request:
      headers:
        - name: X-API-Key
          from: secret.bad.name
",
        );
        assert!(err.contains("bad.name"), "{err}");
        assert!(
            !err.contains("X-API-Key"),
            "the declaration is at fault, not the route that named it: {err}"
        );
    }

    #[test]
    fn a_valid_block_loads_at_every_level_in_both_directions() {
        let config = load(
            "
engine_settings:
  dispatch: policy
global:
  assertions:
    request:
      headers:
        - name: x-g
          from: subject.id
    response:
      strip: [x-g-out]
  defaults:
    tool:
      assertions:
        request:
          headers:
            - name: x-d
              from: claim.tenant
        response:
          strip: [x-d-out]
groups:
  hr:
    assertions:
      request:
        headers:
          - name: x-b
            from: claim.team
      response:
        strip: [x-b-out]
routes:
  - tool: get_weather
    groups: hr
    assertions:
      request:
        headers:
          - name: x-r
            from: claim.region
      response:
        strip: [x-r-out]
",
        );
        assert!(config.global.assertions.is_some());
        assert!(config.global.defaults["tool"].assertions.is_some());
        assert!(config.global.bundles["hr"].assertions.is_some());
        assert!(config.routes[0].assertions.is_some());
    }
}
