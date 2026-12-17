// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Duration;

use bytes::Bytes;
use praxis_policy_apl_cmf::constants::{
    BAG_HTTP_AUTHORIZATION_CREDENTIALS, BAG_HTTP_REQUEST_HEADERS_PREFIX,
};
use praxis_policy_apl_cmf::{BagBuilder, capability_namespaces, known_read_capabilities};
use praxis_policy_apl_core::AttributeBag;
use praxis_policy_core::extensions::Extensions;
use praxis_policy_core::http::{HttpRequest, form_urlencode};
use praxis_policy_core::http_retry::RetryPolicy;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use url::Url;

use super::CalloutFailure;
use super::template::Template;
use praxis_policy_core::metadata_callout::MetadataCalloutErrorCode;

/// Inbound headers that carry credentials by convention. A deployment can read
/// credentials from other headers, which a plugin cannot see at load.
const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
];

pub(crate) const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
pub(crate) const HARD_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

fn default_attempt_timeout_milliseconds() -> u64 {
    1_500
}

fn default_total_timeout_milliseconds() -> u64 {
    5_000
}

fn default_connect_timeout_milliseconds() -> u64 {
    500
}

fn default_max_response_bytes() -> usize {
    DEFAULT_MAX_RESPONSE_BYTES
}

/// Keeps an explicit null distinct from an omitted field.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum RequestMethod {
    Get,
    Post,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RequestConfig {
    pub(crate) method: RequestMethod,
    pub(crate) url: String,
    #[serde(default)]
    pub(crate) path_segments: Vec<String>,
    #[serde(default)]
    pub(crate) query: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) headers: BTreeMap<String, String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) json: Option<Value>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) form: Option<BTreeMap<String, String>>,
    #[serde(default = "default_attempt_timeout_milliseconds")]
    pub(crate) attempt_timeout_milliseconds: u64,
    #[serde(default = "default_total_timeout_milliseconds")]
    pub(crate) total_timeout_milliseconds: u64,
    #[serde(default = "default_connect_timeout_milliseconds")]
    pub(crate) connect_timeout_milliseconds: u64,
    #[serde(default = "default_max_response_bytes")]
    pub(crate) max_response_bytes: usize,
    #[serde(default)]
    pub(crate) insecure_http: bool,
    /// Host-managed TLS profile name. Material stays in host configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tls_profile: Option<String>,
}

#[derive(Clone, Debug)]
enum JsonTemplate {
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
    Template(Template),
    Literal(Value),
}

impl JsonTemplate {
    fn compile(
        value: &Value,
        destination: &str,
        references: &mut BTreeSet<String>,
        uses: &mut Vec<ReferenceUse>,
    ) -> Result<Self, String> {
        match value {
            Value::Array(values) => values
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    Self::compile(
                        value,
                        &format!("{destination}[{index}]"),
                        references,
                        uses,
                    )
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Self::Array),
            Value::Object(values) => values
                .iter()
                .map(|(key, value)| {
                    if key.contains(['{', '}']) {
                        return Err(format!(
                            "`{destination}` has a templated JSON field name; field names must be static"
                        ));
                    }
                    Self::compile(
                        value,
                        &json_member(destination, key),
                        references,
                        uses,
                    )
                    .map(|value| (key.clone(), value))
                })
                .collect::<Result<BTreeMap<_, _>, _>>()
                .map(Self::Object),
            Value::String(value) => {
                let template = compile_template(value, destination, references, uses)?;
                if value.contains(['{', '}']) && !template.is_exact_reference() {
                    return Err(format!(
                        "`{destination}` must use one whole-field template so its JSON type is preserved"
                    ));
                }
                Ok(Self::Template(template))
            },
            value => Ok(Self::Literal(value.clone())),
        }
    }

    fn render(&self, bag: &AttributeBag, extensions: &Extensions) -> Result<Value, CalloutFailure> {
        match self {
            Self::Array(values) => values
                .iter()
                .map(|value| value.render(bag, extensions))
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array),
            Self::Object(values) => values
                .iter()
                .map(|(key, value)| {
                    value
                        .render(bag, extensions)
                        .map(|value| (key.clone(), value))
                })
                .collect::<Result<serde_json::Map<_, _>, _>>()
                .map(Value::Object),
            Self::Template(template) => template.render_json(bag, extensions),
            Self::Literal(value) => Ok(value.clone()),
        }
    }
}

/// The `credential_fields` spelling of an object member. Keys that could be
/// read as path syntax are quoted, so each spelling names one location.
fn json_member(object: &str, key: &str) -> String {
    if key.is_empty() || key.contains(['.', '[', ']']) {
        format!("{object}[{}]", Value::String(key.to_owned()))
    } else {
        format!("{object}.{key}")
    }
}

#[derive(Clone, Debug)]
struct ReferenceUse {
    reference: String,
    destination: String,
}

#[derive(Clone, Debug)]
enum Body {
    Empty,
    Form(BTreeMap<String, Template>),
    Json(JsonTemplate),
}

impl Body {
    const fn content_type(&self) -> Option<&'static str> {
        match self {
            Self::Empty => None,
            Self::Form(_) => Some("application/x-www-form-urlencoded"),
            Self::Json(_) => Some("application/json"),
        }
    }

    fn render(&self, bag: &AttributeBag, extensions: &Extensions) -> Result<Bytes, CalloutFailure> {
        match self {
            Self::Empty => Ok(Bytes::new()),
            Self::Form(form) => {
                let mut values = Vec::new();
                for (name, template) in form {
                    for value in template.render_repeated(bag, extensions)? {
                        values.push((name.as_str(), value));
                    }
                }
                let borrowed: Vec<_> = values
                    .iter()
                    .map(|(name, value)| (*name, value.as_str()))
                    .collect();
                Ok(form_urlencode(&borrowed))
            },
            Self::Json(json) => serde_json::to_vec(&json.render(bag, extensions)?)
                .map(Bytes::from)
                .map_err(|_error| bad_response()),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct CompiledRequest {
    method: RequestMethod,
    authority: http::uri::Authority,
    base_url: Url,
    credential_interpolation: bool,
    path_segments: Vec<Template>,
    query: BTreeMap<String, Template>,
    headers: BTreeMap<String, Template>,
    references: BTreeSet<String>,
    body: Body,
    retry_policy: RetryPolicy,
    timeout: Duration,
    connect_timeout: Duration,
    max_response_bytes: usize,
    tls_profile: Option<String>,
}

impl CompiledRequest {
    pub(crate) fn compile(
        config: &RequestConfig,
        capabilities: &HashSet<String>,
        allow_credential_interpolation: bool,
        credential_fields: &BTreeSet<String>,
    ) -> Result<Self, String> {
        validate_bounds(config)?;
        let base_url = validate_url(config)?;
        let tls_profile = validate_tls_profile(config, &base_url)?;
        let authority = authority(&base_url)?;
        let mut references = BTreeSet::new();
        let mut uses = Vec::new();

        let path_segments = config
            .path_segments
            .iter()
            .enumerate()
            .map(|(index, raw)| {
                if raw.is_empty() {
                    return Err(format!(
                        "`request.path_segments[{index}]` must not be empty"
                    ));
                }
                compile_template(
                    raw,
                    &format!("request.path_segments[{index}]"),
                    &mut references,
                    &mut uses,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;

        let query = config
            .query
            .iter()
            .map(|(name, raw)| {
                if name.is_empty() || name.contains(['{', '}']) {
                    return Err("query parameter names must be nonempty and static".to_owned());
                }
                compile_template(
                    raw,
                    &format!("request.query.{name}"),
                    &mut references,
                    &mut uses,
                )
                .map(|template| (name.clone(), template))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;

        let mut normalized_header_names = HashSet::new();
        let headers = config
            .headers
            .iter()
            .map(|(name, raw)| {
                validate_header_name(name)?;
                if !normalized_header_names.insert(name.to_ascii_lowercase()) {
                    return Err(format!(
                        "`request.headers` repeats `{name}` with different casing"
                    ));
                }
                if raw.contains(['\r', '\n', '\0']) {
                    return Err(format!(
                        "`request.headers.{name}` contains a forbidden control character"
                    ));
                }
                compile_template(
                    raw,
                    &format!("request.headers.{name}"),
                    &mut references,
                    &mut uses,
                )
                .map(|template| (name.clone(), template))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;

        let json = config
            .json
            .as_ref()
            .map(|value| JsonTemplate::compile(value, "request.json", &mut references, &mut uses))
            .transpose()?;
        let form = config
            .form
            .as_ref()
            .map(|fields| {
                fields
                    .iter()
                    .map(|(name, raw)| {
                        if name.is_empty() || name.contains(['{', '}']) {
                            return Err("form field names must be nonempty and static".to_owned());
                        }
                        compile_template(
                            raw,
                            &format!("request.form.{name}"),
                            &mut references,
                            &mut uses,
                        )
                        .map(|template| (name.clone(), template))
                    })
                    .collect::<Result<BTreeMap<_, _>, _>>()
            })
            .transpose()?;

        let body = match (json, form) {
            (None, None) => Body::Empty,
            (Some(json), None) => Body::Json(json),
            (None, Some(form)) => Body::Form(form),
            (Some(_), Some(_)) => {
                return Err("`request.json` and `request.form` are mutually exclusive".to_owned());
            },
        };
        if config.method == RequestMethod::Get && body.content_type().is_some() {
            return Err("GET metadata requests cannot carry `json` or `form` bodies".to_owned());
        }
        if body.content_type().is_some()
            && headers
                .keys()
                .any(|name| name.eq_ignore_ascii_case("content-type"))
        {
            return Err(
                "`request.headers` cannot set `Content-Type` when `json` or `form` generates it"
                    .to_owned(),
            );
        }

        validate_reference_capabilities(&references, capabilities)?;
        validate_credential_uses(
            &uses,
            capabilities,
            allow_credential_interpolation,
            credential_fields,
        )?;
        let credential_interpolation = uses.iter().any(ReferenceUse::is_credential);

        Ok(Self {
            method: config.method,
            authority,
            base_url,
            credential_interpolation,
            path_segments,
            query,
            headers,
            references,
            body,
            retry_policy: retry_policy(config),
            timeout: Duration::from_millis(config.attempt_timeout_milliseconds),
            connect_timeout: Duration::from_millis(config.connect_timeout_milliseconds),
            max_response_bytes: config.max_response_bytes,
            tls_profile,
        })
    }

    /// The attributes a source sees in one evaluation.
    pub(crate) fn attributes(extensions: &Extensions) -> Result<AttributeBag, CalloutFailure> {
        BagBuilder::new()
            .with_extensions(extensions)
            .map(BagBuilder::build)
            .map_err(|_error| bad_response())
    }

    pub(crate) fn build(
        &self,
        bag: &AttributeBag,
        extensions: &Extensions,
    ) -> Result<HttpRequest, CalloutFailure> {
        let mut url = self.base_url.clone();
        if !self.path_segments.is_empty() {
            let base = url.path();
            let mut path = base.strip_suffix('/').unwrap_or(base).to_owned();
            for segment in &self.path_segments {
                let rendered = segment.render_text(bag, extensions)?;
                if matches!(rendered.as_str(), "" | "." | "..")
                    || rendered.contains(['\t', '\n', '\r'])
                {
                    return Err(CalloutFailure::new(
                        MetadataCalloutErrorCode::RejectedDestination,
                    ));
                }
                path.push('/');
                push_path_segment(&mut path, &rendered);
            }
            url.set_path(&path);
        }
        if !self.query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (name, template) in &self.query {
                for value in template.render_repeated(bag, extensions)? {
                    pairs.append_pair(name, &value);
                }
            }
        }

        let mut request = match self.method {
            RequestMethod::Get => HttpRequest::get(url.to_string()),
            RequestMethod::Post => {
                HttpRequest::post(url.to_string(), self.body.render(bag, extensions)?)
            },
        }
        .timeout(self.timeout)
        .connect_timeout(self.connect_timeout)
        .max_response_bytes(self.max_response_bytes);

        if let Some(profile) = &self.tls_profile {
            request = request.tls_profile(profile.clone());
        }

        if let Some(content_type) = self.body.content_type() {
            request = request
                .header("content-type", content_type)
                .map_err(|_error| bad_response())?;
        }
        for (name, template) in &self.headers {
            let value = template.render_text(bag, extensions)?;
            if value.contains(['\r', '\n', '\0']) {
                return Err(bad_response());
            }
            request = request
                .header(name, value)
                .map_err(|_error| bad_response())?;
        }
        Ok(request)
    }

    pub(crate) const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    pub(crate) const fn authority(&self) -> &http::uri::Authority {
        &self.authority
    }

    /// Every attribute a template references.
    pub(crate) const fn references(&self) -> &BTreeSet<String> {
        &self.references
    }

    pub(crate) const fn retry_policy(&self) -> RetryPolicy {
        self.retry_policy
    }

    pub(crate) const fn method(&self) -> RequestMethod {
        self.method
    }

    pub(crate) fn scheme(&self) -> &str {
        self.base_url.scheme()
    }

    pub(crate) fn tls_profile(&self) -> Option<&str> {
        self.tls_profile.as_deref()
    }

    pub(crate) const fn uses_credential_interpolation(&self) -> bool {
        self.credential_interpolation
    }
}

impl ReferenceUse {
    fn is_credential(&self) -> bool {
        is_credential_reference(&self.reference)
    }
}

/// Whether `reference` reads a credential. `http.authorization.credentials` is
/// the `Authorization` header's credential, so it counts as the header does.
pub(crate) fn is_credential_reference(reference: &str) -> bool {
    reference.starts_with("raw_credentials.")
        || reference == BAG_HTTP_AUTHORIZATION_CREDENTIALS
        || reference
            .strip_prefix(BAG_HTTP_REQUEST_HEADERS_PREFIX)
            .is_some_and(|header| {
                CREDENTIAL_HEADERS
                    .iter()
                    .any(|credential| header.eq_ignore_ascii_case(credential))
            })
}

fn compile_template(
    raw: &str,
    destination: &str,
    references: &mut BTreeSet<String>,
    uses: &mut Vec<ReferenceUse>,
) -> Result<Template, String> {
    let template = Template::compile(raw, references)
        .map_err(|error| format!("invalid template at `{destination}`: {error}"))?;
    uses.extend(template.references().map(|reference| ReferenceUse {
        reference: reference.to_owned(),
        destination: destination.to_owned(),
    }));
    Ok(template)
}

fn validate_url(config: &RequestConfig) -> Result<Url, String> {
    if config.url.contains(['{', '}']) {
        return Err("`request.url` must have a static scheme, host, and port".to_owned());
    }
    let url =
        Url::parse(&config.url).map_err(|_error| "`request.url` is not a valid URL".to_owned())?;
    if url.host_str().is_none() || url.cannot_be_a_base() {
        return Err("`request.url` must be an absolute URL with a host".to_owned());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("`request.url` must not contain user-info".to_owned());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("`request.url` must not contain a query or fragment".to_owned());
    }
    match url.scheme() {
        "https" => {},
        "http" if config.insecure_http => {},
        "http" => {
            return Err(
                "plain HTTP requires `request.insecure_http: true`; use HTTPS otherwise".to_owned(),
            );
        },
        _ => return Err("`request.url` scheme must be `https` or `http`".to_owned()),
    }
    Ok(url)
}

fn validate_tls_profile(config: &RequestConfig, url: &Url) -> Result<Option<String>, String> {
    let Some(profile) = config.tls_profile.as_deref() else {
        return Ok(None);
    };
    if url.scheme() != "https" {
        return Err("`request.tls_profile` requires an HTTPS URL".to_owned());
    }
    if profile.is_empty()
        || !profile.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
        })
        || !profile
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        return Err(
            "`request.tls_profile` must start with an ASCII letter, digit, or underscore and contain only ASCII letters, digits, `_`, `-`, or `.`"
                .to_owned(),
        );
    }
    Ok(Some(profile.to_owned()))
}

fn authority(url: &Url) -> Result<http::uri::Authority, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "`request.url` must have a host".to_owned())?;
    let authority = url
        .port()
        .map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"));
    authority
        .parse()
        .map_err(|_error| "`request.url` has an invalid HTTP authority".to_owned())
}

/// A delivered POST may already have had an effect, so only a GET repeats one.
fn retry_policy(config: &RequestConfig) -> RetryPolicy {
    let policy = match config.method {
        RequestMethod::Get => RetryPolicy::idempotent(),
        RequestMethod::Post => RetryPolicy::undelivered_only(),
    };
    policy.with_total_budget(Duration::from_millis(config.total_timeout_milliseconds))
}

fn validate_bounds(config: &RequestConfig) -> Result<(), String> {
    if config.attempt_timeout_milliseconds == 0 {
        return Err("`request.attempt_timeout_milliseconds` must be greater than zero".to_owned());
    }
    if config.total_timeout_milliseconds <= config.attempt_timeout_milliseconds {
        return Err(
            "`request.total_timeout_milliseconds` must be greater than `request.attempt_timeout_milliseconds`, so a retry has time left"
                .to_owned(),
        );
    }
    if config.connect_timeout_milliseconds == 0
        || config.connect_timeout_milliseconds > config.attempt_timeout_milliseconds
    {
        return Err(
            "`request.connect_timeout_milliseconds` must be greater than zero and no larger than the attempt timeout"
                .to_owned(),
        );
    }
    if !(1..=HARD_MAX_RESPONSE_BYTES).contains(&config.max_response_bytes) {
        return Err(format!(
            "`request.max_response_bytes` must be between 1 and {HARD_MAX_RESPONSE_BYTES}"
        ));
    }
    Ok(())
}

fn validate_header_name(name: &str) -> Result<(), String> {
    if name.eq_ignore_ascii_case("host") {
        return Err("`Host` is transport-owned and cannot be configured".to_owned());
    }
    if name.contains(['{', '}']) {
        return Err("request header names must be static".to_owned());
    }
    HttpRequest::get("https://header-validation.invalid")
        .header(name, "value")
        .map(|_| ())
        .map_err(|_error| format!("`{name}` is not a valid request header name"))
}

pub(crate) fn validate_reference_capabilities(
    references: &BTreeSet<String>,
    capabilities: &HashSet<String>,
) -> Result<(), String> {
    for reference in references {
        if reference.starts_with("raw_credentials.") {
            validate_raw_credential_reference(reference)?;
        }
        let required: Vec<_> = known_read_capabilities()
            .filter(|capability| {
                capability_namespaces(capability).iter().any(|prefix| {
                    prefix
                        .strip_suffix('.')
                        .map_or(reference == *prefix, |root| {
                            reference == root || reference.starts_with(prefix)
                        })
                })
            })
            .collect();
        if !required.is_empty()
            && !required
                .iter()
                .any(|capability| capabilities.contains(*capability))
        {
            return Err(format!(
                "template reference `{reference}` requires capability `{}`",
                required.join("` or `")
            ));
        }
        let raw_capability = reference
            .starts_with("raw_credentials.")
            .then_some("read_inbound_credentials");
        if let Some(capability) = raw_capability
            && !capabilities.contains(capability)
        {
            return Err(format!(
                "template reference `{reference}` requires capability `{capability}`"
            ));
        }
    }
    Ok(())
}

fn validate_raw_credential_reference(reference: &str) -> Result<(), String> {
    let Some(role) = reference
        .strip_prefix("raw_credentials.inbound_tokens.")
        .and_then(|reference| reference.strip_suffix(".token"))
    else {
        return Err(format!(
            "template reference `{reference}` is not supported; use `raw_credentials.inbound_tokens.<role>.token`"
        ));
    };
    if role.is_empty()
        || role.contains('.')
        || !role
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
    {
        return Err(format!(
            "template reference `{reference}` has an invalid inbound credential role"
        ));
    }
    Ok(())
}

fn validate_credential_uses(
    uses: &[ReferenceUse],
    capabilities: &HashSet<String>,
    allow: bool,
    destinations: &BTreeSet<String>,
) -> Result<(), String> {
    for use_ in uses {
        if !use_.is_credential() {
            continue;
        }
        let source_capability = if use_.reference.starts_with("raw_credentials.") {
            "read_inbound_credentials"
        } else {
            "read_headers"
        };
        if !capabilities.contains(source_capability) {
            return Err(format!(
                "credential template reference `{}` requires capability `{source_capability}`",
                use_.reference
            ));
        }
        if !allow {
            return Err(format!(
                "credential template reference `{}` requires `allow_credential_interpolation: true`",
                use_.reference
            ));
        }
        if !destinations.contains(&use_.destination) {
            return Err(format!(
                "credential template reference `{}` targets `{}`; add that exact destination to `credential_fields`",
                use_.reference, use_.destination
            ));
        }
    }
    Ok(())
}

/// Append `segment`, encoding every byte outside the unreserved set of
/// [RFC 3986 Section 2.3].
///
/// [RFC 3986 Section 2.3]: https://datatracker.ietf.org/doc/html/rfc3986#section-2.3
fn push_path_segment(path: &mut String, segment: &str) {
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            path.push(char::from(byte));
        } else {
            path.push_str(&format!("%{byte:02X}"));
        }
    }
}

const fn bad_response() -> CalloutFailure {
    CalloutFailure::new(MetadataCalloutErrorCode::BadResponse)
}

#[cfg(test)]
#[expect(
    clippy::assertions_on_result_states,
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use praxis_policy_core::extensions::MetaExtension;
    use praxis_policy_core::extensions::raw_credentials::{
        Credential, RawCredentialsExtension, RawInboundToken, TokenKind, TokenRole,
    };
    use serde_json::json;

    use super::*;

    fn config(value: Value) -> RequestConfig {
        serde_json::from_value(value).expect("request config")
    }

    fn caps(values: &[&str]) -> HashSet<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn compile(value: Value, capabilities: &[&str]) -> Result<CompiledRequest, String> {
        CompiledRequest::compile(&config(value), &caps(capabilities), false, &BTreeSet::new())
    }

    fn extensions() -> Extensions {
        Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_name: Some("report/export".to_owned()),
                ..MetaExtension::default()
            })),
            custom: Some(Arc::new(HashMap::from([
                ("enabled".to_owned(), json!(true)),
                ("count".to_owned(), json!(7)),
                ("tags".to_owned(), json!(["b", "a"])),
            ]))),
            ..Extensions::default()
        }
    }

    #[test]
    fn builds_typed_get_with_context_specific_encoding() {
        let request = compile(
            json!({
                "method": "GET",
                "url": "https://metadata.example/base",
                "path_segments": ["v1", "{meta.entity_name}"],
                "query": {"tag": "{custom.tags}", "enabled": "{custom.enabled}"},
                "headers": {"x-count": "{custom.count}"}
            }),
            &["perform_http"],
        )
        .expect("meta and custom are unrestricted")
        .build_for(&extensions())
        .expect("request renders");

        assert!(
            request
                .url
                .starts_with("https://metadata.example/base/v1/report%2Fexport?")
        );
        assert!(request.url.contains("tag=a"));
        assert!(request.url.contains("tag=b"));
        assert!(request.url.contains("enabled=true"));
        assert_eq!(request.headers.get("x-count").unwrap(), "7");
        assert!(request.body.is_empty());
    }

    #[test]
    fn builds_typed_json_and_form_posts() {
        let json_request = compile(
            json!({
                "method": "POST",
                "url": "https://metadata.example",
                "json": {
                    "enabled": "{custom.enabled}",
                    "count": "{custom.count}",
                    "label": "fixed",
                    "tags": "{custom.tags}"
                }
            }),
            &["perform_http"],
        )
        .expect("JSON config")
        .build_for(&extensions())
        .expect("JSON request renders");
        assert_eq!(
            serde_json::from_slice::<Value>(&json_request.body).unwrap(),
            json!({
                "enabled": true,
                "count": 7,
                "label": "fixed",
                "tags": ["a", "b"]
            })
        );
        assert_eq!(
            json_request.headers.get("content-type").unwrap(),
            "application/json"
        );

        let form_request = compile(
            json!({
                "method": "POST",
                "url": "https://metadata.example",
                "form": {"tag": "{custom.tags}", "resource": "{meta.entity_name}"}
            }),
            &["perform_http"],
        )
        .expect("form config")
        .build_for(&extensions())
        .expect("form request renders");
        assert_eq!(
            std::str::from_utf8(&form_request.body).unwrap(),
            "resource=report%2Fexport&tag=a&tag=b"
        );
    }

    #[test]
    fn rejects_dynamic_authority_plain_http_host_and_traversal() {
        for value in [
            json!({"method": "GET", "url": "https://{meta.entity_name}.example"}),
            json!({"method": "GET", "url": "http://metadata.example"}),
            json!({"method": "GET", "url": "https://metadata.example", "headers": {"hOsT": "evil.example"}}),
            json!({"method": "GET", "url": "https://metadata.example", "headers": {"x-value": "one\r\ntwo"}}),
        ] {
            assert!(compile(value, &["perform_http"]).is_err());
        }

        let request = compile(
            json!({
                "method": "GET",
                "url": "https://metadata.example",
                "path_segments": ["{meta.entity_name}"]
            }),
            &["perform_http"],
        )
        .expect("template compiles");
        let traversal = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_name: Some("..".to_owned()),
                ..MetaExtension::default()
            })),
            ..Extensions::default()
        };
        assert!(matches!(
            request.build_for(&traversal),
            Err(error)
                if error
                    == CalloutFailure::new(MetadataCalloutErrorCode::RejectedDestination)
        ));

        let request = compile(
            json!({
                "method": "GET",
                "url": "https://metadata.example",
                "headers": {"x-value": "{custom.injected}"}
            }),
            &["perform_http"],
        )
        .expect("header template compiles");
        let injection = Extensions {
            custom: Some(Arc::new(HashMap::from([(
                "injected".to_owned(),
                json!("one\r\ntwo"),
            )]))),
            ..Extensions::default()
        };
        assert!(matches!(
            request.build_for(&injection),
            Err(error) if error == bad_response()
        ));
    }

    #[test]
    fn generated_body_content_type_cannot_be_overridden() {
        for body in [
            json!({"json": {"active": true}}),
            json!({"form": {"active": "true"}}),
        ] {
            let mut request = json!({
                "method": "POST",
                "url": "https://metadata.example",
                "headers": {"CoNtEnT-TyPe": "text/plain"}
            });
            request
                .as_object_mut()
                .expect("request object")
                .extend(body.as_object().expect("body object").clone());

            let error = compile(request, &["perform_http"])
                .expect_err("generated content type must be authoritative");
            assert!(error.contains("Content-Type"), "unexpected error: {error}");
        }
    }

    #[test]
    fn capability_validation_names_the_reference_and_requirement() {
        let error = compile(
            json!({
                "method": "GET",
                "url": "https://metadata.example",
                "path_segments": ["{subject.id}"]
            }),
            &["perform_http"],
        )
        .expect_err("subject is protected");
        assert!(error.contains("subject.id"));
        assert!(error.contains("read_subject"));

        compile(
            json!({
                "method": "GET",
                "url": "https://metadata.example",
                "query": {"resource": "{meta.entity_name}"}
            }),
            &["perform_http"],
        )
        .expect("meta.* must not create a fictitious capability");
    }

    #[test]
    fn credential_interpolation_requires_all_three_gates() {
        let config = config(json!({
            "method": "POST",
            "url": "https://metadata.example",
            "json": {"token": "{http.request_headers.authorization}"}
        }));
        let destination = "request.json.token".to_owned();

        for (capabilities, allow, fields) in [
            (
                caps(&["perform_http"]),
                true,
                BTreeSet::from([destination.clone()]),
            ),
            (
                caps(&["perform_http", "read_headers"]),
                false,
                BTreeSet::from([destination.clone()]),
            ),
            (
                caps(&["perform_http", "read_headers"]),
                true,
                BTreeSet::new(),
            ),
        ] {
            assert!(CompiledRequest::compile(&config, &capabilities, allow, &fields).is_err());
        }
        CompiledRequest::compile(
            &config,
            &caps(&["perform_http", "read_headers"]),
            true,
            &BTreeSet::from([destination]),
        )
        .expect("all credential gates are present");
    }

    #[test]
    fn raw_inbound_credential_resolves_without_entering_the_policy_bag() {
        let request = config(json!({
            "method": "POST",
            "url": "https://metadata.example",
            "json": {"token": "{raw_credentials.inbound_tokens.user.token}"}
        }));
        let compiled = CompiledRequest::compile(
            &request,
            &caps(&["perform_http", "read_inbound_credentials"]),
            true,
            &BTreeSet::from(["request.json.token".to_owned()]),
        )
        .expect("the exact raw inbound token path is permitted");
        let mut raw = RawCredentialsExtension::default();
        raw.inbound_tokens.insert(
            TokenRole::User,
            RawInboundToken::new(
                "credential-value",
                Credential::Header {
                    name: "authorization".to_owned(),
                },
                TokenKind::Opaque,
            ),
        );
        let extensions = Extensions {
            raw_credentials: Some(Arc::new(raw)),
            ..Extensions::default()
        };

        let outbound = compiled
            .build_for(&extensions)
            .expect("the raw credential is present");
        assert_eq!(
            serde_json::from_slice::<Value>(&outbound.body).unwrap(),
            json!({"token": "credential-value"})
        );
        assert!(compiled.uses_credential_interpolation());
    }

    #[test]
    fn unsupported_and_ambiguous_raw_credential_paths_fail_closed() {
        let invalid = config(json!({
            "method": "POST",
            "url": "https://metadata.example",
            "json": {"token": "{raw_credentials.delegated_tokens.token}"}
        }));
        let error = CompiledRequest::compile(
            &invalid,
            &caps(&["perform_http", "read_delegated_tokens"]),
            true,
            &BTreeSet::from(["request.json.token".to_owned()]),
        )
        .expect_err("delegated-token selection has no stable path contract");
        assert!(error.contains("not supported"), "unexpected error: {error}");

        let request = config(json!({
            "method": "POST",
            "url": "https://metadata.example",
            "json": {"token": "{raw_credentials.inbound_tokens.user.token}"}
        }));
        let compiled = CompiledRequest::compile(
            &request,
            &caps(&["perform_http", "read_inbound_credentials"]),
            true,
            &BTreeSet::from(["request.json.token".to_owned()]),
        )
        .expect("raw credential config");
        let token = || {
            RawInboundToken::new(
                "credential-value",
                Credential::Header {
                    name: "authorization".to_owned(),
                },
                TokenKind::Opaque,
            )
        };
        let mut raw = RawCredentialsExtension::default();
        raw.inbound_tokens.insert(TokenRole::User, token());
        raw.inbound_tokens
            .insert(TokenRole::Custom("user".to_owned()), token());
        let extensions = Extensions {
            raw_credentials: Some(Arc::new(raw)),
            ..Extensions::default()
        };

        assert!(matches!(
            compiled.build_for(&extensions),
            Err(error) if error == bad_response()
        ));
    }

    #[test]
    fn credential_headers_require_the_credential_gates() {
        for reference in [
            "http.request_headers.authorization",
            "http.request_headers.cookie",
            "http.request_headers.proxy-authorization",
            "http.request_headers.x-api-key",
            "http.request_headers.X-API-Key",
            "http.authorization.credentials",
        ] {
            let request = config(json!({
                "method": "GET",
                "url": "https://metadata.example",
                "query": {"t": format!("{{{reference}}}")}
            }));
            let capabilities = caps(&["perform_http", "read_headers"]);

            let error = CompiledRequest::compile(&request, &capabilities, false, &BTreeSet::new())
                .expect_err("read_headers alone must not release a credential header");
            assert!(
                error.contains("allow_credential_interpolation"),
                "{reference}: {error}"
            );
            let compiled = CompiledRequest::compile(
                &request,
                &capabilities,
                true,
                &BTreeSet::from(["request.query.t".to_owned()]),
            )
            .expect("all credential gates are present");
            assert!(
                compiled.uses_credential_interpolation(),
                "{reference} must be marked for audit"
            );
        }

        let ordinary = compile(
            json!({
                "method": "GET",
                "url": "https://metadata.example",
                "query": {"t": "{http.request_headers.x-trace-id}"}
            }),
            &["perform_http", "read_headers"],
        )
        .expect("an ordinary header needs only read_headers");
        assert!(!ordinary.uses_credential_interpolation());

        let scheme = compile(
            json!({
                "method": "GET",
                "url": "https://metadata.example",
                "query": {"t": "{http.authorization.scheme}"}
            }),
            &["perform_http", "read_headers"],
        )
        .expect(
            "the scheme carries no credential, since a bare Authorization value is written as \
             credentials, so it needs only read_headers",
        );
        assert!(
            !scheme.uses_credential_interpolation(),
            "the scheme is not marked as a credential"
        );
    }

    #[test]
    fn each_credential_field_names_one_json_location() {
        let token = "{raw_credentials.inbound_tokens.user.token}";
        let compile = |body: Value, field: &str| {
            CompiledRequest::compile(
                &config(json!({
                    "method": "POST",
                    "url": "https://metadata.example",
                    "json": body
                })),
                &caps(&["perform_http", "read_inbound_credentials"]),
                true,
                &BTreeSet::from([field.to_owned()]),
            )
            .map(|_| ())
        };

        for (body, field) in [
            (json!({"a": {"b": token}}), "request.json.a.b"),
            (json!({"a.b": token}), r#"request.json["a.b"]"#),
            (json!({"x": [token]}), "request.json.x[0]"),
            (json!({"x[0]": token}), r#"request.json["x[0]"]"#),
            (json!({"": token}), r#"request.json[""]"#),
            (json!({"a.\"b": token}), r#"request.json["a.\"b"]"#),
        ] {
            assert_eq!(compile(body, field), Ok(()), "{field} names its location");
        }
        for (body, field) in [
            (json!({"a.b": token}), "request.json.a.b"),
            (json!({"x[0]": token}), "request.json.x[0]"),
            (json!({"a": {"b": token}, "a.b": token}), "request.json.a.b"),
        ] {
            let error = compile(body, field).expect_err("another location must not be approved");
            assert!(error.contains("credential_fields"), "{field}: {error}");
        }
    }

    /// Path segments keep only the unreserved set of [RFC 3986 Section 2.3].
    ///
    /// [RFC 3986 Section 2.3]: https://datatracker.ietf.org/doc/html/rfc3986#section-2.3
    #[test]
    fn path_segments_encode_everything_outside_the_unreserved_set() {
        for (segment, expected) in [
            ("report;draft", "report%3Bdraft"),
            (":@!$&'()*+,=", "%3A%40%21%24%26%27%28%29%2A%2B%2C%3D"),
            ("a/b?c#d%e\\f", "a%2Fb%3Fc%23d%25e%5Cf"),
            ("%2e%2e", "%252e%252e"),
            ("Az09-._~", "Az09-._~"),
            ("\u{e9}", "%C3%A9"),
        ] {
            let url = segment_url("https://metadata.example/base", segment)
                .expect("the segment is encodable");
            assert_eq!(url, format!("https://metadata.example/base/{expected}"));
        }
    }

    #[test]
    fn a_trailing_slash_on_the_base_url_adds_no_segment() {
        for base in ["https://metadata.example/a", "https://metadata.example/a/"] {
            assert_eq!(
                segment_url(base, "v1").as_deref(),
                Ok("https://metadata.example/a/v1"),
                "{base}"
            );
        }
        let bare = compile(
            json!({"method": "GET", "url": "https://metadata.example/a/"}),
            &["perform_http"],
        )
        .expect("a base URL without segments")
        .build_for(&extensions())
        .expect("request renders");
        assert_eq!(
            bare.url, "https://metadata.example/a/",
            "a base URL without segments is sent as written"
        );
    }

    #[test]
    fn empty_and_control_character_path_segments_are_rejected() {
        let error = compile(
            json!({
                "method": "GET",
                "url": "https://metadata.example",
                "path_segments": ["", "item"]
            }),
            &["perform_http"],
        )
        .expect_err("a configured empty segment must fail at load");
        assert!(error.contains("path_segments[0]"), "{error}");

        for segment in ["", "a\tb", "a\nb", "a\rb"] {
            assert_eq!(
                segment_url("https://metadata.example", segment),
                Err(CalloutFailure::new(
                    MetadataCalloutErrorCode::RejectedDestination
                )),
                "{segment:?} must be rejected"
            );
        }
    }

    #[test]
    fn an_explicit_null_body_is_present() {
        let request = compile(
            json!({"method": "POST", "url": "https://metadata.example", "json": null}),
            &["perform_http"],
        )
        .expect("null is a JSON body")
        .build_for(&extensions())
        .expect("request renders");
        assert_eq!(&*request.body, b"null");
        assert_eq!(
            request.headers.get("content-type").unwrap(),
            "application/json"
        );

        for (value, reason) in [
            (
                json!({"method": "POST", "url": "https://metadata.example", "json": null, "form": {}}),
                "mutually exclusive",
            ),
            (
                json!({"method": "GET", "url": "https://metadata.example", "json": null}),
                "GET",
            ),
        ] {
            let error = compile(value, &["perform_http"]).expect_err("null is still a body");
            assert!(error.contains(reason), "{error}");
        }
        assert!(
            serde_json::from_value::<RequestConfig>(
                json!({"method": "POST", "url": "https://metadata.example", "form": null})
            )
            .is_err(),
            "a null form has no field mapping"
        );
    }

    #[test]
    fn timeouts_must_leave_room_for_a_retry() {
        for (timeouts, reason) in [
            (
                json!({"attempt_timeout_milliseconds": 0}),
                "attempt_timeout",
            ),
            (
                json!({"attempt_timeout_milliseconds": 2000, "total_timeout_milliseconds": 2000}),
                "total_timeout",
            ),
            (
                json!({"attempt_timeout_milliseconds": 2000, "total_timeout_milliseconds": 1999}),
                "total_timeout",
            ),
            (
                json!({"attempt_timeout_milliseconds": 6000}),
                "total_timeout",
            ),
            (json!({"total_timeout_milliseconds": 0}), "total_timeout"),
            (
                json!({"connect_timeout_milliseconds": 1501}),
                "connect_timeout",
            ),
        ] {
            let error = compile(timed_request(&timeouts), &["perform_http"])
                .expect_err("the timeouts leave no useful budget");
            assert!(error.contains(reason), "{timeouts}: {error}");
        }

        compile(
            timed_request(&json!({
                "attempt_timeout_milliseconds": 1999,
                "total_timeout_milliseconds": 2000
            })),
            &["perform_http"],
        )
        .expect("the attempt timeout is below the total");
        assert!(
            serde_json::from_value::<RequestConfig>(timed_request(
                &json!({"timeout_milliseconds": 1500})
            ))
            .is_err(),
            "a single timeout names neither bound"
        );
    }

    #[test]
    fn default_timeouts_bound_the_attempt_and_the_total() {
        let compiled = compile(timed_request(&json!({})), &["perform_http"]).expect("defaults");
        let request = compiled.build_for(&extensions()).expect("request renders");
        assert_eq!(request.timeout, Duration::from_millis(1_500));
        assert_eq!(request.connect_timeout, Some(Duration::from_millis(500)));
        assert_eq!(
            compiled.retry_policy().total_budget,
            Some(Duration::from_millis(5_000))
        );
    }

    #[test]
    fn tls_profile_is_forwarded_to_the_host_request() {
        let request = compile(
            json!({
                "method": "GET",
                "url": "https://metadata.example",
                "tls_profile": "metadata-ca"
            }),
            &["perform_http"],
        )
        .expect("valid TLS profile")
        .build_for(&Extensions::default())
        .expect("request builds");
        assert_eq!(request.tls_profile.as_deref(), Some("metadata-ca"));
    }

    #[test]
    fn tls_profile_names_are_validated_and_require_https() {
        for profile in ["", "metadata/ca", "-metadata-ca", "metadata ca"] {
            let error = compile(
                json!({
                    "method": "GET",
                    "url": "https://metadata.example",
                    "tls_profile": profile
                }),
                &["perform_http"],
            )
            .expect_err("invalid TLS profile must fail at load");
            assert!(error.contains("tls_profile"), "{profile:?}: {error}");
        }

        let error = compile(
            json!({
                "method": "GET",
                "url": "http://metadata.example",
                "insecure_http": true,
                "tls_profile": "metadata-ca"
            }),
            &["perform_http"],
        )
        .expect_err("TLS profile on plaintext must fail at load");
        assert!(error.contains("HTTPS"), "{error}");
    }

    #[test]
    fn unmatched_template_braces_fail_at_load() {
        for raw in [
            "{meta.entity_name",
            "meta.entity_name}",
            "a}{meta.entity_name}",
        ] {
            let error = compile(
                json!({
                    "method": "GET",
                    "url": "https://metadata.example",
                    "query": {"resource": raw}
                }),
                &["perform_http"],
            )
            .expect_err("unmatched braces must not become literals");
            assert!(error.contains("unmatched"), "{raw}: {error}");
        }
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    impl CompiledRequest {
        fn build_for(&self, extensions: &Extensions) -> Result<HttpRequest, CalloutFailure> {
            self.build(&Self::attributes(extensions)?, extensions)
        }
    }

    fn timed_request(timeouts: &Value) -> Value {
        let mut request = json!({"method": "GET", "url": "https://metadata.example"});
        request
            .as_object_mut()
            .expect("request object")
            .extend(timeouts.as_object().expect("timeout object").clone());
        request
    }

    fn segment_url(base: &str, segment: &str) -> Result<String, CalloutFailure> {
        let extensions = Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_name: Some(segment.to_owned()),
                ..MetaExtension::default()
            })),
            ..Extensions::default()
        };
        compile(
            json!({
                "method": "GET",
                "url": base,
                "path_segments": ["{meta.entity_name}"]
            }),
            &["perform_http"],
        )
        .expect("segment template compiles")
        .build_for(&extensions)
        .map(|request| request.url)
    }
}
