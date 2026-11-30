// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::HashSet;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING};
use http::{HeaderName, HeaderValue};
use praxis_policy_core::host::{InitExtensions, SecretAccessError, secret_capability};
use praxis_policy_core::http::HttpRequest;
use praxis_policy_core::metadata_callout::MetadataCalloutErrorCode;
use praxis_policy_core::secrets::SecretRef;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::CalloutFailure;
use super::request::RequestConfig;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Headers the transport or the request builder owns.
const RESERVED_HEADERS: [HeaderName; 4] = [CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING];

// -----------------------------------------------------------------------------
// Configuration
// -----------------------------------------------------------------------------

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SharedSecretScheme {
    Bearer,
    Header,
    Basic,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "kind")]
pub(crate) enum AuthConfig {
    SharedSecret {
        scheme: SharedSecretScheme,
        secret: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        header: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
    },
}

// -----------------------------------------------------------------------------
// Compiled authentication
// -----------------------------------------------------------------------------

enum Scheme {
    Basic { username: String },
    Bearer,
    Header(HeaderName),
}

/// A named secret attached to each outbound request.
pub(crate) struct SharedSecretAuth {
    scheme: Scheme,
    secret: OnceLock<SecretRef>,
    secret_name: String,
}

impl SharedSecretAuth {
    pub(crate) fn compile(
        config: &AuthConfig,
        request: &RequestConfig,
        capabilities: &HashSet<String>,
    ) -> Result<Self, String> {
        let AuthConfig::SharedSecret {
            scheme,
            secret,
            header,
            username,
        } = config;
        if secret.trim().is_empty() {
            return Err("`auth.secret` must name a top-level secret value".to_owned());
        }
        let scheme = compile_scheme(*scheme, header.as_deref(), username.as_deref())?;
        let target = scheme.target();
        if request
            .headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case(target.as_str()))
        {
            return Err(format!(
                "shared-secret auth header `{target}` collides with `request.headers`"
            ));
        }
        let capability = secret_capability(secret);
        if !capabilities.contains(&capability) {
            return Err(format!(
                "`auth.secret` reads `{secret}`, which requires capability `{capability}`"
            ));
        }
        Ok(Self {
            scheme,
            secret: OnceLock::new(),
            secret_name: secret.clone(),
        })
    }

    /// Take the handle that later refreshes reach.
    pub(crate) fn resolve(&self, ext: &InitExtensions) -> Result<(), SecretAccessError> {
        let secret = ext.resolve_secret(&self.secret_name)?;
        self.secret.get_or_init(|| secret);
        Ok(())
    }

    /// Attach the current credential.
    pub(crate) fn apply(&self, mut request: HttpRequest) -> Result<HttpRequest, CalloutFailure> {
        let snapshot = self.secret.get().ok_or_else(auth_failed)?.snapshot();
        let credential = self
            .scheme
            .credential(snapshot.value())
            .ok_or_else(auth_failed)?;
        let mut value = HeaderValue::from_str(&credential).map_err(|_error| auth_failed())?;
        value.set_sensitive(true);
        request.headers.insert(self.scheme.target(), value);
        Ok(request)
    }
}

impl Scheme {
    fn target(&self) -> HeaderName {
        match self {
            Self::Basic { .. } | Self::Bearer => AUTHORIZATION,
            Self::Header(name) => name.clone(),
        }
    }

    /// The header value for `secret`, or `None` if the scheme cannot carry it.
    ///
    /// Bearer follows [RFC 6750 Section 2.1] and Basic [RFC 7617 Section 2].
    ///
    /// [RFC 6750 Section 2.1]: https://datatracker.ietf.org/doc/html/rfc6750#section-2.1
    /// [RFC 7617 Section 2]: https://datatracker.ietf.org/doc/html/rfc7617#section-2
    fn credential(&self, secret: &str) -> Option<Zeroizing<String>> {
        if secret.is_empty() || secret.chars().any(char::is_control) {
            return None;
        }
        match self {
            Self::Basic { username } => {
                let pair = Zeroizing::new([username.as_str(), ":", secret].concat());
                let encoded = Zeroizing::new(STANDARD.encode(pair.as_bytes()));
                Some(Zeroizing::new(["Basic ", encoded.as_str()].concat()))
            },
            // A recipient strips surrounding whitespace and may decode other
            // bytes differently, so it could check another credential.
            Self::Bearer | Self::Header(_) if !secret.is_ascii() || secret.trim() != secret => None,
            Self::Bearer => Some(Zeroizing::new(["Bearer ", secret].concat())),
            Self::Header(_) => Some(Zeroizing::new(secret.to_owned())),
        }
    }
}

fn compile_scheme(
    scheme: SharedSecretScheme,
    header: Option<&str>,
    username: Option<&str>,
) -> Result<Scheme, String> {
    match scheme {
        SharedSecretScheme::Bearer => {
            if header.is_some() || username.is_some() {
                return Err("bearer auth does not accept `header` or `username`".to_owned());
            }
            Ok(Scheme::Bearer)
        },
        SharedSecretScheme::Header => {
            if username.is_some() {
                return Err("header auth does not accept `username`".to_owned());
            }
            let header = header.ok_or_else(|| "header auth requires `header`".to_owned())?;
            let name = HeaderName::try_from(header)
                .map_err(|_error| "`auth.header` is not a valid header name".to_owned())?;
            if RESERVED_HEADERS.contains(&name) {
                return Err(format!("shared-secret auth cannot target `{name}`"));
            }
            Ok(Scheme::Header(name))
        },
        SharedSecretScheme::Basic => {
            if header.is_some() {
                return Err("basic auth does not accept `header`".to_owned());
            }
            let username = username.ok_or_else(|| "basic auth requires `username`".to_owned())?;
            if username.is_empty()
                || username.contains(':')
                || username.chars().any(char::is_control)
            {
                return Err(
                    "basic auth username must be nonempty and contain no colon or control character"
                        .to_owned(),
                );
            }
            Ok(Scheme::Basic {
                username: username.to_owned(),
            })
        },
    }
}

const fn auth_failed() -> CalloutFailure {
    CalloutFailure::new(MetadataCalloutErrorCode::AuthFailed)
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn each_scheme_attaches_its_credential() {
        for (config, header, expected) in [
            (bearer(), "authorization", "Bearer s3cret"),
            (
                json!({"scheme": "header", "header": "X-Source-Key"}),
                "x-source-key",
                "s3cret",
            ),
            (
                json!({"scheme": "basic", "username": "policy"}),
                "authorization",
                "Basic cG9saWN5OnMzY3JldA==",
            ),
        ] {
            let request = resolved(config, "s3cret")
                .apply(HttpRequest::get("https://metadata.example"))
                .expect("the credential is attachable");
            let value = request.headers.get(header).expect("the header is attached");
            assert_eq!(value, expected);
            assert!(value.is_sensitive(), "{header} must be marked sensitive");
            assert_eq!(request.headers.len(), 1, "only one header is attached");
            let printed = format!("{request:?}");
            assert!(
                !printed.contains("s3cret") && !printed.contains("cG9saWN5OnMzY3JldA"),
                "Debug must not print the credential: {printed}"
            );
        }
    }

    #[test]
    fn a_secret_the_scheme_cannot_carry_is_an_auth_failure() {
        for (config, secret) in [
            (bearer(), ""),
            (bearer(), "line\nbreak"),
            (bearer(), " padded"),
            (bearer(), "caf\u{e9}"),
            (bearer(), "del\u{7f}"),
            (json!({"scheme": "header", "header": "x-key"}), "padded "),
            (json!({"scheme": "basic", "username": "policy"}), ""),
            (json!({"scheme": "basic", "username": "policy"}), "a\tb"),
        ] {
            let result = resolved(config, secret).apply(HttpRequest::get("https://m.example"));
            assert_eq!(result.err(), Some(auth_failed()), "{secret:?}");
        }
    }

    #[test]
    fn an_unresolved_secret_is_an_auth_failure() {
        let auth = compile(bearer(), &json!({})).expect("bearer config");
        assert_eq!(
            auth.apply(HttpRequest::get("https://m.example")).err(),
            Some(auth_failed())
        );
    }

    #[test]
    fn basic_auth_carries_utf8_and_surrounding_spaces() {
        let request = resolved(
            json!({"scheme": "basic", "username": "policy"}),
            " caf\u{e9} ",
        )
        .apply(HttpRequest::get("https://m.example"))
        .expect("base64 carries any text without control characters");
        assert_eq!(
            request.headers.get("authorization").expect("attached"),
            "Basic cG9saWN5OiBjYWbDqSA="
        );
    }

    #[test]
    fn invalid_configurations_fail_at_load() {
        for (config, reason) in [
            (json!({"scheme": "bearer", "header": "x-key"}), "bearer"),
            (json!({"scheme": "bearer", "username": "u"}), "bearer"),
            (json!({"scheme": "header"}), "requires `header`"),
            (
                json!({"scheme": "header", "header": "x-key", "username": "u"}),
                "username",
            ),
            (
                json!({"scheme": "header", "header": "bad name"}),
                "valid header",
            ),
            (json!({"scheme": "header", "header": "HoSt"}), "host"),
            (
                json!({"scheme": "header", "header": "Content-Type"}),
                "content-type",
            ),
            (
                json!({"scheme": "header", "header": "content-length"}),
                "content-length",
            ),
            (
                json!({"scheme": "header", "header": "transfer-encoding"}),
                "transfer-encoding",
            ),
            (json!({"scheme": "basic"}), "requires `username`"),
            (json!({"scheme": "basic", "username": ""}), "nonempty"),
            (json!({"scheme": "basic", "username": "a:b"}), "colon"),
            (json!({"scheme": "basic", "username": "a\nb"}), "control"),
            (
                json!({"scheme": "basic", "username": "u", "header": "x"}),
                "header",
            ),
            (json!({"scheme": "bearer", "secret": " "}), "auth.secret"),
        ] {
            let error = compile(config.clone(), &json!({}))
                .err()
                .expect("the configuration is invalid");
            assert!(error.contains(reason), "{config}: {error}");
        }
    }

    #[test]
    fn a_request_header_cannot_collide_with_the_credential() {
        for (config, header) in [
            (bearer(), "Authorization"),
            (json!({"scheme": "header", "header": "x-key"}), "X-Key"),
        ] {
            let error = compile(config, &json!({(header): "value"}))
                .err()
                .expect("both would set the header");
            assert!(error.contains("collides"), "{error}");
        }
    }

    #[test]
    fn the_exact_secret_grant_is_required_at_load() {
        for capabilities in [&[][..], &["read_secret:other"], &["read_secret:"]] {
            let error = SharedSecretAuth::compile(
                &auth_config(bearer()),
                &request_config(&json!({})),
                &capability_set(capabilities),
            )
            .err()
            .expect("the source does not hold the grant");
            assert!(error.contains("read_secret:source-key"), "{error}");
        }
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    fn bearer() -> Value {
        json!({"scheme": "bearer"})
    }

    fn auth_config(mut config: Value) -> AuthConfig {
        let object = config.as_object_mut().expect("auth object");
        object.insert("kind".to_owned(), json!("shared_secret"));
        object
            .entry("secret")
            .or_insert_with(|| json!("source-key"));
        serde_json::from_value(config).expect("auth config")
    }

    fn request_config(headers: &Value) -> RequestConfig {
        serde_json::from_value(json!({
            "method": "GET",
            "url": "https://metadata.example",
            "headers": headers
        }))
        .expect("request config")
    }

    fn capability_set(values: &[&str]) -> HashSet<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn compile(config: Value, headers: &Value) -> Result<SharedSecretAuth, String> {
        SharedSecretAuth::compile(
            &auth_config(config),
            &request_config(headers),
            &capability_set(&["read_secret:source-key"]),
        )
    }

    fn resolved(config: Value, secret: &str) -> SharedSecretAuth {
        let auth = compile(config, &json!({})).expect("auth config compiles");
        auth.resolve(&InitExtensions::new().with_secret("source-key", SecretRef::fixed(secret)))
            .expect("the secret is granted");
        auth
    }
}
