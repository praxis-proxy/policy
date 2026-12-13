// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::HashSet;
use std::sync::{OnceLock, Weak};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, IF_NONE_MATCH, TRANSFER_ENCODING,
};
use http::{HeaderName, HeaderValue};
use praxis_policy_core::host::{InitExtensions, SecretAccessError, secret_capability};
use praxis_policy_core::http::HttpRequest;
use praxis_policy_core::metadata_callout::MetadataCalloutErrorCode;
use praxis_policy_core::secrets::{SecretRef, SecretRotationObserver, SecretSnapshot};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::CalloutFailure;
use super::request::RequestConfig;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Headers the transport or the request builder owns.
const RESERVED_HEADERS: [HeaderName; 5] = [
    CONTENT_LENGTH,
    CONTENT_TYPE,
    HOST,
    IF_NONE_MATCH,
    TRANSFER_ENCODING,
];

// -----------------------------------------------------------------------------
// Configuration
// -----------------------------------------------------------------------------

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub(crate) enum AuthConfig {
    SharedSecret(SharedSecretConfig),
    #[serde(rename = "oauth2_client_credentials")]
    OAuth2ClientCredentials(OAuth2ClientCredentialsConfig),
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OAuth2ClientCredentialsConfig {
    pub(crate) token_endpoint: String,
    pub(crate) client_id: String,
    pub(crate) client_secret: String,
    #[serde(default)]
    pub(crate) scopes: Vec<String>,
    #[serde(default = "default_token_ttl_seconds")]
    pub(crate) token_ttl_seconds: u64,
}

const fn default_token_ttl_seconds() -> u64 {
    300
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "scheme")]
pub(crate) enum SharedSecretConfig {
    Basic { secret: String, username: String },
    Bearer { secret: String },
    Header { header: String, secret: String },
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
        let AuthConfig::SharedSecret(config) = config else {
            return Err("OAuth2 authentication is compiled by metadata/http".to_owned());
        };
        let (scheme, secret) = compile_scheme(config)?;
        if secret.trim().is_empty() {
            return Err("`auth.secret` must name a top-level secret value".to_owned());
        }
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
            secret_name: secret.to_owned(),
        })
    }

    /// The declared secret this attaches.
    pub(crate) fn secret_name(&self) -> &str {
        &self.secret_name
    }

    /// Take the handle that later refreshes reach, announcing its rotations to
    /// `observer`.
    pub(crate) fn resolve(
        &self,
        ext: &InitExtensions,
        observer: Option<Weak<dyn SecretRotationObserver>>,
    ) -> Result<(), SecretAccessError> {
        let secret = ext.resolve_secret(&self.secret_name)?;
        self.secret.get_or_init(|| {
            if let Some(observer) = observer {
                secret.observe_rotation(observer);
            }
            secret
        });
        Ok(())
    }

    /// The current credential, to attach and to identify together.
    pub(crate) fn snapshot(&self) -> Result<SecretSnapshot, CalloutFailure> {
        self.secret
            .get()
            .map(SecretRef::snapshot)
            .ok_or_else(auth_failed)
    }

    /// The generation identifying `snapshot`, when it reliably does.
    pub(crate) fn generation(&self, snapshot: &SecretSnapshot) -> Option<u64> {
        self.secret
            .get()
            .filter(|secret| snapshot.tracks_rotation() && secret.tracks_rotation())
            .map(|_| snapshot.generation())
    }

    /// Attach the credential in `snapshot`.
    pub(crate) fn apply(
        &self,
        mut request: HttpRequest,
        snapshot: &SecretSnapshot,
    ) -> Result<HttpRequest, CalloutFailure> {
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
            Self::Bearer if !is_b64token(secret) => None,
            // A recipient strips surrounding whitespace and may decode other
            // bytes differently, so it could check another credential.
            Self::Header(_) if !secret.is_ascii() || secret.trim() != secret => None,
            Self::Bearer => Some(Zeroizing::new(["Bearer ", secret].concat())),
            Self::Header(_) => Some(Zeroizing::new(secret.to_owned())),
        }
    }
}

fn compile_scheme(config: &SharedSecretConfig) -> Result<(Scheme, &str), String> {
    match config {
        SharedSecretConfig::Basic { secret, username } => {
            if username.is_empty()
                || username.contains(':')
                || username.chars().any(char::is_control)
            {
                return Err(
                    "basic auth username must be nonempty and contain no colon or control character"
                        .to_owned(),
                );
            }
            let username = username.clone();
            Ok((Scheme::Basic { username }, secret))
        },
        SharedSecretConfig::Bearer { secret } => Ok((Scheme::Bearer, secret)),
        SharedSecretConfig::Header { header, secret } => {
            let name = HeaderName::try_from(header)
                .map_err(|_error| "`auth.header` is not a valid header name".to_owned())?;
            if RESERVED_HEADERS.contains(&name) {
                return Err(format!("shared-secret auth cannot target `{name}`"));
            }
            Ok((Scheme::Header(name), secret))
        },
    }
}

/// Whether `token` matches `b64token` in [RFC 6750 Section 2.1].
///
/// [RFC 6750 Section 2.1]: https://datatracker.ietf.org/doc/html/rfc6750#section-2.1
fn is_b64token(token: &str) -> bool {
    let unpadded = token.trim_end_matches('=');
    !unpadded.is_empty()
        && unpadded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte))
}

const fn auth_failed() -> CalloutFailure {
    CalloutFailure::new(MetadataCalloutErrorCode::AuthFailed)
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use std::sync::Arc;

    use praxis_policy_core::secrets::{
        SecretError, SecretProvider, SecretProviderConfig, SecretProviderFactory,
        SecretProviderRegistry, SecretStore,
    };
    use serde_json::{Value, json};

    use super::*;

    #[tokio::test]
    async fn an_untracked_snapshot_cannot_borrow_a_current_rotation_guarantee() {
        let mut registry = SecretProviderRegistry::new();
        registry.register(Box::new(AliasedFactory));
        let config = serde_yaml::from_str(
            "providers:\n  p: { kind: aliased }\nvalues:\n  v: { provider: p, ref: r }\n",
        )
        .expect("aliased configuration");
        let store = SecretStore::resolve(&config, &registry)
            .await
            .expect("aliased store");
        let snapshot = store.secret("v").expect("aliased value").snapshot();
        let current = resolved(bearer(), "alias");
        assert_eq!(
            current.generation(&current.snapshot().expect("tracked snapshot")),
            Some(0)
        );
        assert_eq!(
            current.generation(&snapshot),
            None,
            "a captured untracked value remains uncacheable after a provider upgrade"
        );
    }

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
                .attach("https://metadata.example")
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
            (json!({"scheme": "header", "header": "x-key"}), "padded "),
            (json!({"scheme": "header", "header": "x-key"}), "caf\u{e9}"),
            (json!({"scheme": "header", "header": "x-key"}), "del\u{7f}"),
            (json!({"scheme": "basic", "username": "policy"}), ""),
            (json!({"scheme": "basic", "username": "policy"}), "a\tb"),
        ] {
            let result = resolved(config, secret).attach("https://m.example");
            assert_eq!(result.err(), Some(auth_failed()), "{secret:?}");
        }
    }

    #[test]
    fn an_unresolved_secret_is_an_auth_failure() {
        let auth = compile(bearer(), &json!({})).expect("bearer config");
        assert_eq!(auth.attach("https://m.example").err(), Some(auth_failed()));
    }

    #[test]
    fn basic_auth_carries_utf8_and_surrounding_spaces() {
        let request = resolved(
            json!({"scheme": "basic", "username": "policy"}),
            " caf\u{e9} ",
        )
        .attach("https://m.example")
        .expect("base64 carries any text without control characters");
        assert_eq!(
            request.headers.get("authorization").expect("attached"),
            "Basic cG9saWN5OiBjYWbDqSA="
        );
    }

    #[test]
    fn fields_a_scheme_does_not_take_fail_to_parse() {
        for config in [
            json!({"scheme": "bearer", "header": "x-key"}),
            json!({"scheme": "bearer", "username": "u"}),
            json!({"scheme": "header"}),
            json!({"scheme": "header", "header": "x-key", "username": "u"}),
            json!({"scheme": "basic"}),
            json!({"scheme": "basic", "username": "u", "header": "x"}),
            json!({"scheme": "bearer", "surprise": true}),
            json!({"scheme": "digest"}),
            json!({}),
        ] {
            assert!(
                parse(config.clone()).is_err(),
                "{config} names a shape no scheme takes"
            );
        }
        assert!(
            serde_json::from_value::<AuthConfig>(
                json!({"kind": "shared_secret", "scheme": "bearer"})
            )
            .is_err(),
            "every scheme names its secret"
        );
    }

    #[test]
    fn invalid_configurations_fail_at_load() {
        for (config, reason) in [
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
            (
                json!({"scheme": "header", "header": "if-none-match"}),
                "if-none-match",
            ),
            (json!({"scheme": "basic", "username": ""}), "nonempty"),
            (json!({"scheme": "basic", "username": "a:b"}), "colon"),
            (json!({"scheme": "basic", "username": "a\nb"}), "control"),
            (json!({"scheme": "bearer", "secret": " "}), "auth.secret"),
        ] {
            let error = compile(config.clone(), &json!({}))
                .err()
                .expect("the configuration is invalid");
            assert!(error.contains(reason), "{config}: {error}");
        }
    }

    // -----------------------------------------------------------------------------
    // RFC 6750 Section 2.1
    // -----------------------------------------------------------------------------

    /// Bearer tokens follow `b64token` in [RFC 6750 Section 2.1].
    ///
    /// [RFC 6750 Section 2.1]: https://datatracker.ietf.org/doc/html/rfc6750#section-2.1
    #[test]
    fn bearer_tokens_follow_the_b64token_grammar() {
        for token in ["abc", "aZ09-._~+/", "dG9rZW4=", "dG9rZW4=="] {
            let request = resolved(bearer(), token)
                .attach("https://m.example")
                .expect("a conforming token is attachable");
            assert_eq!(
                request.headers.get("authorization").expect("attached"),
                &format!("Bearer {token}")
            );
        }
        for token in [
            "abc def",
            "abc=def",
            "=",
            "a:b",
            " abc",
            "abc ",
            "caf\u{e9}",
        ] {
            let result = resolved(bearer(), token).attach("https://m.example");
            assert_eq!(result.err(), Some(auth_failed()), "{token:?}");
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

    struct AliasedFactory;

    impl SecretProviderFactory for AliasedFactory {
        fn kind(&self) -> &str {
            "aliased"
        }

        fn build(&self, _: &SecretProviderConfig) -> Result<Arc<dyn SecretProvider>, SecretError> {
            Ok(Arc::new(Aliased))
        }
    }

    struct Aliased;

    #[async_trait::async_trait]
    impl SecretProvider for Aliased {
        async fn get_secret(&self, _: &str) -> Result<Zeroizing<String>, SecretError> {
            Ok(Zeroizing::new("alias".to_owned()))
        }

        fn tracks_rotation(&self) -> bool {
            false
        }
    }

    impl SharedSecretAuth {
        fn attach(&self, url: &str) -> Result<HttpRequest, CalloutFailure> {
            self.apply(HttpRequest::get(url), &self.snapshot()?)
        }
    }

    fn bearer() -> Value {
        json!({"scheme": "bearer"})
    }

    fn auth_config(config: Value) -> AuthConfig {
        parse(config).expect("auth config")
    }

    fn parse(mut config: Value) -> serde_json::Result<AuthConfig> {
        let object = config.as_object_mut().expect("auth object");
        object.insert("kind".to_owned(), json!("shared_secret"));
        object
            .entry("secret")
            .or_insert_with(|| json!("source-key"));
        serde_json::from_value(config)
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
        auth.resolve(
            &InitExtensions::new().with_secret("source-key", SecretRef::fixed(secret)),
            None,
        )
        .expect("the secret is granted");
        auth
    }
}
