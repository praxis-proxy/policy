// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Parses and validates the `global.session_store` block for the
// Valkey backend. Deliberately minimal: a single endpoint, TLS,
// auth, key prefix, optional sliding TTL, and fail-closed timeout/retry
// knobs with committed safe defaults. Sentinel/Cluster fields are NOT
// present — they are out of scope and would be dead config surface.

use std::path::PathBuf;

use serde::Deserialize;

use crate::session::valkey::error::BuildError;

/// Default key prefix/namespace for the label keyspace. The `v1` segment
/// lets a future value-schema change bump the namespace cleanly.
fn default_key_prefix() -> String {
    "taint:v1".to_owned()
}

// Committed fail-closed defaults (see plan Key Technical Decisions). They
// ship in code so behavior and tests are deterministic; operators tune
// from this baseline.
fn default_connect_timeout_ms() -> u64 {
    250
}
fn default_command_timeout_ms() -> u64 {
    500
}

/// Parsed `global.session_store` config for `kind: valkey`.
///
/// Unknown keys (including `kind`, consumed by the factory dispatch) are
/// ignored so the same block can carry the discriminator.
#[derive(Clone, Deserialize)]
pub struct ValkeyConfig {
    /// Endpoint: a `redis://` / `rediss://` URL or a bare `host:port`.
    pub endpoint: String,

    /// Whether to use TLS. Implied `true` for a `rediss://` endpoint.
    /// Required for any non-localhost endpoint (validated).
    #[serde(default)]
    pub tls: bool,

    /// Optional ACL username (Valkey 6+ ACLs). Paired with `password`.
    #[serde(default)]
    pub username: Option<String>,

    /// Optional auth password / ACL secret: inline, `{ env: NAME }`, or
    /// `{ file: PATH }`.
    #[serde(default)]
    pub password: Option<PasswordSource>,

    /// Key prefix/namespace for label keys.
    #[serde(default = "default_key_prefix")]
    pub key_prefix: String,

    /// Sliding TTL in seconds, refreshed on load and append. `None`
    /// (default) means no expiry.
    #[serde(default)]
    pub ttl_seconds: Option<u64>,

    /// Declared maximum session-identity lifetime, used only to emit the
    /// TTL-soundness warning when `ttl_seconds` is shorter.
    #[serde(default)]
    pub max_session_lifetime_seconds: Option<u64>,

    /// Connection acquisition timeout (ms).
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,

    /// Per-command response timeout (ms) — the fail-closed hot-path knob.
    #[serde(default = "default_command_timeout_ms")]
    pub command_timeout_ms: u64,
    #[serde(skip)]
    prepared_url: String,
    // NOTE: bounded retry + circuit-breaker are deliberately NOT implemented
    // in v0 (deferred follow-up). The store fails closed on the first
    // backend error, which is safe — it just fails faster. A `max_retries`
    // knob is intentionally absent rather than present-but-dead, so config
    // never advertises behavior the code doesn't have.
}

/// Password supplied inline, through an environment variable, or from a file.
/// YAML accepts a string, `{ env: NAME }`, or `{ file: PATH }`.
#[derive(Clone)]
#[non_exhaustive]
pub enum PasswordSource {
    /// A password in the config. Use only for local development.
    Inline(String),
    /// Read from an environment variable.
    Env(EnvPassword),
    /// Read from a file, trimming surrounding whitespace.
    File(FilePassword),
}

impl<'de> Deserialize<'de> for PasswordSource {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // An untagged enum's own error names no shape, so say which are valid.
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Shape {
            Inline(String),
            Env(EnvPassword),
            File(FilePassword),
        }
        match Shape::deserialize(deserializer) {
            Ok(Shape::Inline(s)) => Ok(Self::Inline(s)),
            Ok(Shape::Env(e)) => Ok(Self::Env(e)),
            Ok(Shape::File(f)) => Ok(Self::File(f)),
            Err(_) => Err(serde::de::Error::custom(
                "`password` must be a string, `{ env: NAME }`, or `{ file: PATH }`",
            )),
        }
    }
}

impl std::fmt::Debug for PasswordSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inline(_) => f.write_str("Inline([REDACTED])"),
            Self::Env(source) => f.debug_tuple("Env").field(source).finish(),
            Self::File(source) => f.debug_tuple("File").field(source).finish(),
        }
    }
}

impl std::fmt::Debug for ValkeyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValkeyConfig")
            .field("endpoint", &redact_endpoint(&self.endpoint))
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &self.password)
            .field("key_prefix", &self.key_prefix)
            .field("ttl_seconds", &self.ttl_seconds)
            .field(
                "max_session_lifetime_seconds",
                &self.max_session_lifetime_seconds,
            )
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("command_timeout_ms", &self.command_timeout_ms)
            .finish()
    }
}

/// Environment variable holding a Valkey password.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvPassword {
    /// The variable name.
    pub env: String,
}

/// File holding a Valkey password.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilePassword {
    /// The file path.
    pub file: PathBuf,
}

impl PasswordSource {
    /// Resolve to the password. Errors name the source, never the secret.
    fn resolve(&self) -> Result<String, BuildError> {
        match self {
            Self::Inline(secret) => Ok(secret.clone()),
            Self::Env(EnvPassword { env }) => std::env::var(env).map_err(|error| {
                BuildError::Config(crate::env_secret::error("password", env, error))
            }),
            Self::File(FilePassword { file }) => std::fs::read_to_string(file)
                .map(|s| s.trim().to_owned())
                .map_err(|e| {
                    BuildError::Config(format!("password file '{}': {e}", file.display()))
                }),
        }
    }
}

impl ValkeyConfig {
    /// Parse from the YAML config block, then validate.
    /// # Errors
    ///
    /// Returns `BuildError` when the block does not deserialize, the password
    /// source cannot be read, or validation rejects it: a non-localhost
    /// endpoint without TLS, contradictory credentials, or a TTL too large to
    /// express as an expiry.
    pub fn from_value(value: &serde_yaml::Value) -> Result<Self, BuildError> {
        let mut cfg: ValkeyConfig =
            serde_yaml::from_value(value.clone()).map_err(|e| BuildError::Config(e.to_string()))?;
        cfg.prepared_url = cfg.validate()?;
        Ok(cfg)
    }

    /// Enforce the non-negotiable invariants. TLS is mandatory off
    /// localhost; a `tls: true` + plaintext `redis://` scheme is a
    /// contradiction (would connect in cleartext); the connection URL
    /// must build; the TTL-soundness warning is emitted here.
    ///
    /// All error text routes the endpoint through [`redact_endpoint`] so
    /// embedded credentials never leak into errors or logs.
    fn validate(&self) -> Result<String, BuildError> {
        // A fully-formed plaintext `redis://` endpoint with `tls: true`
        // is contradictory: tls_enabled() would say "secure" while the
        // explicit scheme forces cleartext. Reject rather than silently
        // connecting in the clear.
        if self.tls && self.endpoint.starts_with("redis://") {
            return Err(BuildError::Config(format!(
                "`tls: true` conflicts with the plaintext `redis://` scheme in endpoint '{}'; \
                 use a `rediss://` URL or a bare host:port",
                redact_endpoint(&self.endpoint)
            )));
        }

        if !self.tls_enabled() && !endpoint_is_localhost(&self.endpoint) {
            return Err(BuildError::TlsRequired(redact_endpoint(&self.endpoint)));
        }

        // Credential-consistency checks, rejected loud at config-load rather
        // than silently mis-connecting on first request.
        //
        // 1. A full `redis://`/`rediss://` endpoint carries its own
        //    credentials; the separate `username`/`password` fields are
        //    ignored for URL endpoints (connection_url returns early). Setting
        //    both is ambiguous — force credentials into one place.
        let endpoint_is_url =
            self.endpoint.starts_with("redis://") || self.endpoint.starts_with("rediss://");
        if endpoint_is_url && (self.username.is_some() || self.password.is_some()) {
            return Err(BuildError::Config(format!(
                "endpoint '{}' is a full URL; put credentials in the URL userinfo \
                 (rediss://user:pass@host) or use a bare host:port — the separate \
                 `username`/`password` fields are ignored for URL endpoints",
                redact_endpoint(&self.endpoint)
            )));
        }

        // 2. A `username` with no `password` would silently connect as the
        //    default user with the username dropped. Reject the ambiguity.
        if self.username.is_some() && self.password.is_none() {
            return Err(BuildError::Config(
                "`username` is set without a `password`; supply a `password` for the ACL \
                 user, or remove `username` to connect as the default user"
                    .to_owned(),
            ));
        }

        // Build the URL now so a malformed endpoint / unencodable
        // credential fails at config-load, not on first request.
        let url = self.connection_url()?;

        // A TTL that does not fit in an i64 is rejected here rather than
        // clamped silently, because the wrapped value is not merely wrong: it
        // is negative, and `EXPIRE` with a non-positive TTL deletes the key at
        // once. This store carries session taint, so the visible effect of an
        // absurd TTL would be taint quietly failing to persist between
        // requests, which is a downgrade rather than an outage.
        // `EXPIRE` with a TTL of 0 deletes the key at once, so no label would
        // outlive the request that set it.
        if self.ttl_seconds == Some(0) {
            return Err(BuildError::Config(
                "ttl_seconds must be an integer of at least 1".to_owned(),
            ));
        }

        if let Some(ttl) = self.ttl_seconds
            && i64::try_from(ttl).is_err()
        {
            return Err(BuildError::Config(format!(
                "`ttl_seconds` of {ttl} exceeds the maximum valkey accepts ({}); a TTL that \
                     large cannot be expressed as an expiry and would delete the session key \
                     immediately",
                i64::MAX
            )));
        }

        if let (Some(ttl), Some(life)) = (self.ttl_seconds, self.max_session_lifetime_seconds)
            && ttl < life
        {
            tracing::warn!(
                alarm = "session_store_ttl_unsound",
                ttl_seconds = ttl,
                max_session_lifetime_seconds = life,
                "valkey session_store TTL is shorter than the declared max session lifetime; \
                     accumulated taint can silently expire (downgrade-by-waiting)"
            );
        }
        Ok(url)
    }

    pub(crate) fn prepared_url(&self) -> &str {
        &self.prepared_url
    }

    /// TLS is on when explicitly set or implied by a `rediss://` scheme.
    pub fn tls_enabled(&self) -> bool {
        self.tls || self.endpoint.starts_with("rediss://")
    }

    /// Build the `redis`/`rediss` connection URL deadpool consumes.
    ///
    /// Credentials are percent-encoded via the `url` crate (never naive
    /// string interpolation), and the wire scheme always reflects
    /// [`Self::tls_enabled`] so it cannot disagree with the validated TLS
    /// intent. A fully-formed endpoint URL is parsed (and trusted for its
    /// own embedded credentials); a bare `host:port` is assembled with
    /// the configured scheme and any separate `username`/`password`.
    /// # Errors
    ///
    /// Returns `BuildError::Config` when the endpoint is not a valid URL or
    /// cannot carry the configured credentials. The endpoint is redacted in the
    /// message, so a password in the URL is never disclosed.
    pub fn connection_url(&self) -> Result<String, BuildError> {
        if self.endpoint.starts_with("redis://") || self.endpoint.starts_with("rediss://") {
            // Validate it parses; trust the operator's embedded scheme +
            // credentials. (validate() has already rejected the
            // tls:true + redis:// contradiction.)
            let url = url::Url::parse(&self.endpoint).map_err(|e| {
                BuildError::Config(format!(
                    "invalid endpoint URL '{}': {e}",
                    redact_endpoint(&self.endpoint)
                ))
            })?;
            return Ok(url.to_string());
        }

        let scheme = if self.tls_enabled() {
            "rediss"
        } else {
            "redis"
        };
        let mut url = url::Url::parse(&format!("{scheme}://{}", self.endpoint)).map_err(|e| {
            BuildError::Config(format!(
                "invalid endpoint '{}': {e}",
                redact_endpoint(&self.endpoint)
            ))
        })?;
        // Apply credentials when either is present. `validate()` guarantees a
        // `username` is always paired with a `password`; a lone `password`
        // (default-user AUTH) stays valid and sets an empty username.
        let password = self
            .password
            .as_ref()
            .map(PasswordSource::resolve)
            .transpose()?;
        if self.username.is_some() || password.is_some() {
            // set_username/set_password percent-encode and reject hosts
            // that cannot carry userinfo (e.g. cannot-be-a-base URLs).
            url.set_username(self.username.as_deref().unwrap_or(""))
                .map_err(|()| BuildError::Config("endpoint cannot carry credentials".to_owned()))?;
            // `set_password` shares `set_username`'s precondition (a URL with a
            // non-empty host), which the call above has already proved. The
            // error arm is an unreachable guard, not a live path.
            if let Some(password) = &password {
                url.set_password(Some(password)).map_err(|()| {
                    BuildError::Config("endpoint cannot carry credentials".to_owned())
                })?;
            }
        }
        Ok(url.to_string())
    }
}

/// Strip any `userinfo` (`user:pass@`) from an endpoint before it appears
/// in an error message or log line, so credentials are never disclosed.
fn redact_endpoint(endpoint: &str) -> String {
    let endpoint = endpoint.split(['?', '#']).next().unwrap_or(endpoint);
    if let Some((scheme, after)) = endpoint.split_once("://") {
        if let Some((_userinfo, host)) = after.rsplit_once('@') {
            return format!("{scheme}://***@{host}");
        }
        return endpoint.to_owned();
    }
    // Bare host:port may still carry userinfo if misconfigured.
    if let Some((_userinfo, host)) = endpoint.rsplit_once('@') {
        return format!("***@{host}");
    }
    endpoint.to_owned()
}

/// Best-effort localhost check for the TLS-required rule. Strips scheme,
/// credentials, and port, then matches the common loopback hosts.
fn endpoint_is_localhost(endpoint: &str) -> bool {
    let no_scheme = endpoint
        .strip_prefix("rediss://")
        .or_else(|| endpoint.strip_prefix("redis://"))
        .unwrap_or(endpoint);
    // Drop any credentials before the host.
    let host_port = no_scheme.rsplit('@').next().unwrap_or(no_scheme);
    // Bracketed IPv6 loopback, e.g. [::1]:6379.
    if host_port.starts_with("[::1]") {
        return true;
    }
    let host = host_port.split(':').next().unwrap_or(host_port);
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Result<ValkeyConfig, BuildError> {
        let v: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        ValkeyConfig::from_value(&v)
    }

    #[test]
    fn localhost_without_tls_is_allowed() {
        let cfg = parse("kind: valkey\nendpoint: localhost:6379\n").unwrap();
        assert_eq!(cfg.key_prefix, "taint:v1");
        assert_eq!(cfg.connect_timeout_ms, 250);
        assert_eq!(cfg.command_timeout_ms, 500);
        assert!(
            cfg.connection_url()
                .unwrap()
                .starts_with("redis://localhost:6379")
        );
    }

    /// A `ttl_seconds` past `i64::MAX` used to reach `EXPIRE` as a wrapped
    /// negative number, and valkey deletes a key whose TTL is not positive. The
    /// visible effect would be session taint silently failing to persist between
    /// requests: a downgrade, not an outage, and invisible in the logs.
    #[test]
    fn ttl_seconds_beyond_i64_is_rejected() {
        let err =
            parse("kind: valkey\nendpoint: localhost:6379\nttl_seconds: 18446744073709551615\n")
                .unwrap_err();
        let msg = format!("{err:?}");
        assert!(
            msg.contains("ttl_seconds"),
            "error should name the offending field: {msg}"
        );
    }

    #[test]
    fn a_zero_ttl_seconds_is_rejected() {
        let err = parse("kind: valkey\nendpoint: localhost:6379\nttl_seconds: 0\n").unwrap_err();
        let msg = format!("{err:?}");
        assert!(
            msg.contains("ttl_seconds must be an integer of at least 1"),
            "a zero TTL would delete the session key on every append: {msg}"
        );
        let cfg = parse("kind: valkey\nendpoint: localhost:6379\nttl_seconds: 1\n").unwrap();
        assert_eq!(cfg.ttl_seconds, Some(1));
    }

    #[test]
    fn ttl_seconds_at_the_i64_boundary_is_accepted() {
        let yaml = format!(
            "kind: valkey\nendpoint: localhost:6379\nttl_seconds: {}\n",
            i64::MAX
        );
        let cfg = parse(&yaml).expect("a TTL that fits in i64 must be accepted");
        assert_eq!(cfg.ttl_seconds, Some(i64::MAX as u64));
    }

    #[test]
    fn non_localhost_without_tls_is_rejected() {
        let err = parse("kind: valkey\nendpoint: valkey.prod.internal:6379\n").unwrap_err();
        assert!(matches!(err, BuildError::TlsRequired(_)), "got {err:?}");
    }

    #[test]
    fn non_localhost_with_tls_uses_rediss_scheme() {
        let cfg = parse("kind: valkey\nendpoint: valkey.prod.internal:6379\ntls: true\n").unwrap();
        assert!(cfg.tls_enabled());
        assert!(
            cfg.connection_url()
                .unwrap()
                .starts_with("rediss://valkey.prod.internal:6379")
        );
    }

    #[test]
    fn rediss_scheme_implies_tls() {
        let cfg = parse("kind: valkey\nendpoint: rediss://valkey.prod.internal:6379\n").unwrap();
        assert!(cfg.tls_enabled());
        assert!(cfg.connection_url().unwrap().starts_with("rediss://"));
    }

    /// Regression for the TLS-bypass finding: `tls: true` with an explicit
    /// plaintext `redis://` scheme must be rejected, not silently connect
    /// in the clear.
    #[test]
    fn tls_true_with_plaintext_scheme_is_rejected() {
        let err = parse("kind: valkey\nendpoint: redis://valkey.prod.internal:6379\ntls: true\n")
            .unwrap_err();
        assert!(matches!(err, BuildError::Config(_)), "got {err:?}");
    }

    #[test]
    fn credentials_are_percent_encoded_in_url() {
        // A password with URL-significant characters must be encoded, not
        // interpolated raw (which would corrupt the URL).
        let cfg = parse(
            "kind: valkey\nendpoint: valkey.prod.internal:6379\ntls: true\nusername: gw\npassword: \"p@ss:w/rd\"\n",
        )
        .unwrap();
        let url = cfg.connection_url().unwrap();
        assert!(url.starts_with("rediss://gw:"), "url: {url}");
        assert!(url.contains("@valkey.prod.internal:6379"), "url: {url}");
        // The raw special chars must NOT appear unencoded in the userinfo.
        assert!(
            url.contains("p%40ss"),
            "password '@' must be encoded: {url}"
        );
    }

    /// Nit 1: a `username` with no `password` is ambiguous (would silently
    /// connect as the default user). Reject it at config-load.
    #[test]
    fn username_without_password_is_rejected() {
        let err = parse(
            "kind: valkey\nendpoint: valkey.prod.internal:6379\ntls: true\nusername: gateway\n",
        )
        .unwrap_err();
        assert!(matches!(err, BuildError::Config(_)), "got {err:?}");
    }

    /// Nit 2: a full URL endpoint carries its own credentials; separate
    /// `username`/`password` fields are ignored, so supplying both is rejected.
    #[test]
    fn url_endpoint_with_separate_credentials_is_rejected() {
        let err = parse(
            "kind: valkey\nendpoint: rediss://valkey.prod.internal:6379\nusername: gw\npassword: s3cret\n",
        )
        .unwrap_err();
        assert!(matches!(err, BuildError::Config(_)), "got {err:?}");
    }

    /// A lone `password` (no username) is the default-user AUTH case and stays
    /// valid, producing `redis://:pass@host` (empty username).
    #[test]
    fn password_without_username_uses_default_user() {
        let cfg = parse("kind: valkey\nendpoint: localhost:6379\npassword: s3cret\n").unwrap();
        let url = cfg.connection_url().unwrap();
        assert!(
            url.starts_with("redis://:s3cret@localhost:6379"),
            "url: {url}"
        );
    }

    #[test]
    fn missing_endpoint_is_config_error() {
        let err = parse("kind: valkey\n").unwrap_err();
        assert!(matches!(err, BuildError::Config(_)), "got {err:?}");
    }

    #[test]
    fn ipv6_loopback_without_tls_is_allowed() {
        let cfg = parse("kind: valkey\nendpoint: \"[::1]:6379\"\n").unwrap();
        assert!(!cfg.tls_enabled());
    }

    #[test]
    fn redact_endpoint_strips_userinfo() {
        assert_eq!(
            redact_endpoint("rediss://user:secret@host:6379"),
            "rediss://***@host:6379"
        );
        assert_eq!(redact_endpoint("host:6379"), "host:6379");
        assert_eq!(
            redact_endpoint("redis://host:6379?password=query-secret#fragment-secret"),
            "redis://host:6379"
        );
    }

    /// A misconfigured bare endpoint can still carry userinfo, and that
    /// spelling reaches the same error messages as the URL form.
    #[test]
    fn redact_endpoint_strips_userinfo_from_a_bare_endpoint() {
        assert_eq!(redact_endpoint("user:secret@host:6379"), "***@host:6379");
    }

    /// Credentials must never leak into the TLS-required error.
    #[test]
    fn tls_required_error_redacts_credentials() {
        // rediss-less, non-localhost, with embedded creds, tls off → error.
        let err =
            parse("kind: valkey\nendpoint: redis://user:topsecret@prod.host:6379\n").unwrap_err();
        let msg = format!("{err}");
        assert!(
            !msg.contains("topsecret"),
            "error leaked credentials: {msg}"
        );
    }

    /// A TTL shorter than the declared session lifetime is sound config but
    /// unsound behavior: taint expires while the session lives on, so the
    /// store warns instead of failing. Keep the warning reachable.
    #[test]
    fn a_ttl_shorter_than_the_session_lifetime_is_accepted_with_a_warning() {
        let cfg = parse(
            "kind: valkey\nendpoint: localhost:6379\nttl_seconds: 60\n\
             max_session_lifetime_seconds: 3600\n",
        )
        .expect("a short TTL warns, it does not reject");
        assert_eq!(cfg.ttl_seconds, Some(60));
        assert_eq!(cfg.max_session_lifetime_seconds, Some(3600));
    }

    /// An unparseable `rediss://` endpoint fails at load, and the message
    /// carries the redacted endpoint rather than the raw one.
    #[test]
    fn an_unparseable_url_endpoint_is_rejected() {
        let err = parse("kind: valkey\nendpoint: \"rediss://user:topsecret@[::1\"\n").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("invalid endpoint"), "got {msg}");
        assert!(
            !msg.contains("topsecret"),
            "error leaked credentials: {msg}"
        );
    }

    /// Same for a bare `host:port` that cannot be assembled into a URL. The
    /// scheme comes from the TLS intent, so this path needs `tls: true`.
    #[test]
    fn an_unparseable_bare_endpoint_is_rejected() {
        let err = parse("kind: valkey\nendpoint: \"[::1\"\ntls: true\n").unwrap_err();
        assert!(format!("{err}").contains("invalid endpoint"), "got {err:?}");
    }

    #[test]
    fn password_from_env_resolves_into_the_url() {
        let cfg =
            parse("kind: valkey\nendpoint: localhost:6379\npassword: { env: CARGO_PKG_NAME }\n")
                .unwrap();
        let url = url::Url::parse(&cfg.connection_url().unwrap()).unwrap();
        assert_eq!(
            url.password(),
            Some(env!("CARGO_PKG_NAME")),
            "the env var's value is the password"
        );
    }

    #[test]
    fn password_from_file_is_trimmed() {
        let path = std::env::temp_dir().join(format!("ppe-valkey-pw-{}", std::process::id()));
        std::fs::write(&path, "from-file\n").unwrap();
        let yaml = format!(
            "kind: valkey\nendpoint: localhost:6379\npassword: {{ file: \"{}\" }}\n",
            path.display()
        );
        let url = parse(&yaml).unwrap().connection_url().unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(
            url.starts_with("redis://:from-file@localhost:6379"),
            "file contents, trimmed, are the password"
        );
    }

    #[test]
    fn unset_password_env_var_fails_at_load_naming_the_var() {
        let err = parse(
            "kind: valkey\nendpoint: localhost:6379\n\
             password: { env: _PPE_VALKEY_PW_DEFINITELY_UNSET_ }\n",
        )
        .unwrap_err();
        assert!(
            format!("{err}").contains("_PPE_VALKEY_PW_DEFINITELY_UNSET_"),
            "got {err}"
        );
        assert!(format!("{err}").contains("not set"), "got {err}");
    }

    #[test]
    fn invalid_unicode_password_env_error_omits_the_value() {
        let error = crate::env_secret::error(
            "password",
            "PPE_SECRET",
            std::env::VarError::NotUnicode(std::ffi::OsString::from("sensitive-value")),
        );
        let message = error;
        assert!(message.contains("PPE_SECRET"), "got {message}");
        assert!(message.contains("not valid Unicode"), "got {message}");
        assert!(!message.contains("sensitive-value"), "got {message}");
    }

    #[test]
    fn prepared_pool_uses_the_password_read_at_config_load() {
        let path = std::env::temp_dir().join(format!("ppe-valkey-pw-{}", uuid::Uuid::new_v4()));
        std::fs::write(&path, "first-secret").unwrap();
        let config = parse(&format!(
            "endpoint: localhost:6379\npassword: {{ file: {} }}\n",
            path.display()
        ))
        .unwrap();
        std::fs::remove_file(&path).unwrap();
        crate::session::valkey::connection::Valkey::new(&config, "test:".into())
            .expect("pool construction uses the prepared URL without reading the removed file");
        assert!(!format!("{config:?}").contains("first-secret"));
        assert!(
            !format!("{:?}", PasswordSource::Inline("inline-secret".into()))
                .contains("inline-secret")
        );
    }

    #[test]
    fn unreadable_password_file_fails_at_load_naming_the_path() {
        let err = parse(
            "kind: valkey\nendpoint: localhost:6379\npassword: { file: /nonexistent/ppe-pw }\n",
        )
        .unwrap_err();
        assert!(
            format!("{err}").contains("/nonexistent/ppe-pw"),
            "got {err}"
        );
    }

    #[test]
    fn a_malformed_password_names_the_accepted_shapes() {
        for bad in ["{ env: HOME, file: /x }", "{ vault: x }", "[a, b]"] {
            let err = parse(&format!(
                "kind: valkey\nendpoint: localhost:6379\npassword: {bad}\n"
            ))
            .unwrap_err();
            assert!(format!("{err}").contains("`{ env: NAME }`"), "{bad}: {err}");
        }
    }

    /// An endpoint with no host cannot carry userinfo. `url` refuses the
    /// credentials rather than dropping them, so the store never connects
    /// unauthenticated where a password was configured.
    #[test]
    fn an_endpoint_without_a_host_cannot_carry_credentials() {
        let err = parse("kind: valkey\nendpoint: \"\"\ntls: true\npassword: s3cret\n").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("cannot carry credentials"), "got {msg}");
        assert!(!msg.contains("s3cret"), "error leaked credentials: {msg}");
    }
}
