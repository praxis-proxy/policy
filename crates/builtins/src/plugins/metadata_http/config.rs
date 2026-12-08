// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::BTreeSet;
use std::sync::Arc;

use praxis_policy_core::plugin::PluginConfig;
use serde::{Deserialize, Serialize};

use crate::plugins::metadata_common::auth::{
    AuthConfig, OAuth2ClientCredentialsConfig, SharedSecretAuth,
};
use crate::plugins::metadata_common::cache::MetadataCache;
use crate::plugins::metadata_common::cache::config::CacheConfig;
use crate::plugins::metadata_common::request::{CompiledRequest, RequestConfig};
use crate::plugins::metadata_common::response::{ResponseConfig, ResponseParser};

fn default_true() -> bool {
    true
}

const fn default_max_concurrency() -> usize {
    16
}

const fn default_breaker_minimum_calls() -> usize {
    20
}

const fn default_breaker_failure_percentage() -> u8 {
    50
}

const fn default_breaker_window_seconds() -> u64 {
    30
}

const fn default_breaker_cooldown_seconds() -> u64 {
    15
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MetadataHttpConfig {
    #[serde(default = "default_true")]
    require_authenticated: bool,
    request: RequestConfig,
    #[serde(default)]
    response: ResponseConfig,
    #[serde(default)]
    allow_credential_interpolation: bool,
    #[serde(default)]
    credential_fields: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth: Option<AuthConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cache: Option<CacheConfig>,
    #[serde(default = "default_max_concurrency")]
    max_concurrency: usize,
    #[serde(
        default = "default_breaker_minimum_calls",
        alias = "breaker_failure_threshold"
    )]
    breaker_minimum_calls: usize,
    #[serde(default = "default_breaker_failure_percentage")]
    breaker_failure_percentage: u8,
    #[serde(default = "default_breaker_window_seconds")]
    breaker_window_seconds: u64,
    #[serde(default = "default_breaker_cooldown_seconds")]
    breaker_cooldown_seconds: u64,
}

pub(super) struct CompiledConfig {
    pub(super) auth_config: Option<AuthConfig>,
    pub(super) auth: Option<SharedSecretAuth>,
    pub(super) cache: Option<Arc<MetadataCache>>,
    pub(super) require_authenticated: bool,
    pub(super) request: CompiledRequest,
    pub(super) response: ResponseParser,
    pub(super) max_concurrency: usize,
    pub(super) breaker_minimum_calls: usize,
    pub(super) breaker_failure_percentage: u8,
    pub(super) breaker_window: std::time::Duration,
    pub(super) breaker_cooldown: std::time::Duration,
}

impl CompiledConfig {
    pub(super) fn compile(plugin: &PluginConfig) -> Result<Self, String> {
        let raw = plugin
            .config
            .as_ref()
            .ok_or_else(|| "a `config:` block is required".to_owned())?;
        let config = MetadataHttpConfig::deserialize(raw)
            .map_err(|error| format!("invalid metadata/http config: {error}"))?;
        if config.require_authenticated
            && !plugin.capabilities.iter().any(|capability| {
                praxis_policy_apl_cmf::capability_namespaces(capability).contains(&"authenticated")
            })
        {
            return Err(
                "`require_authenticated: true` requires a capability that exposes the subject baseline, such as `read_subject`"
                    .to_owned(),
            );
        }
        let request = CompiledRequest::compile(
            &config.request,
            &plugin.capabilities,
            config.allow_credential_interpolation,
            &config.credential_fields,
        )?;
        let response = ResponseParser::compile(&config.response)?;
        validate_resilience(&config)?;
        if let Some(AuthConfig::OAuth2ClientCredentials(oauth)) = &config.auth {
            validate_oauth(
                oauth,
                &config.request,
                request.scheme(),
                &plugin.capabilities,
            )?;
        }
        let auth = config
            .auth
            .as_ref()
            .filter(|auth| matches!(auth, AuthConfig::SharedSecret(_)))
            .map(|auth| SharedSecretAuth::compile(auth, &config.request, &plugin.capabilities))
            .transpose()?;
        let cache = config
            .cache
            .as_ref()
            .map(|cache| {
                let secret = match (&auth, &config.auth) {
                    (Some(auth), _) => Some(auth.secret_name()),
                    (_, Some(AuthConfig::OAuth2ClientCredentials(oauth))) => {
                        Some(oauth.client_secret.as_str())
                    },
                    _ => None,
                };
                MetadataCache::compile(cache, &request, secret, plugin).map(Arc::new)
            })
            .transpose()?;
        Ok(Self {
            auth_config: config.auth,
            auth,
            cache,
            require_authenticated: config.require_authenticated,
            request,
            response,
            max_concurrency: config.max_concurrency,
            breaker_minimum_calls: config.breaker_minimum_calls,
            breaker_failure_percentage: config.breaker_failure_percentage,
            breaker_window: std::time::Duration::from_secs(config.breaker_window_seconds),
            breaker_cooldown: std::time::Duration::from_secs(config.breaker_cooldown_seconds),
        })
    }
}

fn validate_resilience(config: &MetadataHttpConfig) -> Result<(), String> {
    if !(1..=tokio::sync::Semaphore::MAX_PERMITS).contains(&config.max_concurrency) {
        return Err(format!(
            "`max_concurrency` must be between 1 and {}",
            tokio::sync::Semaphore::MAX_PERMITS
        ));
    }
    if config.breaker_minimum_calls == 0
        || !(1..=100).contains(&config.breaker_failure_percentage)
        || config.breaker_window_seconds == 0
        || config.breaker_cooldown_seconds == 0
    {
        return Err(
            "breaker minimum calls, window, and cooldown must be positive and failure percentage must be 1..=100"
                .to_owned(),
        );
    }
    Ok(())
}

fn validate_oauth(
    oauth: &OAuth2ClientCredentialsConfig,
    request: &RequestConfig,
    request_scheme: &str,
    capabilities: &std::collections::HashSet<String>,
) -> Result<(), String> {
    if request_scheme != "https" {
        return Err("OAuth2 requires an HTTPS `request.url`".to_owned());
    }
    let endpoint = url::Url::parse(&oauth.token_endpoint)
        .map_err(|_error| "`auth.token_endpoint` must be an absolute HTTPS URL".to_owned())?;
    if endpoint.scheme() != "https" || endpoint.host_str().is_none() {
        return Err("`auth.token_endpoint` must be an absolute HTTPS URL".to_owned());
    }
    if oauth.client_id.trim().is_empty() || oauth.client_secret.trim().is_empty() {
        return Err("OAuth client id and secret must be nonempty".to_owned());
    }
    if oauth.token_ttl_seconds == 0 {
        return Err("`auth.token_ttl_seconds` must be greater than zero".to_owned());
    }
    if request
        .headers
        .keys()
        .any(|name| name.eq_ignore_ascii_case("authorization"))
    {
        return Err("OAuth2 authorization collides with `request.headers`".to_owned());
    }
    let capability = praxis_policy_core::host::secret_capability(&oauth.client_secret);
    if !capabilities.contains(&capability) {
        return Err(format!(
            "`auth.client_secret` reads `{}`, which requires capability `{capability}`",
            oauth.client_secret
        ));
    }
    Ok(())
}
