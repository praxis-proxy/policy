// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::collections::BTreeSet;

use praxis_policy_core::plugin::PluginConfig;
use serde::{Deserialize, Serialize};

use crate::plugins::metadata_common::auth::{AuthConfig, SharedSecretAuth};
use crate::plugins::metadata_common::request::{CompiledRequest, RequestConfig};
use crate::plugins::metadata_common::response::{ResponseConfig, ResponseParser};

fn default_true() -> bool {
    true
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
}

pub(super) struct CompiledConfig {
    pub(super) auth: Option<SharedSecretAuth>,
    pub(super) require_authenticated: bool,
    pub(super) request: CompiledRequest,
    pub(super) response: ResponseParser,
}

impl CompiledConfig {
    pub(super) fn compile(plugin: &PluginConfig) -> Result<Self, String> {
        let raw = plugin
            .config
            .clone()
            .ok_or_else(|| "a `config:` block is required".to_owned())?;
        let config: MetadataHttpConfig = serde_json::from_value(raw)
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
        let auth = config
            .auth
            .as_ref()
            .map(|auth| SharedSecretAuth::compile(auth, &config.request, &plugin.capabilities))
            .transpose()?;
        Ok(Self {
            auth,
            require_authenticated: config.require_authenticated,
            request,
            response,
        })
    }
}
