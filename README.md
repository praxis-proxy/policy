# Praxis Policy Engine

<!-- markdownlint-disable MD013 -->

<i>Policy enforcement for agent traffic in [Praxis](https://github.com/praxis-proxy/praxis).</i>

[![CI](https://github.com/praxis-proxy/policy/actions/workflows/ci.yml/badge.svg)](https://github.com/praxis-proxy/policy/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![crates.io](https://img.shields.io/crates/v/praxis-policy.svg)](https://crates.io/crates/praxis-policy)
[![docs.rs](https://img.shields.io/docsrs/praxis-policy)](https://docs.rs/praxis-policy)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue.svg)](rust-toolchain.toml)
[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fpraxis-proxy%2Fpolicy.svg?type=shield)](https://app.fossa.com/projects/git%2Bgithub.com%2Fpraxis-proxy%2Fpolicy?ref=badge_shield)

A policy enforcement runtime covering both standard policy use cases as well as AI inference and agents. It decides who may call which tool, what data comes back, and where that data is allowed to go next.

![Agent traffic passes through PPE, which reads verified identity from an IdP and labels from a session store, applies policy, effects and plugins, then forwards or blocks the call to tools, agents, models and resources.](docs/images/ppe_overview.svg)

## What it does

PPE is a deterministic reference monitor between an agent and every capability it invokes: tools, prompts, resources, inference providers, and HTTP endpoints. It decides each call using security state the model cannot see or change: verified identity, delegation chains and the session's information-flow labels.

Every operation runs the same policy-defined sequence: resolve identity, validate arguments, evaluate policy, transform the result, run post-policy checks. Delegation, human approval, Session Taint and the decision log all happen inside that sequence rather than as separate systems.

A policy authenticates the caller, then applies rules per operation:

```yaml
global:
  authentication: [jwt-user]   # an identity/jwt plugin verifies every caller

routes:
  - tool: get_compensation
    authorization:
      pre_invocation:
        - "require(role.hr)"
        - "taint(secret, session)"
    result:
      ssn: "str | redact(!perm.view_ssn)"

  - tool: send_email
    authorization:
      pre_invocation:
        - "security.labels contains \"secret\": deny('secret data in session', 'tainted')"
```

`role.hr` and `perm.view_ssn` come from the verified token. Only HR can read compensation, the SSN is redacted unless the caller holds `view_ssn`, and once a session has read it, `send_email` is refused. See [Identity](docs/content/apl/identity.md) for declaring `jwt-user` and [How the Policy Engine works](docs/content/concepts/overview.md) for the full walk-through.

## What it supports

| Area | Supported |
|------|-----------|
| **Traffic** | MCP tools, prompts and resources; LLM inference (`llm:` routes); HTTP routes by path, method and header |
| **Identity** | JWT (JWKS, OIDC discovery, DPoP), API keys, HTTP Basic, Kubernetes TokenReview, OAuth introspection; per-request method choice; RFC 8693 `act` delegation chains |
| **Authorization** | APL predicates, Cedar, CEL, OPA/Rego, Kubernetes SubjectAccessReview; external facts from `metadata/http`; token revocation checks |
| **Delegation** | OAuth token exchange (RFC 8693), Vault-stored credentials, routed provider credentials bound after routing |
| **Approval** | Out-of-band human approval through OIDC CIBA |
| **Data control** | Argument validation, field redaction, header assertions, Session Taint across calls (in memory or Valkey) |
| **Rate limiting** | Request and token budgets with embedded Limitador, optionally shared through Redis (experimental) |
| **Audit** | A decision log for every call; signed, hash-chained OCSF records through the reference sink |
| **Operations** | Hot reload, Vault secret provider, outbound TLS profiles, callout metrics and tracing, a FIPS build profile |

[Builtins](docs/content/reference/builtins.md) lists every bundled extension, and a host can register its own plugins beside them.

## Demos

Runnable end-to-end [demos](https://github.com/praxis-proxy/demos) with Praxis:

| Demo | Shows |
|------|-------|
| [MCP access control](https://github.com/praxis-proxy/demos/tree/main/demos/policy-engine) | Identity-aware enforcement on MCP tools, prompts and resources with Cedar, CEL or OPA: delegation, human approval, redaction, PII blocking and Session Taint |
| [Model serving](https://github.com/praxis-proxy/demos/tree/main/demos/maas-e2e) | One policy for a model-as-a-service gateway on Kubernetes: four-way credential precedence (API keys, external OIDC, TokenReview) with no fallback, token rate limits from subscription tiers, and the entitled provider key bound after routing and rotated without a restart |
| [LLM provider credential injection](https://github.com/praxis-proxy/demos/tree/main/demos/policy-credential-injection) | Each caller's entitled LLM provider key bound to the request after routing, with every unclear case refused and no default-key fallback |
| [Signed audit trail](https://github.com/praxis-proxy/demos/tree/main/demos/policy-engine-audit) | Every decision as a signed, hash-chained OCSF record, receipted by an append-only ledger |
| [Decisions on external metadata](https://github.com/praxis-proxy/demos/tree/main/demos/policy-metadata) | Decisions on live facts fetched with `metadata/http`, with caching and fail-closed behavior |
| [Vault credential delegation](https://github.com/praxis-proxy/demos/tree/main/demos/ppe-vault-delegation) | Per-user GitHub credentials delegated from Vault |
| [Rate limiting](https://github.com/praxis-proxy/demos/tree/main/demos/ratelimit-agents-requests) | Per-agent request rate limiting with a `429` before the model runs |

## Using it

Add one dependency to get the engine and all stable bundled extensions:

```toml
praxis-policy = { version = "0.10.0", features = ["builtins"] }
```

Without `builtins`, you get the engine alone and no extensions compiled in. Name a subset instead, such as `features = ["jwt", "cedar"]`; add `http-hyper` for the bundled outbound HTTP transport. Rate limiting and token quotas are opt-in through the `experimental-*` features. See [Builtins](docs/content/reference/builtins.md) for the full list and the [Quick Start](docs/content/getting-started/quickstart.md) to wire up an engine.

For the FIPS profile, disable defaults and select `fips`, optionally with `api-key` and `jwt-openssl-fips`; the host should require `crypto_capability_report().fips_profile_is_safe()` before serving. `PolicyEngine::initialize()` checks that the shared SHA-256 backend works. This profile rejects keyed content provenance, which requires HMAC; unkeyed content provenance remains available through SHA-256. See [FIPS](docs/content/guides/fips.md).

The crates are versioned together and released together, so a single `0.10.0` requirement covers the set. Requires Rust 1.92 or newer.

## Documentation

Full [documentation](docs/content/index.md).

## Writing plugins

A host may replace any bundled plugin. Implement a Plugin Factory through `PluginFactory` against `praxis_policy_core::prelude`, then register it with `PolicyEngine::register_factory` under the `kind:` your policy names. An unrecognized `kind` causes policy loading to fail, so missing registrations are detected at startup.

`reference/plugins/` holds three worked examples: a PII scanner, an audit logger, and an OCSF audit sink that emits each decision as a signed, hash-chained OCSF event. These are not published, but are linted and tested here, and the [policy-engine demo](https://github.com/praxis-proxy/demos/tree/main/demos/policy-engine) registers the first two as host plugins. [Crates](docs/content/reference/crates.md) describes how the workspace is split.

## Building

The toolchain is pinned and is also the MSRV, so `cargo build` picks the right one. `make help` lists the available targets.

## Status

The public API will move between minor versions while the shape settles; a breaking change gets a minor bump and is documented in the CHANGELOG.

## Community

- [GOVERNANCE.md](GOVERNANCE.md): how the community works
- [Discussion forums] and the [#praxis] channel on [CNCF Slack]: questions and ideas
- [SUPPORT.md]: where to ask questions, propose enhancements,
  and report bugs or security vulnerabilities
- [CNCF Praxis Calendar]: community calls and meetups

[Discussion forums]:https://github.com/praxis-proxy/praxis/discussions
[#praxis]:https://cloud-native.slack.com/archives/C0BK0RSP5RC
[CNCF Slack]:https://slack.cncf.io
[SUPPORT.md]:https://github.com/praxis-proxy/praxis/blob/main/SUPPORT.md
[CNCF Praxis Calendar]:https://app.lfx.dev/projects/praxis/calendar

## License

[Apache-2.0](LICENSE)

[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fpraxis-proxy%2Fpolicy.svg?type=large)](https://app.fossa.com/projects/git%2Bgithub.com%2Fpraxis-proxy%2Fpolicy?ref=badge_large)
