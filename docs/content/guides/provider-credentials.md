# Provider credentials

Give each request the credential of the provider its router chose, without the
caller, the router or a plugin ever seeing the key.

A router such as `intelligent_route` picks one of several providers and names
the credential that provider needs, as a Kubernetes Secret reference. PPE maps
that reference to a [declared secret](../reference/configuration.md#the-secrets-block),
checks that this route and this caller may use it, and hands the host one
header to set.

When one fixed key always goes to one upstream, no router is involved and a
[static header](../reference/assertions.md#presenting-a-static-secret) is
enough.

## Configure the mapping

```yaml
secrets:
  providers:
    mounts: { kind: file, base_dir: /run/secrets/grid }
  values:
    openai_provider: { provider: mounts, ref: openai-provider/token }
    anthropic_provider: { provider: mounts, ref: anthropic-provider/api-key }

global:
  assertions:
    request:
      credential:
        mapping:
          - ref: { kubernetes_secret: { name: openai-provider, namespace: grid, key: token } }
            secret: openai_provider
            clusters: [openai]
            present: bearer
          - ref: { kubernetes_secret: { name: anthropic-provider, namespace: grid, key: api-key } }
            secret: anthropic_provider
            clusters: [anthropic]
            present: { api_key: x-api-key }

routes:
  - llm: "*"
    assertions:
      request:
        credential: { allow: [openai_provider, anthropic_provider] }
  - llm: "claude-*"
    assertions:
      request:
        credential: { allow: [anthropic_provider] }
```

The table alone binds nothing. A route receives a credential only when it, or a
group it joins, names one under `allow:`. Every key is described in
[Routed provider credentials](../reference/assertions.md#routed-provider-credentials).

**PPE cannot check that a row pairs the right two things.** A row says that a
reference and a secret are the same credential. Swap two rows' `secret:` values
and one provider's key goes to the other, with every check passing. `clusters:`
limits where a key can be sent, and the audit record shows the reference beside
the place the secret was read from. For `file` secrets, the load warns when
`ref:` does not end in the reference's `<name>/<key>`.

## Narrow by caller

`allow:` bounds the route. An APL `restrict` step bounds the caller within it:

```yaml
plugins:
  - name: subscription
    kind: metadata/http
    hooks: [metadata.fetch]
    mode: sequential
    on_error: fail
    capabilities: [perform_http, read_subject]
    config:
      request:
        method: GET
        url: https://subscriptions.example
        path_segments: [v1, subscribers, "{subject.id}"]
      response: { type: json }

global:
  defaults:
    llm:
      authorization:
        pre_invocation:
          - "fetch(subscription)"
          - restrict: { allow_credentials: metadata.subscription.credentials }
```

Read the set from the subscription record, as above, when you can. A caller
whose record has no such field gets the empty set and is refused any provider
that needs a credential. With `when:`
rules instead, a caller no rule matches keeps every credential the route allows.

The steps sit under `global.defaults.llm`, which every `llm:` route stacks
onto. Only one `llm:` route runs per request, and `*` loses to any name or
pattern, so steps on `llm: "*"` alone would not run for `claude-*`, whose
callers could then bind any key that route allows.

Narrowing refuses, it does not steer. No router reads the allowed set, so a
router that picks a provider outside it produces a 403, and session affinity can
repeat that. Give each caller a credential for every provider of the models they
may use.

### One provider, several keys

Two rows may share a reference with different secrets and the same `present:`.
The credential binds only when narrowing leaves exactly one of them, so each
subscription names its own key and the router stays unaware of subscriptions.

## Keyless providers

A model can have a candidate that needs no credential, such as an in-cluster
server. Set `allow_uncredentialed: true` beside `allow:` on its route. The
caller's credentials are still removed and nothing is set. The default refuses,
and a router that published no decision is refused either way.

## Sign AWS calls with SigV4

AWS providers such as Amazon Bedrock take no key header. Each request carries
an [AWS Signature Version 4](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html)
over its final method, path, headers and body. A `sigv4` row names the secret
access key as its `secret:`, and the key ID and an optional session token as
companion secrets:

```yaml
secrets:
  providers:
    mounts: { kind: file, base_dir: /run/secrets/grid }
  values:
    bedrock_secret_key: { provider: mounts, ref: bedrock-provider/secret-access-key }
    bedrock_key_id: { provider: mounts, ref: bedrock-provider/access-key-id }

global:
  assertions:
    request:
      credential:
        mapping:
          - ref: { kubernetes_secret: { name: bedrock-provider, namespace: grid, key: secret-access-key } }
            secret: bedrock_secret_key
            clusters: [bedrock-us-east-1]
            present:
              sigv4:
                access_key_id: bedrock_key_id
                region: us-east-1
                service: bedrock
                host: bedrock-runtime.us-east-1.amazonaws.com
```

| Key | Meaning |
|---|---|
| `access_key_id` | The `secrets.values` name holding the access key ID |
| `session_token` | Optional. The `secrets.values` name holding a session token, for temporary credentials |
| `region` | The region in the signing scope |
| `service` | The service in the signing scope. `s3` signs the path as sent; every other service normalizes it |
| `host` | The host the request is signed for. The signer sets `Host` to it, so the cluster must send there |

`allow:`, `allow_credentials` and the audit record name the row by its
`secret:`, the same as any other row. The router must claim `sigv4` for the
reference, or bind refuses with `credential.strategy_mismatch`.

Bind does not sign. It checks the row as usual and hands the host a signer.
The host signs on its send path, after every rewrite, and again on each retry;
see [Signing with SigV4](host-integration-guide.md#signing-with-sigv4). The
caller's `authorization`, `x-api-key`, `x-amz-date`, `x-amz-content-sha256` and
`x-amz-security-token` are removed, so a caller cannot supply a session token
or body hash of its own.

Each signature reads the secrets' current values, so a rotated key is used from
the next attempt after a refresh. A refresh reads the key ID and the secret key
separately, so for one refresh interval a new ID can meet the old key, and AWS
refuses those requests with 403. Nothing is disclosed.

With the `fips` feature, signing runs on OpenSSL and needs the FIPS provider
as the process default, as a FIPS-mode host arranges. Without it, a `sigv4`
row is refused at load. See [FIPS](fips.md#host-setup).

## Check at bind time

A `credential_bind:` list names plugins to ask once the provider is known, for
example to enforce a per-provider quota. They see the reference, the secret's
name, the destination and the presentation, never the key. See
[Credential bind steps](../reference/configuration.md#credential-bind-steps).

## Denials

| Code | Status | Cause |
|---|---|---|
| `credential.reference_not_allowed` | 403 | The route or the caller may not use this credential |
| `credential.reference_undeclared` | 503 | The router named a reference no row declares |
| `credential.reference_ambiguous` | 503 | More than one row for the reference is still allowed |
| `credential.destination_not_allowed` | 503 | The row does not list the router's cluster |
| `credential.strategy_mismatch` | 503 | The router and the row disagree on bearer, API key or SigV4 |
| `credential.decision_missing` | 503 | No routing decision, or a keyless one where the route does not allow it |
| `credential.secret_unavailable` | 503 | The secret's current value is empty or holds a character other than visible ASCII, space or tab |
| `credential.bind_unavailable` | 503 | A `concurrent` `credential_bind:` step failed or did not run |
| `credential.cluster_mismatch` | 503 | Raised by the host: the router's cluster is not the one the request goes to |
| `credential.route_not_enabled` | 503 | Raised by the host: the router requires a credential, but the route did not opt in |
| `credential.signing_failed` | 503 | Raised when the host signs a `sigv4` request: a secret became unreadable, the request cannot be signed, or the payload is unsigned for a service other than `s3` |

A `credential_bind:` plugin that denies keeps its own code and status. The
client sees the code, the status and a fixed reason. The reference, the secret's
name and the plugin's own message go to the audit record.

## Migrate from `credential_inject`

praxis-ai's `credential_inject` filter holds its own credential table and reads
the router's choice from filter metadata. Move each entry into PPE, then remove
the filter: one pipeline may not use both. Keep `credential_inject` in a chain
that resolves references from a projected mount and needs a new one to work
without a reload.

| `credential_inject` | Here |
|---|---|
| `credentials[].name`, `namespace`, `key` | `mapping[].ref.kubernetes_secret` with the same three fields |
| `strategy: bearer_token` (the default) | `present: bearer`. Required; there is no default |
| `strategy: apikey` | `present: { api_key: <header> }` |
| `header` | The header name in `present: { api_key: ... }`, stated even when it is `x-api-key` |
| `file` | A `kind: file` provider and a `ref:` under its `base_dir` |
| `env_var` | A `kind: env` provider with the variable as `ref:` |
| `value` | Dropped. A key does not belong in the configuration; use one of the providers |
| `projected_credential_mount_base` | Dropped. A reference must be declared, so a new one needs a configuration reload |
| Removal of the caller's `authorization` and `x-api-key` | The same two, plus every header the table presents on |
| Reserved header names | `authorization`, transport headers and `proxy-authorization` fail the PPE load; `x-praxis-` and `x-mcp-` fail the Praxis policy filter's |
| 503 for a missing credential | 503 with one of the codes above; 403 when the caller may not use it |
| 250 ms file watch | The host's secret refresh; see [Resolution and refresh](../reference/configuration.md#resolution-and-refresh) |

New in the move, and required: `clusters:` on every row, and `allow:` on every
route that needs a credential.

**Check for stray whitespace.** `credential_inject` trims all leading and
trailing whitespace from a token file. PPE's `file` provider removes one
trailing newline only. A file ending in more refuses every request with
`credential.secret_unavailable`, and leading or trailing spaces are sent as part
of the key.

FIPS builds of praxis-ai keep `credential_inject` for now.

## Migrate from Praxis `credential_injection`

Praxis's `credential_injection` filter keys on the cluster the request was
routed to and holds the key in its own configuration. A routed credential needs
a router that publishes a route decision naming the credential. Praxis's
built-in `router` does not publish one; praxis-ai's routers do. Keep
`credential_injection` until the chain has such a router. Then move each entry
and remove the filter: a pipeline with both fails to load.

| `credential_injection` | Here |
|---|---|
| `clusters[].name` | `mapping[].clusters` |
| No reference | `mapping[].ref`: the reference the router names for that cluster |
| `header: Authorization` with `header_prefix: "Bearer "` | `present: bearer` |
| `header: <name>` with no prefix | `present: { api_key: <name> }` |
| `header: Authorization` with no prefix, or another prefix | No equivalent: `present:` writes `Authorization` only as `Bearer <key>` |
| `header: <name>` with a prefix | `present: { api_key: <name> }`, with the prefix stored in the secret |
| `env_var` | A `kind: env` provider with the variable as `ref:` |
| `value` | Dropped. A key does not belong in the configuration; use one of the providers |
| The caller's header removed only on a configured cluster | `authorization`, `x-api-key` and every header the table presents on, removed on every route that opts in. A route that does not opt in is refused when the router requires a key |
| A response header that echoes the key is removed | The same |

New in the move, and required: a router that publishes decisions, and
`allow:` on every route that needs a credential.

## Related pages

- [Host integration](host-integration-guide.md#provider-credentials): what a
  host does between the decision and the forwarded request.
- [Backend Restriction](../apl/restrict.md): the `restrict` effect.
- [Metadata](../apl/metadata.md): fetching a subscription record.
