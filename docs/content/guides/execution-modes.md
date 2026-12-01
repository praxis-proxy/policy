# Execution modes

The engine runs a call in one of two modes. In both modes, the plugin, PDP,
session store and route interfaces are the same. Every route evaluates once,
and the verdict mapping and `on_error` policy are unchanged. The only
difference is how the work for one call runs.

| | Tokio mode | Caller-thread mode |
| --- | --- | --- |
| Selected by | `tokio` feature and a Tokio runtime driving the call | No `tokio` feature, no runtime, or any `*_blocking` method |
| Host API | `initialize().await`, `invoke_named(..).await`, `shutdown().await` | `initialize_blocking()`, `invoke_named_blocking(..)`, `shutdown_blocking()` |
| Concurrent plugins, `parallel:` | Run concurrently | Run one at a time, in declaration order |
| Per-plugin and PDP timeouts | Cancel the call at its deadline | Checked when the call returns |
| `fire_and_forget` plugins | Run detached, drained by `shutdown()` | Refused at `initialize` |
| Tokio in the dependency graph | Yes | No |

`tokio` is a default feature of `praxis-policy`, so a host that keeps the
defaults gets Tokio mode, as before. A host that sets
`default-features = false` gets caller-thread mode unless it also names
`tokio`.

## A synchronous host

Depend on the facade without its defaults, and select one crypto backend:

```toml
[dependencies]
praxis-policy = { version = "0.7.0", default-features = false, features = ["crypto-rustcrypto"] }
```

Then drive the whole lifecycle from ordinary code:

```rust
use std::sync::Arc;

use praxis_policy::prelude::{CmfHook, Extensions, Message, MessagePayload, Role};
use praxis_policy::praxis_policy_core::extensions::MetaExtension;
use praxis_policy::{AplOptions, PolicyEngine, register_apl};

fn run(policy: &str) -> Result<bool, Box<dyn std::error::Error>> {
    let engine = Arc::new(PolicyEngine::default());
    // register_factory(..) for host plugins; AplOptions.pdps for host PDPs.
    register_apl(&engine, AplOptions::in_process());
    engine.load_config_yaml(policy)?;
    engine.initialize_blocking()?;

    let extensions = Extensions {
        meta: Some(Arc::new(MetaExtension {
            entity_type: Some("tool".to_owned()),
            entity_name: Some("get_weather".to_owned()),
            ..Default::default()
        })),
        ..Default::default()
    };
    let payload = MessagePayload {
        message: Message::text(Role::User, "hello"),
    };
    let result =
        engine.invoke_named_blocking::<CmfHook>("cmf.tool_pre_invoke", payload, extensions, None);

    engine.shutdown_blocking()?;
    Ok(result.continue_processing)
}
```

`tests/consumers/sync` is this host as a standalone crate. It has a host PDP
and a host plugin on one route, and `make check-sync-consumer` runs it and
checks that Tokio is not in its graph.

Plugins and PDPs are written exactly as before. A `HookHandler` is an
`async fn` and a `PdpResolver` is an `#[async_trait]`. Neither needs a
runtime, because caller-thread mode polls them on the calling thread. A
handler that awaits a Tokio timer, socket or task cannot make progress
there. If it panics instead, the panic is contained and handled by its
`on_error`.

## What changes on the calling thread

### Concurrency

The concurrent phase and APL `parallel:` blocks run their branches one at a
time, in declaration order.

- **Which branches start.** After a branch denies, no later branch starts,
  and each later position is reported as aborted. Under Tokio, later branches
  may already have started, and may have run part of the way, before the
  abort.
- **Which effects happened.** Exactly the effects of the branches up to and
  including the one that denied. Under Tokio it is whichever branches had
  started.
- **Which deny wins.** The first deny by position. Under Tokio it is the first
  deny to complete.
- **Outcome positions.** Each outcome still belongs to its branch's position,
  in both modes.

### Fire-and-forget

Nothing can run detached without a runtime. Running the work inline would
make the caller wait for something it was promised it would not wait for. So
`initialize` refuses a config that declares a `fire_and_forget` plugin, names
each one, and suggests `mode: audit`. Audit is the serial observation phase:
it cannot deny either, but it runs before the call returns.

The engine remembers that it was initialized on the calling thread. A later
config load or plugin registration that adds a `fire_and_forget` plugin is
refused the same way, before anything is published, so the previous policy
keeps running. That includes an update that overlaps `initialize`: the check
and the publish happen under the lock `initialize` accepts the registry
under. Loading config before `initialize` is not checked, so a host can load
synchronously and then initialize under Tokio.

Because nothing is queued, there is no overload policy, and there is nothing
for shutdown to drain. If an engine was initialized under Tokio and is then
invoked from a plain thread, its fire-and-forget plugins are skipped with a
warning for that call.

`shutdown_blocking` returns `BlockingShutdownRefused`, and changes nothing,
while any fire-and-forget work that an async call started is still pending.
It cannot know that a thread is free to run that work: the runtime may have
no worker left once this thread parks, or nothing may be driving it at all.
The engine stays initialized, and awaiting `shutdown()` drains the work. A
synchronous host never has such work, so its blocking shutdown proceeds.

Once blocking shutdown has begun, a concurrent dispatch admits no new
fire-and-forget work. Either shutdown leaves the engine uninitialized. The
same instance can then be initialized again with `initialize()` or
`initialize_blocking()`, and that successful initialization admits
fire-and-forget work again.

### Timeouts

A call on the calling thread cannot be interrupted.

- **Before the call:** it starts with its whole budget.
- **During the call:** a blocked plugin blocks the caller.
- **After the call:** if it ran past its budget, its result is discarded and
  treated as a timeout. The plugin's `on_error` then applies, as in Tokio
  mode:
  - Sequential and concurrent plugins deny with `plugin_timeout` under
    `on_error: fail`.
  - A transform keeps the original payload.
  - Audit records the failure.
  - A PDP past its budget denies.

A late allow is therefore never applied, but the effects the call made before
it returned have happened. Under Tokio the deadline drops the call at its next
await point, and anything it did before that point has happened too.

A host's own deadline around `initialize` is a separate contract that the
engine does not enforce. A synchronous host that needs one runs
`initialize_blocking` on a thread it can abandon.

## Builtins

Cedar, CEL, OPA, `api-key`, `oauth`, `oauth-introspection`,
`elicitation-ciba` and the experimental quota build without Tokio. The
builtins that do network or file I/O, refresh caches or renew sessions are
written against Tokio, and enabling one of them enables `tokio`:

- `jwt` and `jwt-openssl-fips`
- `basic`
- `kubernetes-token-review` and `kubernetes-sar`
- `metadata-http`
- `delegator-vault`
- `valkey`
- `secrets-vault`
- `experimental-ratelimit`
- `http-hyper`

## Migrating a manifest that disables defaults

A manifest with `default-features = false` that runs the engine from Tokio
should add `tokio`. Without it, the engine still returns the same verdicts,
but concurrent plugins and `parallel:` blocks run one at a time, and plugin
timeouts are checked only after each call returns:

```toml
praxis-policy = { version = "0.7.0", default-features = false, features = ["crypto-rustcrypto", "tokio"] }
```

[Documentation index](../index.md)
