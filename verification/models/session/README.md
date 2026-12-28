# Session labels: what order of events is safe

PPE saves labels per session, for example "this session has seen customer data",
and decides later requests in the session on them. Two requests can overlap, so
a decision can miss a label. This model finds out when.

`make check-session-model` checks every rule in every setting, in under a
minute. It needs Java.

## Results for today's design

| Rule | Shared store | One store per replica | Shared store, streamed response | Shared store, session may expire |
|---|---|---|---|---|
| **0.** After the client has a response, its next request is decided on that response's labels | holds | **broken** | **broken** | **broken** |
| **1.** A decision sees every label saved before its request started | holds | **broken** | holds | **broken** |
| **2.** When a request is sent, its decision had seen every label that other requests had saved by then | **broken** | **broken** | **broken** | **broken** |
| **3.** No request is sent while the response to another could still add a label | **broken** | **broken** | **broken** | **broken** |
| A request is not sent, and a held response is not delivered, if its labels cannot be saved | holds | holds | holds | holds |

"Holds" means that TLC checked every reachable state for two requests and two
replicas, up to 93,592 states. It says nothing about three requests, or about
code that the model does not describe.

PPE promises rules 0 and 1. They hold only with a shared store, held responses
and no expiry. Requests that overlap may miss each other's labels.

## How each rule breaks

**Rule 2, shared store.** An agent makes two calls at once.

1. Call A loads the labels, is allowed, and is about to be sent.
2. Call B is allowed and saves the label "customer data".
3. Call A is sent. Its decision never saw B's label.

**Rule 3, shared store.** Call A is sent while the response to call B could
still add a label. Nothing makes A wait for it.

**Rules 0 and 1, one store per replica.** Call B runs on replica 1 and saves its
label there. The client gets the response and makes call A, which lands on
replica 2. That replica has never heard of the label. Use the shared Valkey
store with several replicas.

**Rule 0, streamed response.** The host passes on a response as it arrives, and
runs the response rules when it ends. The client can use what it has read to
make call A before the label is saved.

**Rules 0 and 1, expiry.** Every load and save restarts the timer, so this needs
a pause longer than `ttl_seconds`. That includes a pause inside one long call.

## What the stronger rules would cost

| Rule | Cost |
|---|---|
| 2 | PPE must check for new labels immediately before sending, and decide again if there are any. A small gap between check and send remains unless both happen under a lock. |
| 3 | One call at a time per session, at least while a call that may add a label is running. Parallel tool calls become slower. |

## What each step stands for

| Step | Code |
|---|---|
| `Start`, `Load`, `LoadAgain` | `for_identified_request` in `crates/ppe-apl-runtime/src/cmf_invoker.rs`: resolves the session and calls `load_labels` |
| `Decide` | `evaluate_pre` in `route_handler.rs`, then `apply_session_taints` |
| `Save`, `SaveAgain` | `persist_session`, which runs after an allow and after a deny |
| `SaveFails`, `SaveAgainFails` | The `session.persist_failed` and `session.capacity_exceeded` violations in `route_handler.rs` |
| `Send`, `Answer` | The host: it does not forward a denied request, and it may hold a response until PPE has run its rules |
| `Expire` | `ttl_seconds` in the memory and Valkey stores, or a restart that empties a memory store |

## Limits

- All requests use the same session. A client that can choose its own session
  avoids every rule.
- One save adds all of a phase's labels at once. Valkey does this in one
  transaction.
- The rules look at the request-phase decision, not at the response-phase one.
- A label that is never saved is outside every rule. For example, PPE does not
  save one that was already on the request when it loaded the session, unless a
  `taint` step adds it to the session.
- "Held" means that the host waits until the response rules have run and the
  labels are saved. Whether a host does that for each kind of response is not
  part of the model.
- The model was written by reading the code. No tool checks that the two agree.
  PPE's tests cover the order of the main steps, and what happens when a load or
  a save fails.
