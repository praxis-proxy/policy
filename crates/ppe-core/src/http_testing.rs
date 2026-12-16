// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// A scripted `HttpTransport` for tests.
//
// Once outbound HTTP is a seam, a plugin's tests no longer need a real
// server to exercise it. That is worth more than the convenience: a
// mock server can serve a document, but it cannot easily produce a
// connect failure, a timeout, or a response that arrives and then
// stalls — and those are the paths where a plugin's behaviour actually
// matters, because they decide between denying, retrying, and recording
// an outcome as indeterminate.
//
// So this exists to make the awkward half assertable. Wire mechanics are
// the transport's own concern and are tested against real sockets where
// the transport lives; what a plugin does with a `Timeout` is tested
// here, deterministically and without sleeping.
//
// Matching is by URL substring rather than by exact URL because test
// servers hand out ephemeral ports, and a test that has to thread a base
// URL through three layers to assert on a path is a test nobody updates.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::HeaderMap;

use crate::http::{HttpRequest, HttpResponse, HttpTransport, HttpTransportError};

/// What a [`FakeTransport`] should do for one matching request.
type Reply = Result<HttpResponse, HttpTransportError>;

/// One programmed rule: a URL fragment and the replies queued for it.
struct Rule {
    fragment: String,
    /// Replies are consumed in order. The last one repeats once the
    /// queue is down to it, so a test that cares about rotation queues
    /// two and a test that does not queues one.
    replies: VecDeque<Reply>,
}

/// A reply computed from the request, for an endpoint whose answer depends
/// on what was sent. See [`FakeTransport::respond_with`].
type Responder = Arc<dyn Fn(&HttpRequest) -> Reply + Send + Sync>;

/// An `HttpTransport` that answers from a script and records what it was
/// asked.
///
/// ```
/// # use praxis_policy_core::http_testing::FakeTransport;
/// # use praxis_policy_core::http::HttpTransportError;
/// let http = FakeTransport::new()
///     .json("/jwks", 200, r#"{"keys":[]}"#)
///     .fail("/token", HttpTransportError::Timeout);
/// ```
#[derive(Default)]
pub struct FakeTransport {
    rules: Mutex<Vec<Rule>>,
    /// Checked before `rules`, so a responder wins over queued replies.
    responders: Mutex<Vec<(String, Responder)>>,
    seen: Mutex<Vec<HttpRequest>>,
    /// Held open for this long before answering. See
    /// [`FakeTransport::with_latency`].
    latency: Option<Duration>,
    /// Calls currently held open, and the most ever held at once. See
    /// [`FakeTransport::peak_in_flight`].
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
    /// See [`FakeTransport::with_trace_context_propagation`].
    propagates_trace_context: bool,
}

/// Counts one call as in flight until dropped.
struct InFlight<'a>(&'a AtomicUsize);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl std::fmt::Debug for FakeTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeTransport")
            .field("calls", &self.call_count())
            .finish()
    }
}

impl std::fmt::Debug for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rule")
            .field("fragment", &self.fragment)
            .field("queued", &self.replies.len())
            .finish()
    }
}

impl FakeTransport {
    /// A transport with no rules. An unmatched request fails with
    /// [`HttpTransportError::Connect`], so a test that forgets to
    /// program an endpoint sees a clear failure rather than a
    /// mysterious success.
    pub fn new() -> Self {
        Self::default()
    }

    /// Opt in to framework `traceparent` headers, as a host transport would.
    #[must_use]
    pub const fn with_trace_context_propagation(mut self) -> Self {
        self.propagates_trace_context = true;
        self
    }

    fn push(self, fragment: &str, reply: Reply) -> Self {
        {
            let mut rules = self
                .rules
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = rules.iter_mut().find(|r| r.fragment == fragment) {
                existing.replies.push_back(reply);
            } else {
                rules.push(Rule {
                    fragment: fragment.to_owned(),
                    replies: VecDeque::from([reply]),
                });
            }
        }
        self
    }

    /// Answer any URL containing `fragment` with `status` and `body`.
    ///
    /// Calling twice for the same fragment queues a second reply, which
    /// is how a rotation test says "first this key set, then that one".
    #[must_use]
    pub fn json(self, fragment: &str, status: u16, body: &str) -> Self {
        self.push(
            fragment,
            Ok(HttpResponse::new(
                status,
                Bytes::copy_from_slice(body.as_bytes()),
            )),
        )
    }

    /// Answer with a fully-specified response, for tests that care about
    /// headers such as `ETag` or `Cache-Control`.
    #[must_use]
    pub fn respond(self, fragment: &str, status: u16, body: &str, headers: HeaderMap) -> Self {
        self.push(
            fragment,
            Ok(
                HttpResponse::new(status, Bytes::copy_from_slice(body.as_bytes()))
                    .with_headers(headers),
            ),
        )
    }

    /// Answer any URL containing `fragment` with whatever `respond`
    /// returns for the request.
    ///
    /// For an endpoint whose reply depends on the body, such as a token
    /// endpoint minting from the form it was sent. A responder takes
    /// priority over replies queued for the same URL.
    #[must_use]
    pub fn respond_with(
        self,
        fragment: &str,
        respond: impl Fn(&HttpRequest) -> Result<HttpResponse, HttpTransportError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.responders
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((fragment.to_owned(), Arc::new(respond)));
        self
    }

    /// Hold every call open for `latency` before answering.
    ///
    /// An instant transport cannot express concurrency. Two calls never
    /// overlap, so a test cannot tell a caller that collapses concurrent
    /// requests into one from a caller that simply runs them fast enough
    /// that they never meet — and single-flight, `try_lock` and
    /// wait-budget behaviour are exactly the things that only show up
    /// when calls do overlap.
    ///
    /// Keep it small. It is real wall clock in the test suite, and its
    /// only job is to make overlap certain rather than likely.
    #[must_use]
    pub fn with_latency(mut self, latency: Duration) -> Self {
        self.latency = Some(latency);
        self
    }

    /// Fail any URL containing `fragment` with `err`.
    ///
    /// The point of the whole type: `Timeout` and `Connect` mean
    /// different things to a caller deciding whether to retry, and a
    /// mock server cannot produce either on demand.
    #[must_use]
    pub fn fail(self, fragment: &str, err: HttpTransportError) -> Self {
        self.push(fragment, Err(err))
    }

    /// The most calls this transport has held open at once.
    ///
    /// With [`FakeTransport::with_latency`], this shows whether a caller
    /// really overlaps its dependency calls or serializes them, without
    /// depending on how fast the machine is.
    pub fn peak_in_flight(&self) -> usize {
        self.peak_in_flight.load(Ordering::SeqCst)
    }

    /// How many requests this transport has been given.
    pub fn call_count(&self) -> usize {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// How many requests matched `fragment`.
    ///
    /// Use this to assert a caller retried, or did not — the assertion
    /// that catches a non-idempotent call being repeated.
    pub fn call_count_for(&self, fragment: &str) -> usize {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|r| r.url.contains(fragment))
            .count()
    }

    /// Every request seen, in order, for asserting on headers, bodies,
    /// and the bounds the caller chose.
    pub fn requests(&self) -> Vec<HttpRequest> {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The most recent request, if any.
    pub fn last_request(&self) -> Option<HttpRequest> {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last()
            .cloned()
    }
}

/// An [`InitExtensions`] granting `transport`, for a test calling a
/// function that takes `&dyn HostServices` directly rather than going
/// through the engine.
///
/// [`InitExtensions`]: crate::host::InitExtensions
pub fn granting(transport: Arc<FakeTransport>) -> crate::host::InitExtensions {
    crate::host::InitExtensions::new().with_http(transport)
}

#[async_trait]
impl HttpTransport for FakeTransport {
    fn propagates_trace_context(&self) -> bool {
        self.propagates_trace_context
    }

    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
        let url = req.url.clone();
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_in_flight.fetch_max(now, Ordering::SeqCst);
        let _in_flight = InFlight(&self.in_flight);

        // Clone the responder out so it runs without the lock held.
        let responder = self
            .responders
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|(fragment, _)| url.contains(fragment.as_str()))
            .map(|(_, respond)| Arc::clone(respond));
        let computed = responder.map(|respond| respond(&req));

        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(req);

        if let Some(reply) = computed {
            if let Some(latency) = self.latency {
                praxis_policy_orchestration::sleep(latency).await;
            }
            return reply;
        }

        // Take the reply first, then sleep, so the reply queue advances
        // in arrival order rather than in wake order. The `rules` guard
        // is dropped before the await: it is a `std::sync::Mutex`, and
        // holding one across a yield point would deadlock the moment two
        // calls overlap — which is the whole point of `latency`.
        let reply = {
            let mut rules = self
                .rules
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            let Some(rule) = rules.iter_mut().find(|r| url.contains(&r.fragment)) else {
                return Err(HttpTransportError::Connect(format!(
                    "FakeTransport has no rule matching '{url}'"
                )));
            };

            // Keep the last reply rather than draining to empty: a caller
            // that polls or retries should keep seeing the programmed
            // behaviour instead of falling off the end into a confusing
            // "no rule" error.
            if rule.replies.len() > 1 {
                rule.replies.pop_front()
            } else {
                rule.replies.front().cloned()
            }
            .unwrap_or_else(|| Err(HttpTransportError::Connect("empty rule queue".to_owned())))
        };

        if let Some(latency) = self.latency {
            praxis_policy_orchestration::sleep(latency).await;
        }

        reply
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {

    /// `FakeTransport` is held by tests that log it on failure, and its own
    /// fields are mutexes whose derived `Debug` says nothing useful. The
    /// manual impl reports the call count, which is what a failing assertion
    /// is usually about.
    #[tokio::test]
    async fn debug_for_the_transport_reports_the_call_count() {
        let t = FakeTransport::new().json("/jwks", 200, "{}");
        assert!(format!("{t:?}").contains("calls: 0"), "got {t:?}");

        let _ = t
            .execute(HttpRequest::get("https://idp.example.com/jwks"))
            .await;
        assert!(format!("{t:?}").contains("calls: 1"), "got {t:?}");
    }

    /// A rule reports how many replies are still queued rather than their
    /// bodies, so a rotation test that runs out of replies says so.
    #[test]
    fn debug_for_a_rule_reports_the_queue_depth() {
        let rule = Rule {
            fragment: "/token".to_owned(),
            replies: VecDeque::from(vec![Err(HttpTransportError::Timeout)]),
        };
        let rendered = format!("{rule:?}");
        assert!(rendered.contains("/token"), "got {rendered}");
        assert!(rendered.contains("queued: 1"), "got {rendered}");
    }
    use super::*;

    #[tokio::test]
    async fn a_programmed_url_answers_and_is_recorded() {
        let t = FakeTransport::new().json("/jwks", 200, r#"{"keys":[]}"#);
        let resp = t
            .execute(HttpRequest::get("https://idp.example.com/jwks"))
            .await
            .expect("programmed");
        assert_eq!(resp.status, 200);
        assert_eq!(t.call_count_for("/jwks"), 1);
        assert_eq!(
            t.last_request().map(|r| r.url).as_deref(),
            Some("https://idp.example.com/jwks")
        );
    }

    #[tokio::test]
    async fn an_unprogrammed_url_fails_loudly() {
        // A forgotten rule must not look like a passing test.
        let t = FakeTransport::new();
        let err = t
            .execute(HttpRequest::get("https://idp.example.com/jwks"))
            .await
            .expect_err("nothing was programmed");
        assert!(err.to_string().contains("no rule"), "{err}");
    }

    #[tokio::test]
    async fn queued_replies_are_consumed_in_order_then_the_last_repeats() {
        // The rotation shape: first fetch sees one key set, the refresh
        // sees another, and anything after keeps seeing the second
        // rather than falling off the end.
        let t = FakeTransport::new()
            .json("/jwks", 200, "first")
            .json("/jwks", 200, "second");

        let one = t.execute(HttpRequest::get("http://x/jwks")).await.unwrap();
        let two = t.execute(HttpRequest::get("http://x/jwks")).await.unwrap();
        let three = t.execute(HttpRequest::get("http://x/jwks")).await.unwrap();

        assert_eq!(&*one.body, b"first");
        assert_eq!(&*two.body, b"second");
        assert_eq!(&*three.body, b"second");
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn peak_in_flight_tells_overlapping_calls_from_serial_ones() {
        let t = FakeTransport::new()
            .json("/x", 200, "{}")
            .with_latency(Duration::from_millis(20));

        t.execute(HttpRequest::get("https://idp/x"))
            .await
            .expect("first");
        t.execute(HttpRequest::get("https://idp/x"))
            .await
            .expect("second");
        assert_eq!(t.peak_in_flight(), 1, "serial calls never overlap");

        let (a, b, c) = tokio::join!(
            t.execute(HttpRequest::get("https://idp/x")),
            t.execute(HttpRequest::get("https://idp/x")),
            t.execute(HttpRequest::get("https://idp/x")),
        );
        assert!(a.is_ok() && b.is_ok() && c.is_ok(), "all three answer");
        assert_eq!(
            t.peak_in_flight(),
            3,
            "joined calls are all held open at once"
        );
    }

    #[tokio::test]
    async fn a_responder_sees_the_request_and_wins_over_queued_replies() {
        let t = FakeTransport::new()
            .json("/token", 200, "queued")
            .respond_with("/token", |req| Ok(HttpResponse::new(200, req.body.clone())));

        let resp = t
            .execute(HttpRequest::post(
                "https://idp/token",
                Bytes::from_static(b"audience=api"),
            ))
            .await
            .expect("the responder answers");
        assert_eq!(&*resp.body, b"audience=api");
        assert_eq!(t.call_count_for("/token"), 1, "the call is still recorded");

        let err = t
            .execute(HttpRequest::get("https://idp/jwks"))
            .await
            .expect_err("no rule or responder matches");
        assert!(matches!(err, HttpTransportError::Connect(_)), "{err}");
    }

    #[tokio::test]
    async fn failures_are_programmable_which_a_mock_server_cannot_do() {
        let t = FakeTransport::new().fail("/token", HttpTransportError::Timeout);
        let err = t
            .execute(HttpRequest::post("https://idp/token", Bytes::new()))
            .await
            .expect_err("programmed to fail");
        assert_eq!(err, HttpTransportError::Timeout);
        assert!(err.may_have_reached_peer());
    }
}
