// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Random runs of the retry loop against a server that follows a script.
//!
//! What is right is worked out here from the script and the clock alone.

use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use proptest::prelude::*;
use tokio::time::Instant;

use super::{RetryPolicy, execute_with_retry_until_counted};
use crate::http::{HttpRequest, HttpResponse, HttpTransport, HttpTransportError};

const REQUEST_TIMEOUT: Duration = Duration::from_millis(100);

/// More attempts than any policy here allows. The server then answers, so that a
/// loop that would never end fails the test.
const TOO_MANY: usize = 20;

/// How one attempt ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending {
    Answers(u16),
    /// The request never left.
    Connect,
    /// The request left, and nobody knows what became of it.
    Io,
    Timeout,
    /// The rest would end the same way again.
    Invalid,
    Refused,
    TooLarge,
    UnauthorizedIo,
    UnauthorizedTooLarge,
}

impl Ending {
    fn build(self) -> Result<HttpResponse, HttpTransportError> {
        let why = || "scripted".to_owned();
        let (actual, limit) = (2, 1);
        Err(match self {
            Self::Answers(status) => return Ok(HttpResponse::new(status, Bytes::new())),
            Self::Connect => HttpTransportError::Connect(why()),
            Self::Io => HttpTransportError::Io(why()),
            Self::Timeout => HttpTransportError::Timeout,
            Self::Invalid => HttpTransportError::InvalidRequest(why()),
            Self::Refused => HttpTransportError::Rejected(why()),
            Self::TooLarge => HttpTransportError::ResponseTooLarge { actual, limit },
            Self::UnauthorizedIo => HttpTransportError::UnauthorizedIo(why()),
            Self::UnauthorizedTooLarge => {
                HttpTransportError::UnauthorizedResponseTooLarge { actual, limit }
            },
        })
    }
}

/// One attempt: how it ends, after how long, and whether the thread is blocked
/// for that time, so that the loop cannot cut the attempt short.
#[derive(Clone, Copy, Debug)]
struct Attempt {
    ending: Ending,
    takes: Duration,
    blocks: bool,
}

/// When an attempt began, until when it could run, and what was sent.
#[derive(Debug)]
struct Sent {
    began: Instant,
    limit: Duration,
    request: HttpRequest,
}

#[derive(Debug)]
struct Script {
    attempts: Vec<Attempt>,
    sent: Mutex<Vec<Sent>>,
}

#[async_trait]
impl HttpTransport for Script {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
        let number = {
            let mut sent = self.sent.lock().expect("no other test holds it");
            sent.push(Sent {
                began: Instant::now(),
                limit: request.timeout,
                request,
            });
            sent.len() - 1
        };
        if number >= TOO_MANY {
            return Ending::Answers(200).build();
        }
        let attempt = self.attempts[number % self.attempts.len()];
        if attempt.blocks {
            tokio::time::advance(attempt.takes).await;
        } else {
            tokio::time::sleep(attempt.takes).await;
        }
        attempt.ending.build()
    }
}

#[derive(Clone, Debug)]
struct Case {
    attempts: Vec<Attempt>,
    policy: RetryPolicy,
    deadline: Option<Duration>,
}

fn case() -> impl Strategy<Value = Case> {
    let ending = prop_oneof![
        1 => prop::sample::select(vec![200, 401, 429, 500, 503]).prop_map(Ending::Answers),
        4 => Just(Ending::Connect),
        2 => Just(Ending::Io),
        2 => Just(Ending::Timeout),
        1 => prop::sample::select(vec![
            Ending::Invalid,
            Ending::Refused,
            Ending::TooLarge,
            Ending::UnauthorizedIo,
            Ending::UnauthorizedTooLarge,
        ]),
    ];
    let attempt =
        (ending, 0..130_u64, prop::bool::weighted(0.3)).prop_map(|(ending, takes, blocks)| {
            Attempt {
                ending,
                takes: Duration::from_millis(takes),
                blocks,
            }
        });
    let limit = || prop::option::of((0..500_u64).prop_map(Duration::from_millis));
    (
        prop::collection::vec(attempt, 1..6),
        0..6_u32,
        0..60_u64,
        any::<bool>(),
        limit(),
        limit(),
    )
        .prop_map(
            |(attempts, max_attempts, backoff, retry_delivered, total_budget, deadline)| Case {
                attempts,
                policy: RetryPolicy {
                    max_attempts,
                    initial_backoff: Duration::from_millis(backoff),
                    max_backoff: Duration::from_millis(100),
                    total_budget,
                    retry_delivered,
                },
                deadline,
            },
        )
}

impl Case {
    fn attempt(&self, number: usize) -> Attempt {
        self.attempts[number % self.attempts.len()]
    }

    /// Whether the call may be made again after attempt `number`.
    fn may_repeat(&self, number: usize, limit: Duration) -> bool {
        let attempt = self.attempt(number);
        let in_time = attempt.takes < limit;
        match attempt.ending {
            // An answer that came too late does not count.
            Ending::Answers(_) => !in_time && self.policy.retry_delivered,
            Ending::Connect => in_time || self.policy.retry_delivered,
            Ending::Io | Ending::Timeout => self.policy.retry_delivered,
            // An attempt that was cut short never got to say this.
            _ => attempt.takes > limit && !attempt.blocks && self.policy.retry_delivered,
        }
    }

    async fn check(&self) -> Result<(), TestCaseError> {
        let script = Script {
            attempts: self.attempts.clone(),
            sent: Mutex::default(),
        };
        let request = HttpRequest::post("https://idp.test/token", Bytes::from_static(b"once"))
            .header("idempotency-key", "k1")
            .expect("a valid header")
            .tls_profile("idp")
            .max_response_bytes(1000)
            .timeout(REQUEST_TIMEOUT);
        let began = Instant::now();
        let deadline = self.deadline.map(|limit| began + limit);
        let result =
            execute_with_retry_until_counted(&script, request.clone(), self.policy, deadline).await;
        let ended = Instant::now();
        let sent = script.sent.into_inner().expect("nothing panicked");

        let most = self.policy.max_attempts.max(1) as usize;
        prop_assert!(sent.len() <= most, "{} attempts of {most}", sent.len());
        let limit = [self.deadline, self.policy.total_budget]
            .into_iter()
            .flatten()
            .min();
        for (number, call) in sent.iter().enumerate() {
            if number > 0 {
                let before = &sent[number - 1];
                prop_assert!(
                    self.may_repeat(number - 1, before.limit),
                    "attempt {number} followed {:?}",
                    self.attempt(number - 1)
                );
            }
            if let Some(limit) = limit {
                prop_assert!(
                    call.began < began + limit,
                    "attempt {number} began too late"
                );
                prop_assert!(call.began + call.limit <= began + limit);
            }
            prop_assert_eq!(&call.request.url, &request.url);
            prop_assert_eq!(&call.request.method, &request.method);
            prop_assert_eq!(&call.request.headers, &request.headers);
            prop_assert_eq!(&call.request.body, &request.body);
            prop_assert_eq!(&call.request.tls_profile, &request.tls_profile);
            prop_assert_eq!(call.request.max_response_bytes, request.max_response_bytes);
        }

        let last = sent.len().checked_sub(1);
        match result {
            Ok(response) => {
                let last = last.expect("an answer needs an attempt");
                prop_assert_eq!(self.attempt(last).ending, Ending::Answers(response.status));
                prop_assert!(self.attempt(last).takes < sent[last].limit, "too late");
                prop_assert_eq!(response.attempts() as usize, sent.len());
            },
            Err((_, attempts)) => {
                prop_assert_eq!(attempts as usize, sent.len());
                if let Some((last, limit)) = last.zip(limit) {
                    let stopped = sent[last].began + self.attempt(last).takes;
                    prop_assert!(ended <= stopped.max(began + limit), "waited for nothing");
                }
                if let Some(last) = last {
                    let answered = matches!(self.attempt(last).ending, Ending::Answers(_));
                    prop_assert!(!answered || self.attempt(last).takes >= sent[last].limit);
                    // It gives up early only if it must not, or cannot, go on.
                    let out_of_time =
                        limit.is_some_and(|limit| ended + self.policy.max_backoff >= began + limit);
                    prop_assert!(
                        sent.len() == most
                            || out_of_time
                            || !self.may_repeat(last, sent[last].limit),
                        "gave up after {} attempts of {most}",
                        sent.len()
                    );
                }
            },
        }
        Ok(())
    }
}

#[test]
fn a_call_is_repeated_only_when_that_is_safe() {
    let config = ProptestConfig {
        cases: 4096,
        source_file: Some(file!()),
        ..ProptestConfig::default()
    };
    proptest!(config, |(case in case())| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("a runtime");
        runtime.block_on(case.check())?;
    });
}
