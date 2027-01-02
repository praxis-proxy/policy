// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What the code under test logs, for every test module in this crate.
//!
//! There is one subscriber for the whole test binary. A subscriber per test
//! loses events: a log line that another thread reaches first is switched off
//! for the process when that thread has no subscriber.

#![expect(clippy::expect_used, clippy::unwrap_used, reason = "tests")]

use std::cell::RefCell;
use std::sync::{Arc, Mutex, OnceLock};

/// Events one test emitted, captured on its own thread.
#[derive(Clone, Default)]
pub(crate) struct Events(Arc<Mutex<Vec<String>>>);

impl Events {
    pub(crate) fn recorded(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }

    #[cfg(feature = "_jwt")]
    pub(crate) fn matching(&self, needle: &str) -> Vec<String> {
        self.recorded()
            .into_iter()
            .filter(|e| e.contains(needle))
            .collect()
    }
}

thread_local! {
    static SINK: RefCell<Option<Events>> = const { RefCell::new(None) };
}

/// Always interested, so a callsite cached by a parallel test cannot be
/// disabled under this one; the thread-local sink keeps tests apart.
struct Capture;

struct Render(String);

impl tracing::field::Visit for Render {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!(" {}={value:?}", field.name()));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.push_str(&format!(" {}={value}", field.name()));
    }
}

impl tracing::Subscriber for Capture {
    fn register_callsite(&self, _: &tracing::Metadata<'_>) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::always()
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::TRACE)
    }

    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        SINK.with_borrow(|sink| {
            if let Some(events) = sink {
                let mut render = Render(format!("[{}]", event.metadata().level()));
                event.record(&mut render);
                events.0.lock().unwrap().push(render.0);
            }
        });
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Record what this thread logs from now on, until [`Events`] are taken back.
fn start() -> Events {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        tracing::subscriber::set_global_default(Capture)
            .expect("no other subscriber is installed in this test binary");
    });
    // A line that another thread reached while the subscriber was being
    // installed may have been switched off. This asks again for all of them.
    tracing::callsite::rebuild_interest_cache();
    let events = Events::default();
    SINK.with_borrow_mut(|sink| *sink = Some(events.clone()));
    events
}

fn stop() {
    SINK.with_borrow_mut(|sink| *sink = None);
}

/// Run `body` on this thread, capturing what it logs.
#[cfg(feature = "_jwt")]
pub(crate) async fn captured<T>(body: impl Future<Output = T>) -> (T, Events) {
    let events = start();
    let out = body.await;
    stop();
    (out, events)
}

/// The fields of every event `run` logs on this thread, one line each.
#[cfg(any(feature = "cel", feature = "opa"))]
pub(crate) fn capture(run: impl FnOnce()) -> Vec<String> {
    let events = start();
    run();
    stop();
    events.recorded()
}
