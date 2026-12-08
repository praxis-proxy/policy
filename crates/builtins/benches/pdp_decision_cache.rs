// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Hit vs miss cost for the PDP decision cache, harness-aligned with
// PR 35's `ppe-benches` `pdp_cost` bench (issue #19): same CEL fixture
// (`has(role.reader) && role.reader` plus `reader_bag`), `to_async`,
// `SamplingMode::Flat`, setup (including CEL compile) outside the timed
// loop. When that crate is on main, copy these two functions next to
// `cel_evaluate` as `pdp_cost/cache_hit` and `pdp_cost/cache_miss`.
//
// Lives here, not in `praxis-policy-apl-runtime`: that crate must not
// depend on `praxis-policy-builtins`. A cycle makes `cargo package
// --workspace` record the published runtime checksum and then replace
// the crate with this branch's tarball.

#![expect(
    missing_docs,
    clippy::expect_used,
    reason = "benchmark harness — Criterion entry point and fixture expects"
)]

use std::hint::black_box;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(feature = "metadata-http")]
use bytes::Bytes;
use criterion::{Criterion, SamplingMode, criterion_group, criterion_main};
use praxis_policy_apl_core::attributes::AttributeBag;
use praxis_policy_apl_core::evaluator::Decision;
use praxis_policy_apl_core::step::{PdpCall, PdpDecision, PdpDialect, PdpResolver};
use praxis_policy_apl_runtime::{CachedPdpResolver, DecisionCacheConfig};
use praxis_policy_builtins::pdps::cel::CelResolver;
#[cfg(feature = "metadata-http")]
use praxis_policy_builtins::plugins::metadata_http::{KIND, MetadataHttpFactory};
use praxis_policy_core::engine::PolicyEngine;
#[cfg(feature = "metadata-http")]
use praxis_policy_core::extensions::{Extensions, SecurityExtension, SubjectExtension};
#[cfg(feature = "metadata-http")]
use praxis_policy_core::http::{
    HeaderMap, HttpRequest, HttpResponse, HttpTransport, HttpTransportError,
};
#[cfg(feature = "metadata-http")]
use praxis_policy_core::metadata::{MetadataFetchHook, MetadataFetchRequest};
use tokio::runtime::Runtime;

// A deny fixture would measure a different execution path.
fn assert_allow(label: &str, d: &PdpDecision) {
    assert!(
        matches!(d.decision, Decision::Allow),
        "{label} fixture must allow; got {:?}",
        d.decision
    );
}

fn cel_call(expr: &str) -> PdpCall {
    let mut m = serde_yaml::Mapping::new();
    m.insert(
        serde_yaml::Value::String("expr".into()),
        serde_yaml::Value::String(expr.into()),
    );
    PdpCall {
        dialect: PdpDialect::Cel,
        args: serde_yaml::Value::Mapping(m),
    }
}

/// Same bag as `ppe-benches` `pdp_cost::reader_bag`.
fn reader_bag() -> AttributeBag {
    let mut bag = AttributeBag::new();
    bag.set("subject.id", "alice");
    bag.set("subject.type", "User");
    bag.set("role.reader", true);
    bag
}

fn bench_cache(c: &mut Criterion) {
    let rt = Runtime::new().expect("tokio runtime");
    let mut group = c.benchmark_group("pdp_cost");
    group
        .sampling_mode(SamplingMode::Flat)
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(4))
        .sample_size(100);

    let mgr = Arc::new(PolicyEngine::default());
    let inner: Arc<dyn PdpResolver> = Arc::new(CelResolver::new());
    let call = cel_call("has(role.reader) && role.reader");
    let bag = reader_bag();
    {
        let d = rt.block_on(inner.evaluate(&call, &bag)).expect("cel setup");
        assert_allow("cel_evaluate", &d);
    }

    // Cap is well above Criterion's iteration count so a miss is hash +
    // CEL evaluate + insert, not FIFO eviction (see review of #101).
    let miss_cache = CachedPdpResolver::wrap(
        Arc::clone(&inner),
        DecisionCacheConfig::new(
            Duration::from_secs(60),
            NonZeroUsize::new(1_000_000).expect("cap"),
        )
        .expect("ttl"),
        Arc::downgrade(&mgr),
    );
    let nonce = AtomicU64::new(0);
    group.bench_function("cache_miss", |b| {
        b.to_async(&rt).iter(|| async {
            let mut unique = bag.clone();
            unique.set("nonce", nonce.fetch_add(1, Ordering::Relaxed).to_string());
            let d = miss_cache
                .evaluate(black_box(&call), black_box(&unique))
                .await
                .expect("cache miss");
            black_box(d);
        });
    });

    let hit_cache = CachedPdpResolver::wrap(
        inner,
        DecisionCacheConfig::new(
            Duration::from_secs(60),
            NonZeroUsize::new(1024).expect("cap"),
        )
        .expect("ttl"),
        Arc::downgrade(&mgr),
    );
    {
        let d = rt
            .block_on(hit_cache.evaluate(&call, &bag))
            .expect("cache_hit seed");
        assert_allow("cache_hit seed", &d);
    }
    group.bench_function("cache_hit", |b| {
        b.to_async(&rt).iter(|| async {
            let d = hit_cache
                .evaluate(black_box(&call), black_box(&bag))
                .await
                .expect("cache hit");
            black_box(d);
        });
    });

    group.finish();
}

#[cfg(feature = "metadata-http")]
fn metadata_extensions(subject: impl Into<String>) -> Extensions {
    Extensions {
        security: Some(Arc::new(SecurityExtension {
            subject: Some(SubjectExtension {
                id: Some(subject.into()),
                ..SubjectExtension::default()
            }),
            ..SecurityExtension::default()
        })),
        ..Extensions::default()
    }
}

#[cfg(feature = "metadata-http")]
#[derive(Debug, Default)]
struct BenchmarkTransport {
    calls: AtomicU64,
}

#[cfg(feature = "metadata-http")]
#[async_trait::async_trait]
impl HttpTransport for BenchmarkTransport {
    async fn execute(&self, _request: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            "application/json".parse().expect("content type"),
        );
        Ok(HttpResponse::new(200, Bytes::from_static(br#"{"active":true}"#)).with_headers(headers))
    }
}

#[cfg(feature = "metadata-http")]
fn metadata_cache(c: &mut Criterion) {
    let rt = Runtime::new().expect("tokio runtime");
    let engine = Arc::new(PolicyEngine::default());
    engine.register_factory(KIND, Box::new(MetadataHttpFactory));
    let http = Arc::new(BenchmarkTransport::default());
    let transport: Arc<dyn HttpTransport> = http.clone();
    assert!(
        engine.set_http_transport(transport),
        "the benchmark engine starts without a transport"
    );
    engine
        .load_config_yaml(
            "
engine_settings: { dispatch: hooks }
plugins:
  - name: account_status
    kind: metadata/http
    hooks: [metadata.fetch]
    capabilities: [perform_http, read_subject]
    config:
      request: { method: GET, url: https://metadata.example }
      cache:
        key: [subject.id]
        scope:
          principal: subject.id
          tenant: { invariant: true, reason: single tenant }
          credential: { invariant: true, reason: unauthenticated source }
        ttl_seconds: 300
        max_entries: 1000000
        max_bytes: 67108864
",
        )
        .expect("metadata benchmark config");
    rt.block_on(engine.initialize())
        .expect("engine initializes");
    let (seed, _) = rt.block_on(engine.invoke_named::<MetadataFetchHook>(
        "metadata.fetch",
        MetadataFetchRequest::new(),
        metadata_extensions("hit-subject"),
        None,
    ));
    assert!(
        MetadataFetchRequest::from_pipeline_result(&seed)
            .and_then(MetadataFetchRequest::facts)
            .is_some_and(|facts| facts.value().is_some()),
        "the seed call returns facts"
    );
    assert_eq!(http.calls.load(Ordering::Relaxed), 1, "the seed is a miss");
    let (hit, _) = rt.block_on(engine.invoke_named::<MetadataFetchHook>(
        "metadata.fetch",
        MetadataFetchRequest::new(),
        metadata_extensions("hit-subject"),
        None,
    ));
    assert!(
        MetadataFetchRequest::from_pipeline_result(&hit)
            .and_then(MetadataFetchRequest::facts)
            .is_some_and(|facts| facts.value().is_some()),
        "the hit returns facts"
    );
    assert_eq!(
        http.calls.load(Ordering::Relaxed),
        1,
        "the hit performs no transport call"
    );
    let (miss, _) = rt.block_on(engine.invoke_named::<MetadataFetchHook>(
        "metadata.fetch",
        MetadataFetchRequest::new(),
        metadata_extensions("validation-miss"),
        None,
    ));
    assert!(
        MetadataFetchRequest::from_pipeline_result(&miss)
            .and_then(MetadataFetchRequest::facts)
            .is_some_and(|facts| facts.value().is_some()),
        "the distinct miss returns facts"
    );
    assert_eq!(
        http.calls.load(Ordering::Relaxed),
        2,
        "the distinct subject performs one transport call"
    );

    let mut group = c.benchmark_group("metadata_callout");
    group.sampling_mode(SamplingMode::Flat).sample_size(100);
    group.bench_function("cache_hit", |b| {
        b.to_async(&rt).iter(|| {
            engine.invoke_named::<MetadataFetchHook>(
                "metadata.fetch",
                MetadataFetchRequest::new(),
                metadata_extensions("hit-subject"),
                None,
            )
        });
    });
    let nonce = AtomicU64::new(0);
    group.bench_function("cache_miss", |b| {
        b.to_async(&rt).iter(|| {
            engine.invoke_named::<MetadataFetchHook>(
                "metadata.fetch",
                MetadataFetchRequest::new(),
                metadata_extensions(format!("miss-{}", nonce.fetch_add(1, Ordering::Relaxed))),
                None,
            )
        });
    });
    group.finish();
}

#[cfg(feature = "metadata-http")]
criterion_group!(benches, bench_cache, metadata_cache);
#[cfg(not(feature = "metadata-http"))]
criterion_group!(benches, bench_cache);
criterion_main!(benches);
