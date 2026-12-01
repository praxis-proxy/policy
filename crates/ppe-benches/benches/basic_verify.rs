// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What `identity/basic` costs on every request.
//!
//! Basic has no session: the password arrives with every request and is
//! verified every time. This target splits that cost into the parts a request
//! pays, against the `.htpasswd` backend:
//!
//! - `basic/decode`: base64 decode, split, and NFC normalisation of one
//!   `Authorization: Basic` payload.
//! - `basic/lookup`: the index probe, for a known and an unknown user, in a
//!   small and a large directory. The two sizes should read the same.
//! - `basic/verify/<scheme>`: the password check through the directory, on the
//!   blocking pool under its concurrency cap. `hit` verifies the right password
//!   against the user's record; `miss` is an unknown user, which runs the dummy
//!   verify at the directory's single cost profile. The two should read the
//!   same, which is the property that keeps a miss from revealing anything.
//!
//! Hashes are minted in setup at the parameters each case names, so the cost
//! attributable to the work factor is what the verify rows show.

#![allow(
    missing_docs,
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "benchmark harness — Criterion macros + fixture expects"
)]

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use base64::Engine as _;
use criterion::{BatchSize, BenchmarkId, Criterion, SamplingMode, criterion_group, criterion_main};
use praxis_policy_builtins::plugins::identity_basic::directory::CredentialDirectory as _;
use praxis_policy_builtins::plugins::identity_basic::{
    BasicCredential, HtpasswdConfig, HtpasswdDirectory, decode_basic,
};
use praxis_policy_core::host::InitExtensions;
use tokio::runtime::Runtime;

const USER: &str = "alice";
const PASSWORD: &str = "correct horse battery staple";
/// The resolver's default length ceilings for both halves of the credential.
const CEILING: usize = 255;
/// Directory sizes for the lookup rows: the probe should not grow with them.
const DIRECTORY_SIZES: [usize; 2] = [100, 100_000];
/// Twelve raw bytes encode to the sixteen-character salt field sha-crypt caps
/// at, and are a legal argon2 salt.
const SALT: &[u8] = b"saltsaltsalt";

/// A `.htpasswd` file in the temp directory, removed when dropped.
struct TempHtpasswd {
    path: PathBuf,
}

impl TempHtpasswd {
    fn write(contents: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ppe-bench-basic-{}-{n}.htpasswd",
            std::process::id()
        ));
        std::fs::write(&path, contents).expect("the fixture file is writable");
        Self { path }
    }

    /// Open the file as a directory whose refresh never falls due mid-run.
    fn open(&self) -> HtpasswdDirectory {
        let config: HtpasswdConfig = serde_yaml::from_str(&format!(
            "path: {}\nrefresh_secs: 3600\nmax_staleness_secs: 7200\n",
            self.path.display()
        ))
        .expect("the backend config parses");
        HtpasswdDirectory::new(config).expect("the fixture file loads")
    }
}

impl Drop for TempHtpasswd {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The hashing schemes and parameters a verify row is measured at.
#[derive(Clone, Copy)]
enum Hashing {
    Bcrypt(u32),
    Argon2id { memory_kib: u32, time_cost: u32 },
    Sha512Crypt(u32),
}

impl Hashing {
    fn label(self) -> String {
        match self {
            Self::Bcrypt(cost) => format!("bcrypt_cost_{cost}"),
            Self::Argon2id {
                memory_kib,
                time_cost,
            } => format!("argon2id_m{memory_kib}_t{time_cost}"),
            Self::Sha512Crypt(rounds) => format!("sha512crypt_rounds_{rounds}"),
        }
    }

    fn mint(self, password: &str) -> String {
        match self {
            Self::Bcrypt(cost) => bcrypt::hash(password, cost).expect("bcrypt mints"),
            Self::Argon2id {
                memory_kib,
                time_cost,
            } => {
                use argon2::PasswordHasher as _;
                let params = argon2::Params::new(memory_kib, time_cost, 1, None)
                    .expect("argon2 accepts these parameters");
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                    .hash_password_with_salt(password.as_bytes(), SALT)
                    .expect("argon2 mints")
                    .to_string()
            },
            Self::Sha512Crypt(rounds) => {
                use sha_crypt::PasswordHasher as _;
                let params = sha_crypt::Params::new(rounds).expect("sha-crypt accepts the rounds");
                sha_crypt::ShaCrypt::new(sha_crypt::Algorithm::Sha512Crypt, params)
                    .hash_password_with_salt(password.as_bytes(), SALT)
                    .expect("sha-crypt mints")
                    .to_string()
            },
        }
    }
}

/// Measured at what operators actually deploy: bcrypt at the common floor and
/// the common recommendation, argon2id at the OWASP minimum, and sha512crypt
/// at the glibc default and a hardened count.
const SCHEMES: [Hashing; 5] = [
    Hashing::Bcrypt(10),
    Hashing::Bcrypt(12),
    Hashing::Argon2id {
        memory_kib: 19_456,
        time_cost: 2,
    },
    Hashing::Sha512Crypt(5_000),
    Hashing::Sha512Crypt(100_000),
];

/// The base64 payload of an `Authorization: Basic` header, after the scheme.
fn payload(user_id: &str, password: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("{user_id}:{password}"))
}

fn credential(user_id: &str, password: &str) -> BasicCredential {
    decode_basic(payload(user_id, password), CEILING, CEILING).expect("the credential decodes")
}

fn decode(c: &mut Criterion) {
    let mut group = c.benchmark_group("basic");
    group
        .sampling_mode(SamplingMode::Flat)
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(3))
        .sample_size(100);

    let encoded = payload(USER, PASSWORD);
    group.bench_function("decode", |b| {
        b.iter_batched(
            || encoded.clone(),
            |encoded| black_box(decode_basic(encoded, CEILING, CEILING).expect("decodes")),
            BatchSize::SmallInput,
        );
    });

    group.finish();
}

fn lookup(c: &mut Criterion) {
    let rt = Runtime::new().expect("tokio runtime");
    let services = InitExtensions::new();
    let mut group = c.benchmark_group("basic/lookup");
    group
        .sampling_mode(SamplingMode::Flat)
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(3))
        .sample_size(100);

    // One hash shared by every line: the probe never runs it, and a directory
    // must hold one cost profile anyway. The cheapest cost keeps setup short.
    let hash = Hashing::Bcrypt(4).mint(PASSWORD);
    let known = credential(USER, PASSWORD);
    let unknown = credential("nobody", PASSWORD);
    let (known, unknown, services) = (&known, &unknown, &services);

    for size in DIRECTORY_SIZES {
        let mut contents = format!("{USER}:{hash}\n");
        for n in 1..size {
            contents.push_str(&format!("user-{n}:{hash}\n"));
        }
        let file = TempHtpasswd::write(&contents);
        let directory = file.open();
        assert_eq!(directory.len(), size, "every fixture line loads");
        let directory = &directory;

        group.bench_with_input(BenchmarkId::new("hit", size), &size, |b, _| {
            b.to_async(&rt).iter(|| async move {
                let record = directory.lookup(known, services).await.expect("answers");
                black_box(record.expect("the user is known"));
            });
        });
        group.bench_with_input(BenchmarkId::new("miss", size), &size, |b, _| {
            b.to_async(&rt).iter(|| async move {
                let record = directory.lookup(unknown, services).await.expect("answers");
                assert!(record.is_none(), "the user is unknown");
            });
        });
    }

    group.finish();
}

fn verify(c: &mut Criterion) {
    let rt = Runtime::new().expect("tokio runtime");
    let services = InitExtensions::new();
    let known = credential(USER, PASSWORD);
    let unknown = credential("nobody", PASSWORD);
    let (known, unknown, services) = (&known, &unknown, &services);

    for scheme in SCHEMES {
        let file = TempHtpasswd::write(&format!("{USER}:{}\n", scheme.mint(PASSWORD)));
        let directory = file.open();
        let record = rt
            .block_on(directory.lookup(known, services))
            .expect("answers")
            .expect("the user is known");
        let (directory, record) = (&directory, &record);

        // Pin the fixture before timing it: a hit that fails, or a miss that
        // passes, would be measuring a different path.
        assert!(
            rt.block_on(directory.verify(Some(record), known, services))
                .expect("verifies"),
            "the right password verifies"
        );
        assert!(
            !rt.block_on(directory.verify(None, unknown, services))
                .expect("verifies"),
            "an unknown user never verifies"
        );

        let mut group = c.benchmark_group(format!("basic/verify/{}", scheme.label()));
        // Slow per iteration by design, so fewer samples over a longer window.
        group
            .sampling_mode(SamplingMode::Flat)
            .warm_up_time(Duration::from_secs(1))
            .measurement_time(Duration::from_secs(5))
            .sample_size(10);

        group.bench_function("hit", |b| {
            b.to_async(&rt).iter(|| async move {
                let verdict = directory.verify(Some(record), known, services).await;
                black_box(verdict.expect("verifies"));
            });
        });
        group.bench_function("miss", |b| {
            b.to_async(&rt).iter(|| async move {
                let verdict = directory.verify(None, unknown, services).await;
                black_box(verdict.expect("verifies"));
            });
        });

        group.finish();
    }
}

criterion_group!(benches, decode, lookup, verify);
criterion_main!(benches);
