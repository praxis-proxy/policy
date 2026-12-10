// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The hash indexed file backend: what it accepts, what it refuses, and what
//! a reload does to the running index.

use crate::support::{RecordFile, denial_code, file_config, hash, resolve_with_header, resolver};

use praxis_policy_builtins::plugins::identity_api_key::{
    DirectoryError, FileDirectory, FileDirectoryConfig, KeyDirectory as _, PresentedKey,
};

/// How long a held task is watched for, to show it is waiting rather than done.
///
/// Bounded observation, not a deadline the work races: the task cannot finish
/// until the test releases what it is held on, so the probe need only be long
/// enough for the other tasks to run, and every passing run waits it out.
const PENDING_PROBE: std::time::Duration = std::time::Duration::from_millis(200); // 200 ms

/// The longest a request-path lookup may wait on a reload: the file backend's
/// `RELOAD_WAIT`, which is private to it.
const REQUEST_PATH_RELOAD_WAIT: std::time::Duration = std::time::Duration::from_secs(2); // 2 s

/// Scheduling slack allowed on top of [`REQUEST_PATH_RELOAD_WAIT`].
///
/// Large enough for a loaded CI host, and well short of a wait that doubled.
const RELOAD_WAIT_SLACK: std::time::Duration = std::time::Duration::from_millis(1_500); // 1.5 s

/// The file backend reads no host services, so an empty carrier is honest
/// about what it needs: nothing here should make a deployment declare
/// `perform_http`.
fn no_services() -> praxis_policy_core::host::InitExtensions {
    praxis_policy_core::host::InitExtensions::new()
}

fn config_for(path: &str) -> FileDirectoryConfig {
    serde_yaml::from_str(&format!("path: {path}")).expect("the backend config parses")
}

#[tokio::test]
async fn a_known_credential_resolves_and_an_unknown_one_denies() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n    groups: [reader]\n",
        hash("sk-oai-secret")
    ));
    let resolver = resolver(file_config(file.path(), None)).expect("the config builds");

    let known = resolve_with_header(&resolver, "sk-oai-secret").await;
    assert!(
        denial_code(&known).is_none(),
        "a credential in the file must resolve"
    );

    let unknown = resolve_with_header(&resolver, "sk-oai-nope").await;
    assert_eq!(denial_code(&unknown).as_deref(), Some("auth.key_unknown"));
}

/// The file holds digests. A file that leaks must not hand over credentials,
/// so a record carrying the key itself has to be refused rather than hashed
/// on the operator's behalf.
#[test]
fn a_record_whose_hash_is_not_a_digest_fails_at_load() {
    let file = RecordFile::write("keys:\n  - hash: \"sk-oai-secret\"\n    user: alice\n");

    let error =
        resolver(file_config(file.path(), None)).expect_err("a plaintext key must not load");

    assert!(
        error.contains("no `<algorithm>:` prefix"),
        "the error must name the problem: {error}"
    );
    assert!(
        !error.contains("sk-oai-secret"),
        "a rejected plaintext key must not be copied into diagnostics: {error}"
    );
}

#[test]
fn a_digest_of_the_wrong_length_fails_at_load() {
    let file = RecordFile::write("keys:\n  - hash: \"sha256:abcd\"\n    user: alice\n");

    let error = resolver(file_config(file.path(), None)).expect_err("a short digest must not load");

    assert!(
        error.contains("64 hex characters"),
        "the error must say what is wrong: {error}"
    );
    assert!(!error.contains("sha256:abcd"), "got: {error}");
}

/// Two records for one credential have no coherent answer, and picking either
/// silently would hand one caller the other's identity.
#[test]
fn two_records_sharing_a_hash_fail_at_load() {
    let digest = hash("sk-oai-secret");
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{digest}\"\n    user: alice\n  - hash: \"{digest}\"\n    user: bob\n"
    ));

    let error = resolver(file_config(file.path(), None)).expect_err("a duplicate must not load");

    assert!(
        error.contains("same hash"),
        "the error must name the duplicate: {error}"
    );
}

/// An authored digest in upper case matches a credential hashed at runtime.
#[tokio::test]
async fn an_uppercase_digest_matches() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n",
        hash("sk-oai-secret").to_uppercase()
    ));
    let resolver = resolver(file_config(file.path(), None)).expect("the config builds");

    let result = resolve_with_header(&resolver, "sk-oai-secret").await;

    assert!(
        denial_code(&result).is_none(),
        "digest comparison must not be case sensitive"
    );
}

/// A reload that fails leaves the running records serving. Emptying the index
/// on a transient read error turns a blip into an authentication outage.
#[tokio::test]
async fn a_failed_reload_keeps_the_previous_records() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n",
        hash("sk-oai-secret")
    ));
    let directory = FileDirectory::new(config_for(file.path())).expect("the file loads");
    assert_eq!(directory.len(), 1);

    file.rewrite("keys: [ this is not a record list");
    let error = directory
        .reload()
        .expect_err("a malformed file must fail the reload");

    assert!(
        error.contains("parsing"),
        "the error must name the parse: {error}"
    );
    assert_eq!(
        directory.len(),
        1,
        "the previous index must still be serving"
    );
    let found = directory
        .lookup(&PresentedKey::new(&b"sk-oai-secret"[..]), &no_services())
        .await
        .expect("a lookup against the kept index still answers");
    assert!(
        found.is_some(),
        "the credential loaded before the failed reload still resolves"
    );
}

/// A successful reload publishes the new set, which is what makes the refresh
/// interval the revocation window.
#[tokio::test]
async fn a_successful_reload_replaces_the_records() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n",
        hash("sk-oai-secret")
    ));
    let directory = FileDirectory::new(config_for(file.path())).expect("the file loads");

    file.rewrite("keys: []\n");
    directory.reload().expect("an empty record list is valid");

    assert!(directory.is_empty(), "the revoked record must be gone");
    let found = directory
        .lookup(&PresentedKey::new(&b"sk-oai-secret"[..]), &no_services())
        .await
        .expect("the lookup answers");
    assert!(found.is_none(), "a revoked credential must stop resolving");
}

/// The revocation window in action. Reloading is driven by a lookup finding
/// the set due, not by a timer, because a spawned ticker binds to whichever
/// runtime called `initialize` and a host that drives async init on a
/// short-lived runtime has it cancelled before it ticks once.
#[tokio::test]
async fn a_lookup_past_the_interval_reloads_and_a_revoked_record_stops_resolving() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n",
        hash("sk-oai-secret")
    ));
    // Zero seconds: every lookup finds the set due, which is the reload path
    // under test without a sleep in it.
    let directory = FileDirectory::new(
        serde_yaml::from_str(&format!("path: {}\nrefresh_secs: 0", file.path()))
            .expect("the backend config parses"),
    )
    .expect("the file loads");

    assert!(
        directory
            .lookup(&PresentedKey::new(&b"sk-oai-secret"[..]), &no_services())
            .await
            .expect("the lookup answers")
            .is_some(),
        "the credential resolves before it is revoked"
    );

    file.rewrite("keys: []\n");

    assert!(
        directory
            .lookup(&PresentedKey::new(&b"sk-oai-secret"[..]), &no_services())
            .await
            .expect("the lookup answers")
            .is_none(),
        "a lookup past the interval must pick up the revocation without a restart"
    );
}

/// With no interval the set is read once. An operator who configured no window
/// gets none, rather than one that happens to be however often requests arrive.
#[tokio::test]
async fn without_an_interval_a_lookup_does_not_reload() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n",
        hash("sk-oai-secret")
    ));
    let directory = FileDirectory::new(config_for(file.path())).expect("the file loads");

    file.rewrite("keys: []\n");

    assert!(
        directory
            .lookup(&PresentedKey::new(&b"sk-oai-secret"[..]), &no_services())
            .await
            .expect("the lookup answers")
            .is_some(),
        "with no refresh configured the startup records keep serving"
    );
}

/// Serving stale records is right for a blip and wrong forever. Past the
/// ceiling the backend says it cannot answer, so requests deny as a directory
/// failure rather than as unknown credentials.
#[tokio::test]
async fn past_the_staleness_ceiling_a_lookup_reports_a_directory_failure() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n",
        hash("sk-oai-secret")
    ));
    let directory = FileDirectory::new(
        serde_yaml::from_str(&format!(
            "path: {}\nrefresh_secs: 0\nmax_staleness_secs: 0",
            file.path()
        ))
        .expect("the backend config parses"),
    )
    .expect("the file loads");

    // The reload this lookup triggers fails, so the records stay as loaded and
    // keep ageing past a ceiling of zero. Long enough only to put the clock
    // past that ceiling: the check is `staleness > 0s`, so a sub-millisecond
    // test would be reading its own timing.
    file.rewrite("keys: [ not a record list");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    let error = directory
        .lookup(&PresentedKey::new(&b"sk-oai-secret"[..]), &no_services())
        .await
        .expect_err("past the ceiling the backend must not answer");

    assert!(
        matches!(error, DirectoryError::Unavailable(_)),
        "staleness is an availability failure, not a malformed answer: {error:?}"
    );
}

/// A ceiling below the interval would deny before the first reload was due.
#[test]
fn a_ceiling_below_the_interval_fails_at_config_load() {
    let file = RecordFile::write("keys: []\n");
    let mut config = file_config(file.path(), None);
    config["provider"]["refresh_secs"] = serde_json::json!(60);
    config["provider"]["max_staleness_secs"] = serde_json::json!(30);

    let error = resolver(config).expect_err("an incoherent pair must not build");

    assert!(
        error.contains("below `refresh_secs`"),
        "the error must name the pair: {error}"
    );
}

/// A ceiling with nothing reloading would deny every request once it passed.
#[test]
fn a_ceiling_without_an_interval_fails_at_config_load() {
    let file = RecordFile::write("keys: []\n");
    let mut config = file_config(file.path(), None);
    config["provider"]["max_staleness_secs"] = serde_json::json!(30);

    let error = resolver(config).expect_err("a ceiling with no interval must not build");

    assert!(
        error.contains("needs `refresh_secs`"),
        "the error must say what is missing: {error}"
    );
}

/// Readers see one index or the next, never a half-built one.
///
/// The index is published by swapping a whole `Arc`, so this is an invariant of
/// the design rather than of the timing. Exercised under real parallelism
/// anyway, because "no reader can observe a partial map" is the kind of claim
/// that is easy to argue from the code and easy to break in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readers_never_observe_a_partial_index_during_a_reload() {
    // `stable` is in every version of the file, so a lookup that ever misses it
    // saw a state neither version contained. `churned` is added and removed to
    // keep each reload doing real work.
    let stable = hash("sk-oai-stable");
    let churned = hash("sk-oai-churned");
    let with_both = format!(
        "keys:\n  - hash: \"{stable}\"\n    user: alice\n  - hash: \"{churned}\"\n    user: bob\n"
    );
    let stable_only = format!("keys:\n  - hash: \"{stable}\"\n    user: alice\n");

    let file = std::sync::Arc::new(RecordFile::write(&with_both));
    let directory =
        std::sync::Arc::new(FileDirectory::new(config_for(file.path())).expect("the file loads"));

    let writer = {
        let file = std::sync::Arc::clone(&file);
        let directory = std::sync::Arc::clone(&directory);
        tokio::spawn(async move {
            for round in 0..200 {
                let contents = if round % 2 == 0 {
                    &stable_only
                } else {
                    &with_both
                };
                file.rewrite(contents);
                directory.reload().expect("both versions are valid records");
                tokio::task::yield_now().await;
            }
        })
    };

    let readers: Vec<_> = std::iter::repeat_with(|| {
        let directory = std::sync::Arc::clone(&directory);
        tokio::spawn(async move {
            for _ in 0..500 {
                let found = directory
                    .lookup(&PresentedKey::new(&b"sk-oai-stable"[..]), &no_services())
                    .await
                    .expect("the lookup answers");
                assert!(
                    found.is_some(),
                    "a record present in every version must never be missed"
                );

                let absent = directory
                    .lookup(
                        &PresentedKey::new(&b"sk-oai-never-issued"[..]),
                        &no_services(),
                    )
                    .await
                    .expect("the lookup answers");
                assert!(
                    absent.is_none(),
                    "a record in no version must never be found"
                );
                tokio::task::yield_now().await;
            }
        })
    })
    .take(4)
    .collect();

    writer.await.expect("the writer finishes");
    for reader in readers {
        reader.await.expect("the readers finish");
    }
}

/// The backend's own storage fields are not subject attributes. `hash` in
/// particular is what a hash indexed directory matches on, and
/// `subject.claim.<name>` is a legal assertion source, so a record leaving it
/// in the bag would let an operator render a credential equivalent upstream.
#[tokio::test]
async fn the_hash_and_expiry_never_reach_the_record_fields() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    expires_at: 2099-01-01T00:00:00Z\n    user: alice\n    tenant: acme\n",
        hash("sk-oai-secret")
    ));
    let directory = FileDirectory::new(config_for(file.path())).expect("the file loads");

    let record = directory
        .lookup(&PresentedKey::new(&b"sk-oai-secret"[..]), &no_services())
        .await
        .expect("the lookup answers")
        .expect("the credential is known");

    assert!(
        !record.fields.contains_key("hash"),
        "the digest must not be projectable"
    );
    assert!(
        !record.fields.contains_key("expires_at"),
        "expiry is lifecycle, not an attribute"
    );
    assert!(
        record.fields.contains_key("tenant"),
        "an authored attribute must survive"
    );
}

/// The index names one algorithm, so a digest computed with another cannot be
/// matched and is a config fault rather than a credential that never resolves.
#[test]
fn a_digest_from_another_algorithm_fails_at_load() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"sha512:{}\"\n    user: alice\n",
        "a".repeat(64)
    ));

    let error =
        resolver(file_config(file.path(), None)).expect_err("a sha512 digest must not load");

    assert!(
        error.contains("configured 'sha256' index"),
        "the error must name the expected algorithm: {error}"
    );
    assert!(!error.contains("sha512"), "got: {error}");
}

/// Before the interval elapses the file is not re-read, so the revocation
/// window is the interval rather than however often requests arrive.
#[tokio::test]
async fn a_lookup_inside_the_interval_does_not_reload() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n",
        hash("sk-oai-secret")
    ));
    let directory = FileDirectory::new(
        serde_yaml::from_str(&format!("path: {}\nrefresh_secs: 3600", file.path()))
            .expect("the backend config parses"),
    )
    .expect("the file loads");

    file.rewrite("keys: []\n");

    assert!(
        directory
            .lookup(&PresentedKey::new(&b"sk-oai-secret"[..]), &no_services())
            .await
            .expect("the lookup answers")
            .is_some(),
        "inside the interval the startup records keep serving"
    );
}

#[test]
fn the_backend_names_itself() {
    let file = RecordFile::write("keys: []\n");
    let directory = FileDirectory::new(config_for(file.path())).expect("the file loads");

    assert_eq!(directory.kind(), "file");
}

#[test]
fn a_due_reload_runs_on_the_blocking_pool_not_the_async_worker() {
    let runtime = single_blocking_thread_runtime();

    runtime.block_on(async {
        let file = RecordFile::write(&format!(
            "keys:\n  - hash: \"{}\"\n    user: alice\n",
            hash("sk-oai-secret")
        ));
        let directory = FileDirectory::new(
            serde_yaml::from_str(&format!("path: {}\nrefresh_secs: 0", file.path()))
                .expect("the backend config parses"),
        )
        .expect("the file loads");
        let presented = PresentedKey::new(&b"sk-oai-secret"[..]);
        let services = no_services();

        let (squatter, release) = occupy_the_blocking_pool();

        let mut due = Box::pin(directory.lookup(&presented, &services));
        let first_poll = futures::poll!(&mut due);
        assert!(
            first_poll.is_pending(),
            "the lookup that claims the due refresh must suspend on a queued blocking task. \
             Reading and parsing the file inline would let this first poll run to completion \
             on the async worker, stalling every other task on it for the whole read"
        );

        drop(release);
        squatter.await.expect("the squatting task completes");

        let found = due.await.expect("the lookup answers");
        assert!(
            found.is_some(),
            "moving the reload off the worker must not change the answer"
        );
        assert_eq!(
            directory.reload_attempts(),
            1,
            "the slot claim stays on the async side, so a due lookup records one reload attempt"
        );
    });
}

#[test]
fn a_burst_after_an_idle_period_past_the_ceiling_waits_for_the_reload() {
    let runtime = single_blocking_thread_runtime();

    runtime.block_on(async {
        let file = RecordFile::write(&format!(
            "keys:\n  - hash: \"{}\"\n    user: alice\n",
            hash("sk-oai-alice")
        ));
        let directory = std::sync::Arc::new(
            FileDirectory::new(
                serde_yaml::from_str(&format!(
                    "path: {}\nrefresh_secs: 1\nmax_staleness_secs: 2",
                    file.path()
                ))
                .expect("the backend config parses"),
            )
            .expect("the file loads"),
        );

        tokio::time::sleep(std::time::Duration::from_millis(2_200)).await;
        file.rewrite(&format!(
            "keys:\n  - hash: \"{}\"\n    user: alice\n  - hash: \"{}\"\n    user: bob\n",
            hash("sk-oai-alice"),
            hash("sk-oai-bob")
        ));

        let (squatter, release) = occupy_the_blocking_pool();

        let mut set = tokio::task::JoinSet::new();
        for _ in 0..16_u32 {
            let directory = std::sync::Arc::clone(&directory);
            set.spawn(async move {
                directory
                    .lookup(&PresentedKey::new(&b"sk-oai-bob"[..]), &no_services())
                    .await
                    .map(|found| found.is_some())
            });
        }

        let while_held = tokio::time::timeout(PENDING_PROBE, set.join_next()).await;
        let reloads_while_held = directory.reload_attempts();

        drop(release);
        squatter.await.expect("the squatting task completes");

        assert!(
            matches!(while_held, Err(tokio::time::error::Elapsed { .. })),
            "with the reload held off the blocking pool, no lookup in the burst may answer: past \
             the ceiling each one waits for the in-flight reload rather than denying against the \
             old records, got {while_held:?}"
        );
        assert_eq!(
            reloads_while_held, 1,
            "the first lookup claims the slot and queues the one reload, and the rest wait on it \
             rather than start their own"
        );

        let mut outcomes = Vec::new();
        while let Some(joined) = set.join_next().await {
            outcomes.push(joined.expect("the lookup task completes"));
        }
        assert!(
            outcomes.len() == 16 && outcomes.iter().all(|outcome| matches!(outcome, Ok(true))),
            "once the reload publishes, every waiting lookup must answer from it: bob exists only \
             in the rewritten file, so a lookup answering from the old records would miss, and \
             one that denied would be a directory failure: {outcomes:?}"
        );
        assert_eq!(
            directory.reload_attempts(),
            1,
            "the waiting lookups must share the one reload rather than each run their own"
        );
    });
}

#[test]
fn a_stalled_reload_past_the_ceiling_denies_rather_than_hanging() {
    let runtime = single_blocking_thread_runtime();

    runtime.block_on(async {
        let file = RecordFile::write(&format!(
            "keys:\n  - hash: \"{}\"\n    user: alice\n",
            hash("sk-oai-alice")
        ));
        let directory = std::sync::Arc::new(
            FileDirectory::new(
                serde_yaml::from_str(&format!(
                    "path: {}\nrefresh_secs: 1\nmax_staleness_secs: 1",
                    file.path()
                ))
                .expect("the backend config parses"),
            )
            .expect("the file loads"),
        );

        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;

        let (squatter, release) = occupy_the_blocking_pool();

        let started = std::time::Instant::now();
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..4_u32 {
            let directory = std::sync::Arc::clone(&directory);
            set.spawn(async move {
                directory
                    .lookup(&PresentedKey::new(&b"sk-oai-alice"[..]), &no_services())
                    .await
                    .map(|found| found.is_some())
            });
        }
        let outcomes = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let mut outcomes = Vec::new();
            while let Some(joined) = set.join_next().await {
                outcomes.push(joined.expect("the lookup task completes"));
            }
            outcomes
        })
        .await;
        let waited = started.elapsed();
        let reloads_while_held = directory.reload_attempts();

        file.rewrite(&format!(
            "keys:\n  - hash: \"{}\"\n    user: alice\n  - hash: \"{}\"\n    user: bob\n",
            hash("sk-oai-alice"),
            hash("sk-oai-bob")
        ));
        drop(release);
        squatter.await.expect("the squatting task completes");

        let outcomes = outcomes
            .expect("every lookup must answer within its bound rather than queue on the reload");
        assert!(
            waited <= REQUEST_PATH_RELOAD_WAIT.saturating_add(RELOAD_WAIT_SLACK),
            "a lookup waits at most {REQUEST_PATH_RELOAD_WAIT:?} on a stalled reload, so all four \
             answer within it plus scheduling slack: {waited:?}"
        );
        assert!(
            outcomes
                .iter()
                .all(|outcome| matches!(outcome, Err(DirectoryError::Unavailable(_)))),
            "past the ceiling with no replacement published, each lookup reports a directory \
             failure: {outcomes:?}"
        );
        assert_eq!(
            reloads_while_held, 1,
            "the stalled reload keeps the refresh slot, so the lookups that gave up started no \
             duplicate read"
        );

        let mut published = false;
        for _ in 0..50_u32 {
            if directory.len() == 2 {
                published = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            published,
            "once released, the stalled reload itself publishes the rewritten file: nothing here \
             starts another reload, so the second record can only come from that task"
        );
    });
}

#[tokio::test]
async fn a_lookup_whose_reload_fails_past_the_ceiling_reads_the_file_once() {
    let file = RecordFile::write(&format!(
        "keys:\n  - hash: \"{}\"\n    user: alice\n",
        hash("sk-oai-secret")
    ));
    let directory = FileDirectory::new(
        serde_yaml::from_str(&format!(
            "path: {}\nrefresh_secs: 0\nmax_staleness_secs: 0",
            file.path()
        ))
        .expect("the backend config parses"),
    )
    .expect("the file loads");

    file.rewrite("keys: [ not a record list");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    let outcome = directory
        .lookup(&PresentedKey::new(&b"sk-oai-secret"[..]), &no_services())
        .await;

    assert!(
        matches!(outcome, Err(DirectoryError::Unavailable(_))),
        "the failed reload must leave the records past the ceiling, or the lookup never reaches \
         the repeated due check: {outcome:?}"
    );
    assert_eq!(
        directory.reload_attempts(),
        1,
        "with a zero interval a failed reload is due again at once, but the lookup that ran it \
         must deny rather than read and parse the same file a second time"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_reloads_read_parse_and_publish_one_at_a_time() {
    let records: String = (0..2_000_u32)
        .map(|n| {
            format!(
                "  - hash: \"{}\"\n    user: user-{n}\n",
                hash(&format!("sk-oai-{n}"))
            )
        })
        .collect();
    let file = RecordFile::write(&format!("keys:\n{records}"));
    let directory =
        std::sync::Arc::new(FileDirectory::new(config_for(file.path())).expect("the file loads"));

    let reloads: Vec<_> = std::iter::repeat_with(|| {
        let directory = std::sync::Arc::clone(&directory);
        tokio::task::spawn_blocking(move || {
            for _ in 0..5_u32 {
                directory.reload().expect("the records stay valid");
            }
        })
    })
    .take(8)
    .collect();
    for reload in reloads {
        reload.await.expect("the reload task completes");
    }

    assert_eq!(
        directory.peak_concurrent_reloads(),
        1,
        "reloads must read, parse and publish one at a time: two that overlap can read opposite \
         sides of a file replacement and publish in reverse order, restoring a revoked record \
         and stamping it fresh"
    );
    assert_eq!(
        directory.len(),
        2_000,
        "every reload published the whole file"
    );
}

/// A current-thread runtime with exactly one blocking thread, so a test can
/// occupy it and prove a reload waits for it rather than running inline.
fn single_blocking_thread_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_time()
        .build()
        .expect("the test runtime builds")
}

/// Hold the runtime's only blocking thread until the returned sender drops.
///
/// Returns once the thread is occupied, so a `spawn_blocking` queued after
/// this call is provably unstarted rather than merely unfinished.
///
/// The release is a channel rather than a barrier because a failing assertion
/// unwinds out of `block_on`, and dropping the runtime then waits for the
/// blocking pool to drain. Unwinding drops the sender, which ends the `recv`
/// and lets the thread go instead of hanging the test.
fn occupy_the_blocking_pool() -> (tokio::task::JoinHandle<()>, std::sync::mpsc::Sender<()>) {
    let occupied = std::sync::Arc::new(std::sync::Barrier::new(2));
    let (release, released) = std::sync::mpsc::channel::<()>();
    let squatter = {
        let occupied = std::sync::Arc::clone(&occupied);
        tokio::task::spawn_blocking(move || {
            occupied.wait();
            let _ = released.recv();
        })
    };
    occupied.wait();

    (squatter, release)
}
