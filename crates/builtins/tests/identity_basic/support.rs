// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Test utilities for Basic credential and directory cases.

use praxis_policy_builtins::plugins::identity_basic::ShaCryptVariant;
use praxis_policy_builtins::plugins::identity_basic::credential::{
    BasicCredential, CredentialLocation, DecodeError, decode_basic,
};
use praxis_policy_core::extensions::raw_credentials::Credential;
use praxis_policy_core::identity::credential::ExtractionError;

/// The default credential length ceiling for test utilities.
pub const CEILING: usize = 255;

/// An `Authorization: Basic` gate, as the plugin configures one.
pub fn gate() -> CredentialLocation {
    CredentialLocation::new(
        Credential::Header {
            name: "Authorization".to_owned(),
        },
        Some("Basic ".to_owned()),
    )
}

/// Which phase rejected a header, and with which exact reason.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// The shared gate refused the header before decoding began.
    Extraction(ExtractionError),

    /// The gate produced a payload and the RFC 7617 decode refused it.
    Decode(DecodeError),
}

impl Failure {
    /// Whether this is a decode-phase rejection of any kind.
    pub fn is_decode(&self) -> bool {
        matches!(self, Self::Decode(_))
    }
}

/// Extract and decode a header, preserving the phase and reason of rejection.
pub fn extract_and_decode(header: &str) -> Result<BasicCredential, Failure> {
    extract_and_decode_with(header, CEILING, CEILING)
}

/// Extract and decode a header with explicit length ceilings.
pub fn extract_and_decode_with(
    header: &str,
    max_user_id: usize,
    max_password: usize,
) -> Result<BasicCredential, Failure> {
    let location = gate();
    let headers =
        std::collections::HashMap::from([("authorization".to_owned(), header.to_owned())]);
    let raw = location.raw(&headers, None).map_err(Failure::Extraction)?;
    decode_basic(raw, max_user_id, max_password).map_err(Failure::Decode)
}

/// An argon2 record at the given parameters, minted rather than checked in.
///
/// Minted because a checked-in PHC string can only be parsed: its digest
/// matches no password anyone knows, so it cannot prove a verify.
pub fn argon2_at(memory_kib: u32, time_cost: u32, password: &str) -> String {
    use argon2::PasswordHasher as _;

    let params = argon2::Params::new(memory_kib, time_cost, 1, None)
        .expect("argon2 accepts these parameters");
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_with_salt(password.as_bytes(), b"saltsaltsalt")
        .expect("argon2 mints with a legal salt")
        .to_string()
}

/// One `.htpasswd` line: a user-id and a freshly minted argon2 hash.
pub fn argon2_line(user_id: &str, password: &str, memory_kib: u32, time_cost: u32) -> String {
    format!("{user_id}:{}", argon2_at(memory_kib, time_cost, password))
}

/// A sha-crypt record at the given variant and rounds, minted rather than
/// checked in.
///
/// Minted for the same reason as the argon2 helper: a checked-in digest
/// matches no password anyone knows, so it cannot prove a verify.
pub fn sha_crypt_at(variant: ShaCryptVariant, rounds: u32, password: &str) -> String {
    // Twelve raw bytes, not sixteen: the hasher base64-encodes whatever it is
    // given before hashing, so a 16-byte salt would land as a 22-character
    // field and exceed the format's 16-character cap. Twelve encodes to
    // exactly sixteen, which is the width every published `$5$`/`$6$` vector
    // carries.
    sha_crypt_salted(variant, rounds, password, b"saltsaltsalt")
}

/// A sha-crypt hash minted over `raw_salt`, which the hasher base64-encodes
/// into the salt field: six raw bytes make an eight-character salt.
pub fn sha_crypt_salted(
    variant: ShaCryptVariant,
    rounds: u32,
    password: &str,
    raw_salt: &[u8],
) -> String {
    use sha_crypt::PasswordHasher as _;

    let algorithm = match variant {
        ShaCryptVariant::Sha256 => sha_crypt::Algorithm::Sha256Crypt,
        ShaCryptVariant::Sha512 => sha_crypt::Algorithm::Sha512Crypt,
        _ => panic!("the fixture covers only the two sha-crypt variants"),
    };
    let params = sha_crypt::Params::new(rounds).expect("sha-crypt accepts these rounds");

    sha_crypt::ShaCrypt::new(algorithm, params)
        .hash_password_with_salt(password.as_bytes(), raw_salt)
        .expect("sha-crypt mints with a legal salt")
        .to_string()
}

/// One `.htpasswd` line: a user-id and a freshly minted sha-crypt hash.
pub fn sha_crypt_line(
    user_id: &str,
    password: &str,
    variant: ShaCryptVariant,
    rounds: u32,
) -> String {
    format!("{user_id}:{}", sha_crypt_at(variant, rounds, password))
}

/// Base64 of a raw credential, for building the malformed cases.
pub fn b64(raw: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(raw)
}

/// The error from decoding a header that must not decode.
pub fn decode_failure(header: &str) -> Failure {
    match extract_and_decode(header) {
        Ok(_) => panic!("expected this header to be rejected, but it decoded"),
        Err(e) => e,
    }
}

/// Return the rejection reason for a header with explicit length ceilings.
pub fn decode_failure_with(header: &str, max_user_id: usize, max_password: usize) -> Failure {
    match extract_and_decode_with(header, max_user_id, max_password) {
        Ok(_) => panic!("expected this header to be rejected, but it decoded"),
        Err(e) => e,
    }
}

/// Verify a password against a parsed stored hash.
pub fn verify_password(
    hash: &praxis_policy_builtins::plugins::identity_basic::verifier::ParsedHash,
    password: &[u8],
) -> bool {
    let encoded = b64(&[b"u:".as_slice(), password].concat());
    let credential = extract_and_decode_with(&format!("Basic {encoded}"), CEILING, usize::MAX)
        .expect("the fixture credential decodes");
    praxis_policy_builtins::plugins::identity_basic::verifier::verify_credential(hash, &credential)
}

/// A temporary `.htpasswd` file removed when its guard drops.
pub struct HtpasswdFile {
    path: std::path::PathBuf,
}

impl HtpasswdFile {
    /// Write `contents` to a uniquely named file.
    pub fn write(contents: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("ppe-basic-{}-{n}.htpasswd", std::process::id()));
        std::fs::write(&path, contents).expect("the fixture file is writable");
        Self { path }
    }

    /// The path, as the `provider.path` config value wants it.
    pub fn path(&self) -> &str {
        self.path.to_str().expect("the temp path is utf-8")
    }

    /// Atomically replace the contents for reload tests.
    pub fn rewrite(&self, contents: &str) {
        let staging = self.path.with_extension("staging");
        std::fs::write(&staging, contents).expect("the fixture file is writable");
        std::fs::rename(&staging, &self.path).expect("the rename lands");
    }

    /// Delete the file while the guard is still alive, for the
    /// unreadable-path and failed-reload cases.
    pub fn unlink(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for HtpasswdFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A temporary YAML user file removed when its guard drops.
///
/// Separate from [`HtpasswdFile`] only in its extension, so a failure naming
/// the path says which backend's fixture it was.
pub struct UserYamlFile {
    path: std::path::PathBuf,
}

impl UserYamlFile {
    /// Write `contents` to a uniquely named file.
    pub fn write(contents: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("ppe-basic-users-{}-{n}.yaml", std::process::id()));
        std::fs::write(&path, contents).expect("the fixture file is writable");
        Self { path }
    }

    /// The path, as the `provider.path` config value wants it.
    pub fn path(&self) -> &str {
        self.path.to_str().expect("the temp path is utf-8")
    }

    /// Atomically replace the contents for reload tests.
    pub fn rewrite(&self, contents: &str) {
        let staging = self.path.with_extension("staging");
        std::fs::write(&staging, contents).expect("the fixture file is writable");
        std::fs::rename(&staging, &self.path).expect("the rename lands");
    }

    /// Delete the file while the guard is still alive, for the
    /// unreadable-path and failed-reload cases.
    pub fn unlink(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for UserYamlFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A temporary directory removed, with its contents, when its guard drops.
pub struct TempDir {
    path: std::path::PathBuf,
}

impl TempDir {
    /// Create a uniquely named directory whose name starts with `prefix`.
    pub fn create(prefix: &str) -> std::io::Result<Self> {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    /// The directory's path.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A YAML backend config over a fixture path, with a coherent refresh and
/// ceiling.
pub fn user_file_config_for(
    path: &str,
) -> praxis_policy_builtins::plugins::identity_basic::UserFileConfig {
    serde_yaml::from_str(&format!(
        "path: {path}\nrefresh_secs: 30\nmax_staleness_secs: 300\n"
    ))
    .expect("the backend config parses")
}

/// A config block naming the YAML backend at `path`.
pub fn user_file_block(path: &str) -> serde_json::Value {
    serde_json::json!({
        "realm": "ops",
        "credential": { "kind": "header", "name": "Authorization" },
        "provider": {
            "kind": "user_file",
            "path": path,
            "refresh_secs": 30,
            "max_staleness_secs": 300,
        },
    })
}

/// A `HostServices` that offers nothing.
pub fn services() -> praxis_policy_core::host::InitExtensions {
    praxis_policy_core::host::InitExtensions::new()
}

/// A backend config over a fixture path, with a coherent refresh and ceiling.
pub fn config_for(path: &str) -> praxis_policy_builtins::plugins::identity_basic::HtpasswdConfig {
    serde_yaml::from_str(&format!(
        "path: {path}\nrefresh_secs: 30\nmax_staleness_secs: 300\n"
    ))
    .expect("the backend config parses")
}

/// One `.htpasswd` line: a user-id and a freshly minted bcrypt hash.
pub fn bcrypt_line(user_id: &str, password: &str, cost: u32) -> String {
    let hash = bcrypt::hash(password, cost).expect("bcrypt mints at a legal cost");
    format!("{user_id}:{hash}")
}

/// The work factor a `.htpasswd` line's hash parses to.
pub fn cost_profile_of(line: &str) -> praxis_policy_builtins::plugins::identity_basic::CostProfile {
    let (_, stored) = line
        .split_once(':')
        .expect("the fixture line has a separator");
    praxis_policy_builtins::plugins::identity_basic::verifier::parse_hash(
        stored,
        &praxis_policy_builtins::plugins::identity_basic::Limits::default(),
    )
    .expect("the fixture hash parses")
    .profile()
}

/// A credential carrying `plaintext` as its password.
pub fn password(plaintext: &str) -> BasicCredential {
    let encoded = b64(format!("u:{plaintext}").as_bytes());
    extract_and_decode_with(&format!("Basic {encoded}"), CEILING, usize::MAX)
        .expect("the fixture credential decodes")
}

/// A credential for `user_id`, for a directory lookup that reads only the
/// user-id.
pub fn user(user_id: &str) -> BasicCredential {
    let encoded = b64(format!("{user_id}:pw").as_bytes());
    extract_and_decode_with(&format!("Basic {encoded}"), CEILING, usize::MAX)
        .expect("the fixture credential decodes")
}

// -----------------------------------------------------------------------------
// Resolver test utilities
// -----------------------------------------------------------------------------

/// Build a resolver from a `config:` block.
pub fn resolver(
    block: serde_json::Value,
) -> Result<praxis_policy_builtins::plugins::identity_basic::BasicIdentityResolver, String> {
    use praxis_policy_builtins::plugins::identity_basic::{BasicIdentityResolver, KIND};
    use praxis_policy_core::plugin::PluginConfig;

    BasicIdentityResolver::new(PluginConfig {
        name: "basic-auth".into(),
        kind: KIND.into(),
        hooks: vec!["identity.resolve".to_owned()],
        config: Some(block),
        ..Default::default()
    })
    .map_err(|e| e.to_string())
}

/// A config block naming the `.htpasswd` backend at `path`.
pub fn htpasswd_block(path: &str) -> serde_json::Value {
    serde_json::json!({
        "realm": "ops",
        "credential": { "kind": "header", "name": "Authorization" },
        "provider": {
            "kind": "htpasswd",
            "path": path,
            "refresh_secs": 30,
            "max_staleness_secs": 300,
        },
    })
}

/// The `Authorization: Basic` header value for a user-id and password.
pub fn basic_header(user_id: &str, plaintext: &str) -> String {
    format!("Basic {}", b64(format!("{user_id}:{plaintext}").as_bytes()))
}

/// Run the resolver against a request carrying `value` in `Authorization`.
pub async fn resolve_with_header(
    resolver: &praxis_policy_builtins::plugins::identity_basic::BasicIdentityResolver,
    value: &str,
) -> praxis_policy_core::hooks::trait_def::PluginResult<praxis_policy_core::identity::IdentityPayload>
{
    resolve(
        resolver,
        std::collections::HashMap::from([("authorization".to_owned(), value.to_owned())]),
    )
    .await
}

/// Run the resolver against a request carrying `headers`.
pub async fn resolve(
    resolver: &praxis_policy_builtins::plugins::identity_basic::BasicIdentityResolver,
    headers: std::collections::HashMap<String, String>,
) -> praxis_policy_core::hooks::trait_def::PluginResult<praxis_policy_core::identity::IdentityPayload>
{
    use praxis_policy_core::identity::{IdentityPayload, TokenSource};

    let payload = IdentityPayload::new("", TokenSource::Basic).with_headers(headers);
    resolve_with_payload(resolver, &payload).await
}

/// Run the resolver against a payload another handler already contributed to,
/// which is how the executor threads a chain.
pub async fn resolve_with_payload(
    resolver: &praxis_policy_builtins::plugins::identity_basic::BasicIdentityResolver,
    payload: &praxis_policy_core::identity::IdentityPayload,
) -> praxis_policy_core::hooks::trait_def::PluginResult<praxis_policy_core::identity::IdentityPayload>
{
    use praxis_policy_builtins::plugins::identity_basic::BasicIdentityResolver;
    use praxis_policy_core::context::PluginContext;
    use praxis_policy_core::hooks::payload::Extensions;
    use praxis_policy_core::hooks::trait_def::HookHandler;
    use praxis_policy_core::identity::IdentityHook;

    let ext = Extensions::default();
    let mut ctx = PluginContext::default();
    <BasicIdentityResolver as HookHandler<IdentityHook>>::handle(resolver, payload, &ext, &mut ctx)
        .await
}

/// The verification service URL the HTTP backend tests are served at.
pub const VERIFY_URL: &str = "https://verify.example/v1/basic";

/// A config block naming the HTTP backend, with `provider` merged over the
/// URL.
pub fn http_block(provider: serde_json::Value) -> serde_json::Value {
    let mut merged = serde_json::json!({ "kind": "http", "url": VERIFY_URL });
    if let (Some(base), serde_json::Value::Object(extra)) = (merged.as_object_mut(), provider) {
        base.extend(extra);
    }
    serde_json::json!({
        "realm": "ops",
        "credential": { "kind": "header", "name": "Authorization" },
        "provider": merged,
    })
}

/// A fake verification service answering `status` and `body` to every call.
pub fn verify_service(
    status: u16,
    body: &str,
) -> std::sync::Arc<praxis_policy_core::http_testing::FakeTransport> {
    std::sync::Arc::new(praxis_policy_core::http_testing::FakeTransport::new().json(
        "verify.example",
        status,
        body,
    ))
}

/// Run the resolver against `value` in `Authorization`, with `transport` as
/// the host's HTTP transport.
pub async fn resolve_over_http(
    resolver: &praxis_policy_builtins::plugins::identity_basic::BasicIdentityResolver,
    value: &str,
    transport: std::sync::Arc<praxis_policy_core::http_testing::FakeTransport>,
) -> praxis_policy_core::hooks::trait_def::PluginResult<praxis_policy_core::identity::IdentityPayload>
{
    use praxis_policy_builtins::plugins::identity_basic::BasicIdentityResolver;
    use praxis_policy_core::context::PluginContext;
    use praxis_policy_core::hooks::payload::Extensions;
    use praxis_policy_core::hooks::trait_def::HookHandler;
    use praxis_policy_core::identity::{IdentityHook, IdentityPayload, TokenSource};

    let payload = IdentityPayload::new("", TokenSource::Basic).with_headers(
        std::collections::HashMap::from([("authorization".to_owned(), value.to_owned())]),
    );
    let ext = Extensions {
        http_transport: praxis_policy_core::host::HttpTransportSlot::installed(transport),
        ..Default::default()
    };
    let mut ctx = PluginContext::default();
    <BasicIdentityResolver as HookHandler<IdentityHook>>::handle(resolver, &payload, &ext, &mut ctx)
        .await
}

/// The denial code on a result, or `None` when it allowed.
pub fn denial_code(
    result: &praxis_policy_core::hooks::trait_def::PluginResult<
        praxis_policy_core::identity::IdentityPayload,
    >,
) -> Option<String> {
    result
        .violation
        .as_ref()
        .map(|violation| violation.code.clone())
}

/// The `WWW-Authenticate` value a denial carries, if any.
pub fn challenge_of(
    result: &praxis_policy_core::hooks::trait_def::PluginResult<
        praxis_policy_core::identity::IdentityPayload,
    >,
) -> Option<String> {
    result
        .violation
        .as_ref()?
        .details
        .get(praxis_policy_apl_cmf::constants::DETAIL_HTTP_HEADERS)?
        .get("WWW-Authenticate")?
        .as_str()
        .map(str::to_owned)
}

// -----------------------------------------------------------------------------
// Scripted index source
// -----------------------------------------------------------------------------

/// An [`IndexSource`] whose records a test sets and whose next read it can
/// hold, so reload interleavings are arranged rather than raced for.
///
/// [`IndexSource`]: praxis_policy_builtins::plugins::identity_basic::file_backend::IndexSource
#[derive(Debug)]
pub struct ScriptedSource {
    control: std::sync::Arc<SourceControl>,
    path: std::path::PathBuf,
    refresh_secs: u64,
    max_staleness_secs: u64,
}

/// The test's side of a [`ScriptedSource`].
#[derive(Debug)]
pub struct SourceControl {
    hash: praxis_policy_builtins::plugins::identity_basic::ParsedHash,
    users: std::sync::Mutex<Vec<String>>,
    reads: std::sync::atomic::AtomicU64,
    gate: std::sync::Mutex<Option<ReadGate>>,
}

/// A held read: it reports the records it captured, then waits for release.
#[derive(Debug)]
struct ReadGate {
    captured: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

impl ScriptedSource {
    /// A source serving `users`, each with one shared bcrypt hash of `pw`.
    pub fn new(users: &[&str], refresh_secs: u64, max_staleness_secs: u64) -> Self {
        let line = bcrypt_line("seed", "pw", 4);
        let (_, stored) = line
            .split_once(':')
            .expect("the fixture line has a separator");
        let hash = praxis_policy_builtins::plugins::identity_basic::verifier::parse_hash(
            stored,
            &praxis_policy_builtins::plugins::identity_basic::Limits::default(),
        )
        .expect("the fixture hash parses");
        Self {
            control: std::sync::Arc::new(SourceControl {
                hash,
                users: std::sync::Mutex::new(users.iter().map(|&user| user.to_owned()).collect()),
                reads: std::sync::atomic::AtomicU64::new(0),
                gate: std::sync::Mutex::new(None),
            }),
            path: std::path::PathBuf::from("scripted"),
            refresh_secs,
            max_staleness_secs,
        }
    }

    /// The handle a test keeps after the source moves into a backend.
    pub fn control(&self) -> std::sync::Arc<SourceControl> {
        std::sync::Arc::clone(&self.control)
    }
}

impl SourceControl {
    /// Replace the records the next read returns.
    pub fn set_users(&self, users: &[&str]) {
        *self.users.lock().expect("the users lock is not poisoned") =
            users.iter().map(|&user| user.to_owned()).collect();
    }

    /// How many reads have started.
    pub fn reads(&self) -> u64 {
        self.reads.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Hold the next read once it has captured its records.
    ///
    /// Returns a receiver that fires when the read has captured them, and a
    /// sender that releases it.
    pub fn hold_next_read(&self) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (captured, on_captured) = std::sync::mpsc::channel();
        let (release, on_release) = std::sync::mpsc::channel();
        *self.gate.lock().expect("the gate lock is not poisoned") = Some(ReadGate {
            captured,
            release: on_release,
        });
        (on_captured, release)
    }
}

impl praxis_policy_builtins::plugins::identity_basic::file_backend::IndexSource for ScriptedSource {
    fn read(
        &self,
        _max_password_bytes: Option<usize>,
    ) -> Result<
        std::collections::HashMap<
            String,
            praxis_policy_builtins::plugins::identity_basic::file_backend::Entry,
        >,
        String,
    > {
        self.control
            .reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let users = self
            .control
            .users
            .lock()
            .expect("the users lock is not poisoned")
            .clone();
        let gate = self
            .control
            .gate
            .lock()
            .expect("the gate lock is not poisoned")
            .take();
        if let Some(gate) = gate {
            let _ = gate.captured.send(());
            let _ = gate.release.recv();
        }
        Ok(users
            .into_iter()
            .map(|user| {
                let entry = praxis_policy_builtins::plugins::identity_basic::file_backend::Entry {
                    hash: self.control.hash.clone(),
                    fields: std::collections::HashMap::new(),
                    expires_at: None,
                };
                (user, entry)
            })
            .collect())
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn refresh_secs(&self) -> u64 {
        self.refresh_secs
    }

    fn max_staleness_secs(&self) -> u64 {
        self.max_staleness_secs
    }

    fn max_concurrent_verifications(&self) -> usize {
        4
    }

    fn kind(&self) -> &'static str {
        "scripted"
    }
}
