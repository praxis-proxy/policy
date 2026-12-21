// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// Signing a routed provider call with AWS Signature Version 4.
//
// Bind decides which key a request may use and hands the host a signer. The
// host signs the request as it goes on the wire, after every rewrite, and again
// on each retry: the signature covers the final path, body and time, none of
// which bind can see.

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use tracing::warn;
use zeroize::Zeroizing;

use crate::assertions::SigV4Presentation;
use crate::assertions::render::is_sendable;
use crate::credential_plan::{CREDENTIAL_SIGNING_FAILED_CODE, refused};
use crate::crypto::{CryptoError, hmac_sha256, sha256};
use crate::error::PluginViolation;
use crate::hooks::payload::hex;
use crate::secrets::SecretRef;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The `x-amz-*` headers the signer writes. A caller's copies are removed at
/// bind, so a caller cannot supply a session token or body hash of its own.
pub(crate) const SIGNER_HEADERS: [&str; 3] =
    [X_AMZ_CONTENT_SHA256, X_AMZ_DATE, X_AMZ_SECURITY_TOKEN];

const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const AMZ_DATE_FORMAT: &str = "%Y%m%dT%H%M%SZ";
const AUTHORIZATION: &str = "authorization";
const CONTENT_TYPE: &str = "content-type";
const HOST: &str = "host";
const S3: &str = "s3";
const SCOPE_DATE_FORMAT: &str = "%Y%m%d";
const SCOPE_TERMINATOR: &str = "aws4_request";
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
const X_AMZ_CONTENT_SHA256: &str = "x-amz-content-sha256";
const X_AMZ_DATE: &str = "x-amz-date";
const X_AMZ_PREFIX: &str = "x-amz-";
const X_AMZ_SECURITY_TOKEN: &str = "x-amz-security-token";

// -----------------------------------------------------------------------------
// Signer
// -----------------------------------------------------------------------------

/// Signs requests with one bound AWS credential, as [AWS Signature Version 4]
/// defines.
///
/// Bind returns one for a `sigv4` row. Keep it with the request, and call
/// [`Self::sign`] on the final request immediately before each send, retries
/// included. Each call reads the secrets' current values, so a rotated key is
/// used from the next attempt. It has no public constructor, cannot be cloned,
/// and shows only its scope and host.
///
/// [AWS Signature Version 4]: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
pub struct RequestSigner {
    access_key_id: SecretRef,
    presentation: SigV4Presentation,
    secret_access_key: SecretRef,
    session_token: Option<SecretRef>,
}

impl RequestSigner {
    /// A signer over a row's presentation and its resolved secrets.
    pub(crate) fn new(
        presentation: SigV4Presentation,
        access_key_id: SecretRef,
        secret_access_key: SecretRef,
        session_token: Option<SecretRef>,
    ) -> Self {
        Self {
            access_key_id,
            presentation,
            secret_access_key,
            session_token,
        }
    }

    /// A signer over fixed values, for host tests that need one without an
    /// engine. Requires the `test-util` feature.
    ///
    /// ```
    /// use praxis_policy_core::crypto::{CryptoBackend, crypto_backend};
    /// use praxis_policy_core::sigv4::{RequestSigner, SignablePayload, SignableRequest};
    ///
    /// # if crypto_backend() == CryptoBackend::OpenSslFips {
    /// #     return Ok(());
    /// # }
    /// let signer = RequestSigner::fixed(
    ///     "AKIDEXAMPLE",
    ///     "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
    ///     None,
    ///     "us-east-1",
    ///     "bedrock",
    ///     "bedrock-runtime.us-east-1.amazonaws.com",
    /// );
    /// let signed = signer.sign(&SignableRequest {
    ///     method: "POST",
    ///     path_and_query: "/model/anthropic.claude-sonnet-4/converse",
    ///     headers: vec![("content-type", "application/json")],
    ///     payload: SignablePayload::Bytes(b"{}"),
    /// })?;
    /// let names: Vec<&str> = signed.iter().map(|(name, _)| name).collect();
    /// assert_eq!(
    ///     names,
    ///     ["host", "x-amz-content-sha256", "x-amz-date", "authorization"]
    /// );
    /// # Ok::<(), Box<praxis_policy_core::error::PluginViolation>>(())
    /// ```
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn fixed(
        access_key_id: &str,
        secret_access_key: &str,
        session_token: Option<&str>,
        region: &str,
        service: &str,
        host: &str,
    ) -> Self {
        Self::new(
            SigV4Presentation {
                access_key_id: "access_key_id".to_owned(),
                host: host.to_owned(),
                region: region.to_owned(),
                service: service.to_owned(),
                session_token: session_token.map(|_| "session_token".to_owned()),
            },
            SecretRef::fixed(access_key_id),
            SecretRef::fixed(secret_access_key),
            session_token.map(SecretRef::fixed),
        )
    }

    /// The host the request is signed for. Send it there.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.presentation.host
    }

    /// The region in the signing scope.
    #[must_use]
    pub fn region(&self) -> &str {
        &self.presentation.region
    }

    /// The service in the signing scope.
    #[must_use]
    pub fn service(&self) -> &str {
        &self.presentation.service
    }

    /// Sign `request` as of now.
    ///
    /// Set every returned header on the outbound request, replacing any value
    /// already there, and change nothing the signature covers afterwards.
    ///
    /// # Errors
    ///
    /// Returns a `credential.signing_failed` denial (503) when a secret cannot
    /// be read or sent, the method or path cannot be signed, the payload is
    /// unsigned for a service other than `s3`, or the crypto backend fails.
    /// The denial names no secret; the cause is logged.
    pub fn sign(
        &self,
        request: &SignableRequest<'_>,
    ) -> Result<SignedHeaders, Box<PluginViolation>> {
        self.sign_at(request, Utc::now())
    }

    /// Whether every secret this signer reads can be sent now.
    pub(crate) fn can_sign(&self) -> bool {
        [
            Some(&self.access_key_id),
            Some(&self.secret_access_key),
            self.session_token.as_ref(),
        ]
        .into_iter()
        .flatten()
        .all(|secret| is_sendable(&secret.get()))
    }

    fn sign_at(
        &self,
        request: &SignableRequest<'_>,
        now: DateTime<Utc>,
    ) -> Result<SignedHeaders, Box<PluginViolation>> {
        self.try_sign(request, now).map_err(|error| {
            warn!(
                alarm = "sigv4_signing_failed",
                reason = %error,
                host = %self.presentation.host,
                service = %self.presentation.service,
                "a request could not be signed, so it is refused with credential.signing_failed",
            );
            Box::new(refused(CREDENTIAL_SIGNING_FAILED_CODE))
        })
    }

    fn try_sign(
        &self,
        request: &SignableRequest<'_>,
        now: DateTime<Utc>,
    ) -> Result<SignedHeaders, SignError> {
        let key_id = sendable(&self.access_key_id)
            .ok_or(SignError::Request("the access key ID cannot be sent"))?;
        let secret = sendable(&self.secret_access_key)
            .ok_or(SignError::Request("the secret access key cannot be used"))?;
        let token = match &self.session_token {
            None => None,
            Some(token) => Some(
                sendable(token).ok_or(SignError::Request("the session token cannot be sent"))?,
            ),
        };
        let s3 = self.presentation.service == S3;
        let payload_hash = match request.payload {
            SignablePayload::Bytes(body) => hex(&sha256(body)?),
            SignablePayload::Unsigned if s3 => UNSIGNED_PAYLOAD.to_owned(),
            SignablePayload::Unsigned => {
                return Err(SignError::Request("the service requires the body's hash"));
            },
        };

        let mut written = vec![
            (HOST, Zeroizing::new(self.presentation.host.clone())),
            (X_AMZ_CONTENT_SHA256, Zeroizing::new(payload_hash.clone())),
            (
                X_AMZ_DATE,
                Zeroizing::new(now.format(AMZ_DATE_FORMAT).to_string()),
            ),
        ];
        if let Some(token) = token {
            written.push((X_AMZ_SECURITY_TOKEN, token));
        }

        let headers = written
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .chain(
                request
                    .headers
                    .iter()
                    .copied()
                    .filter(|(name, _)| !is_written(name)),
            );
        let signing = Signing {
            key_id: key_id.as_str(),
            normalize_path: !s3,
            region: &self.presentation.region,
            secret: secret.as_str(),
            service: &self.presentation.service,
            time: now,
        };
        let authorization = authorize(
            &signing,
            request.method,
            request.path_and_query,
            headers,
            &payload_hash,
        )?;
        written.push((AUTHORIZATION, authorization));
        Ok(SignedHeaders(written))
    }
}

impl fmt::Debug for RequestSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestSigner")
            .field("host", &self.presentation.host)
            .field("region", &self.presentation.region)
            .field("service", &self.presentation.service)
            .finish_non_exhaustive()
    }
}

// -----------------------------------------------------------------------------
// Request
// -----------------------------------------------------------------------------

/// The request to sign, as it will go on the wire.
#[derive(Clone, Debug)]
pub struct SignableRequest<'a> {
    /// The method, uppercase.
    pub method: &'a str,

    /// The path and query as sent, percent-encoded. Not decoded first, so a
    /// path that already holds `%` escapes is signed as AWS's own SDKs sign it.
    pub path_and_query: &'a str,

    /// Further headers to sign, typically `content-type`. Every `x-amz-*`
    /// header the request carries must be among them. `host`, `authorization`
    /// and the `x-amz-*` headers the signer writes are skipped here.
    pub headers: Vec<(&'a str, &'a str)>,

    /// The body, or [`SignablePayload::Unsigned`] where the service allows it.
    pub payload: SignablePayload<'a>,
}

impl<'a> SignableRequest<'a> {
    /// The request in `parts`, signing its `content-type` and every `x-amz-*`
    /// header it carries.
    ///
    /// `path_and_query` replaces the URI's own when the host rewrites the path
    /// after the request head was built. A header whose value is not visible
    /// ASCII is left out, and AWS then refuses a request that needed it.
    ///
    /// ```
    /// use praxis_policy_core::sigv4::{SignablePayload, SignableRequest};
    ///
    /// let (parts, ()) = http::Request::post("/v1/chat/completions")
    ///     .header("content-type", "application/json")
    ///     .header("x-amz-target", "Converse")
    ///     .header("x-request-id", "abc")
    ///     .body(())?
    ///     .into_parts();
    /// let request = SignableRequest::from_parts(
    ///     &parts,
    ///     Some("/model/m/converse"),
    ///     SignablePayload::Bytes(b"{}"),
    /// );
    /// assert_eq!(request.method, "POST");
    /// assert_eq!(request.path_and_query, "/model/m/converse");
    /// assert_eq!(
    ///     request.headers,
    ///     [("content-type", "application/json"), ("x-amz-target", "Converse")]
    /// );
    /// # Ok::<(), http::Error>(())
    /// ```
    #[must_use]
    pub fn from_parts(
        parts: &'a ::http::request::Parts,
        path_and_query: Option<&'a str>,
        payload: SignablePayload<'a>,
    ) -> Self {
        let headers = parts
            .headers
            .iter()
            .filter(|(name, _)| {
                name.as_str() == CONTENT_TYPE || name.as_str().starts_with(X_AMZ_PREFIX)
            })
            .filter_map(|(name, value)| Some((name.as_str(), value.to_str().ok()?)))
            .collect();
        Self {
            method: parts.method.as_str(),
            path_and_query: path_and_query
                .or_else(|| {
                    parts
                        .uri
                        .path_and_query()
                        .map(::http::uri::PathAndQuery::as_str)
                })
                .unwrap_or("/"),
            headers,
            payload,
        }
    }
}

/// What the signature says about the body.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum SignablePayload<'a> {
    /// The full body. The signer hashes it.
    Bytes(&'a [u8]),

    /// `UNSIGNED-PAYLOAD`. Refused unless the service is `s3`.
    Unsigned,
}

impl fmt::Debug for SignablePayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes(body) => write!(f, "Bytes({} bytes)", body.len()),
            Self::Unsigned => f.write_str("Unsigned"),
        }
    }
}

/// The headers a signature consists of, lowercase, with `authorization` last.
///
/// Set each on the outbound request, replacing any value already there.
/// Values are wiped on drop.
#[must_use = "the request is signed only if the host sets these headers"]
pub struct SignedHeaders(Vec<(&'static str, Zeroizing<String>)>);

impl SignedHeaders {
    /// Each header's name and value.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.0.iter().map(|(name, value)| (*name, value.as_str()))
    }
}

impl fmt::Debug for SignedHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(name, _)| name))
            .finish()
    }
}

// -----------------------------------------------------------------------------
// Protocol
// -----------------------------------------------------------------------------

/// Why a request was not signed. Names no secret.
#[derive(Debug, thiserror::Error)]
enum SignError {
    /// The crypto backend failed.
    #[error("the crypto backend failed: {0}")]
    Crypto(#[from] CryptoError),
    /// The request or a secret cannot be signed.
    #[error("{0}")]
    Request(&'static str),
}

/// The key, scope and path rule one signature is made with.
struct Signing<'a> {
    key_id: &'a str,
    normalize_path: bool,
    region: &'a str,
    secret: &'a str,
    service: &'a str,
    time: DateTime<Utc>,
}

/// The `authorization` value for a request whose signed headers are
/// `headers`. Every header the request will carry that must be signed has to
/// be among them, `host` and `x-amz-date` included.
fn authorize<'h>(
    signing: &Signing<'_>,
    method: &str,
    path_and_query: &str,
    headers: impl IntoIterator<Item = (&'h str, &'h str)>,
    payload_hash: &str,
) -> Result<Zeroizing<String>, SignError> {
    let (canonical, signed) = canonical_request(
        method,
        path_and_query,
        headers,
        payload_hash,
        signing.normalize_path,
    )?;
    let date = signing.time.format(SCOPE_DATE_FORMAT).to_string();
    let scope = format!(
        "{date}/{}/{}/{SCOPE_TERMINATOR}",
        signing.region, signing.service
    );
    let hashed = sha256(canonical.as_bytes())?;
    let string_to_sign = format!(
        "{ALGORITHM}\n{}\n{scope}\n{}",
        signing.time.format(AMZ_DATE_FORMAT),
        hex(&hashed)
    );
    let key = signing_key(signing, &date)?;
    let signature = hmac_sha256(key.as_slice(), string_to_sign.as_bytes())?;
    Ok(Zeroizing::new(format!(
        "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed}, Signature={}",
        signing.key_id,
        hex(&signature)
    )))
}

/// The canonical request and its signed header list. It holds every signed
/// header's value, a session token included, so it is wiped on drop.
fn canonical_request<'h>(
    method: &str,
    path_and_query: &str,
    headers: impl IntoIterator<Item = (&'h str, &'h str)>,
    payload_hash: &str,
    normalize_path: bool,
) -> Result<(Zeroizing<String>, String), SignError> {
    if method.is_empty() || !method.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return Err(SignError::Request("the method is not an uppercase token"));
    }
    let (path, query) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""));
    if !path.starts_with('/') {
        return Err(SignError::Request("the path is not absolute"));
    }
    let path = if normalize_path {
        uri_encode(remove_dot_segments(path).as_bytes(), false)
    } else {
        uri_encode(&percent_decode(path), false)
    };

    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in headers {
        grouped
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(value.split_whitespace().collect::<Vec<_>>().join(" "));
    }
    let signed = grouped
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(";");

    let mut canonical = Zeroizing::new(format!("{method}\n{path}\n{}\n", canonical_query(query)));
    for (name, values) in &grouped {
        let _ = writeln!(canonical, "{name}:{}", values.join(","));
    }
    let _ = write!(canonical, "\n{signed}\n{payload_hash}");
    Ok((canonical, signed))
}

/// The key derived for one day, region and service.
fn signing_key(signing: &Signing<'_>, date: &str) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut seed = Zeroizing::new(String::with_capacity(
        signing.secret.len().saturating_add(4),
    ));
    seed.push_str("AWS4");
    seed.push_str(signing.secret);
    let mut key = Zeroizing::new(hmac_sha256(seed.as_bytes(), date.as_bytes())?);
    for part in [signing.region, signing.service, SCOPE_TERMINATOR] {
        key = Zeroizing::new(hmac_sha256(key.as_slice(), part.as_bytes())?);
    }
    Ok(key)
}

/// The query's parameters, decoded, re-encoded strictly, and sorted.
fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (
                uri_encode(&percent_decode(name), true),
                uri_encode(&percent_decode(value), true),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// The path with `.` and `..` segments resolved and empty segments dropped,
/// keeping a trailing `/`. Every AWS service but S3 signs this form.
fn remove_dot_segments(path: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {},
            ".." => {
                kept.pop();
            },
            _ => kept.push(segment),
        }
    }
    let trailing = if path.ends_with('/') && !kept.is_empty() {
        "/"
    } else {
        ""
    };
    format!("/{}{trailing}", kept.join("/"))
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// A secret's current value, when it can be sent.
fn sendable(secret: &SecretRef) -> Option<Zeroizing<String>> {
    let value = secret.get();
    is_sendable(&value).then_some(value)
}

/// Whether the signer writes `name` itself.
fn is_written(name: &str) -> bool {
    [HOST, AUTHORIZATION]
        .iter()
        .chain(&SIGNER_HEADERS)
        .any(|written| name.eq_ignore_ascii_case(written))
}

/// Percent-encode everything but the unreserved characters, and `/` unless
/// `encode_slash`.
fn uri_encode(bytes: &[u8], encode_slash: bool) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (byte == b'/' && !encode_slash)
        {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Decode `%XX` escapes. A `%` that starts no escape stays as it is.
fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0_usize;
    while let Some(&byte) = bytes.get(at) {
        match escape_at(bytes, at) {
            Some(decoded) if byte == b'%' => {
                out.push(decoded);
                at = at.saturating_add(3);
            },
            _ => {
                out.push(byte);
                at = at.saturating_add(1);
            },
        }
    }
    out
}

/// The byte the two hex digits after `at` encode.
fn escape_at(bytes: &[u8], at: usize) -> Option<u8> {
    let digit = |offset: usize| {
        let byte = bytes.get(at.checked_add(offset)?)?;
        char::from(*byte).to_digit(16)
    };
    u8::try_from(digit(1)?.checked_mul(16)?.checked_add(digit(2)?)?).ok()
}

/// Signing cases run on the build's backend. Under `fips` each signing case
/// re-runs in a child process with the FIPS provider as the OpenSSL default,
/// so the provider job checks every vector against the FIPS module.
#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use chrono::TimeZone as _;

    use super::*;

    // -------------------------------------------------------------------------
    // AWS SigV4 test suite: the published vectors in awslabs/aws-c-auth
    // (tests/aws-signing-test-suite/v4), signed as of 2015-08-30T12:36:00Z with
    // the suite's example key for service `service` in `us-east-1`.
    // -------------------------------------------------------------------------

    #[test]
    fn the_aws_suite_header_vectors_sign_as_published() {
        if runs_elsewhere("the_aws_suite_header_vectors_sign_as_published") {
            return;
        }
        let empty = hex(&sha256(b"").expect("sha256"));
        for (case, method, path, headers, normalize, signature) in [
            (
                "get-vanilla",
                "GET",
                "/",
                vec![],
                true,
                "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
            ),
            (
                "post-vanilla",
                "POST",
                "/",
                vec![],
                true,
                "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
            ),
            (
                "get-slashes-normalized",
                "GET",
                "//example//",
                vec![],
                true,
                "9a624bd73a37c9a373b5312afbebe7a714a789de108f0bdfe846570885f57e84",
            ),
            (
                "get-slashes-unnormalized",
                "GET",
                "//example//",
                vec![],
                false,
                "87cca117541a147f6df867677d98a7d80dff226d2bfca9e4ffa899665623c7e5",
            ),
            (
                "get-relative-relative-normalized",
                "GET",
                "/example1/example2/../..",
                vec![],
                true,
                "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
            ),
            (
                "get-slash-dot-slash-normalized",
                "GET",
                "/./",
                vec![],
                true,
                "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
            ),
            (
                "get-slash-pointless-dot-normalized",
                "GET",
                "/./example",
                vec![],
                true,
                "ef75d96142cf21edca26f06005da7988e4f8dc83a165a80865db7089db637ec5",
            ),
            (
                "get-space-normalized",
                "GET",
                "/example space/",
                vec![],
                true,
                "652487583200325589f1fba4c7e578f72c47cb61beeca81406b39ddec1366741",
            ),
            (
                "get-space-unnormalized",
                "GET",
                "/example space/",
                vec![],
                false,
                "652487583200325589f1fba4c7e578f72c47cb61beeca81406b39ddec1366741",
            ),
            (
                "get-utf8",
                "GET",
                "/\u{1234}",
                vec![],
                true,
                "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85",
            ),
            (
                "get-unreserved",
                "GET",
                "/-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                vec![],
                true,
                "07ef7494c76fa4850883e2b006601f940f8a34d404d0cfa977f52a65bbf5f24f",
            ),
            (
                "get-vanilla-query-order-key-case",
                "GET",
                "/?Param2=value2&Param1=value1",
                vec![],
                true,
                "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
            ),
            (
                "get-vanilla-query-order-encoded",
                "GET",
                "/?Param-3=Value3&Param=Value2&%E1%88%B4=Value1",
                vec![],
                true,
                "371d3713e185cc334048618a97f809c9ffe339c62934c032af5a0e595648fcac",
            ),
            (
                "get-vanilla-query-unreserved",
                "GET",
                "/?-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz=-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                vec![],
                true,
                "9c3e54bfcdf0b19771a7f523ee5669cdf59bc7cc0884027167c21bb143a40197",
            ),
            (
                "get-vanilla-utf8-query",
                "GET",
                "/?\u{1234}=bar",
                vec![],
                true,
                "2cdec8eed098649ff3a119c94853b13c643bcf08f8b0a1d91e12c9027818dd04",
            ),
            (
                "post-vanilla-empty-query-value",
                "POST",
                "/?Param1=value1",
                vec![],
                true,
                "28038455d6de14eafc1f9222cf5aa6f1a96197d7deb8263271d420d138af7f11",
            ),
            (
                "get-header-value-trim",
                "GET",
                "/",
                vec![("My-Header1", " value1"), ("My-Header2", " \"a   b   c\"")],
                true,
                "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736",
            ),
            (
                "get-header-key-duplicate",
                "GET",
                "/",
                vec![
                    ("My-Header1", "value2"),
                    ("My-Header1", "value2"),
                    ("My-Header1", "value1"),
                ],
                true,
                "c9d5ea9f3f72853aea855b47ea873832890dbdd183b4468f858259531a5138ea",
            ),
            (
                "get-vanilla-with-session-token",
                "GET",
                "/",
                vec![(
                    X_AMZ_SECURITY_TOKEN,
                    "6e86291e8372ff2a2260956d9b8aae1d763fbf315fa00fa31553b73ebf194267",
                )],
                true,
                "07ec1639c89043aa0e3e2de82b96708f198cceab042d4a97044c66dd9f74e7f8",
            ),
        ] {
            let headers = [
                (HOST, "example.amazonaws.com"),
                (X_AMZ_DATE, "20150830T123600Z"),
            ]
            .into_iter()
            .chain(headers);
            let authorization =
                authorize(&suite_signing(normalize), method, path, headers, &empty).expect("signs");
            assert_eq!(signature_of(&authorization), signature, "{case}");
            assert!(
                authorization.starts_with(
                    "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders="
                ),
                "{case}: {}",
                *authorization
            );
        }
    }

    #[test]
    fn a_signer_reproduces_the_signed_body_vector() {
        if runs_elsewhere("a_signer_reproduces_the_signed_body_vector") {
            return;
        }
        let signer = suite_signer(None, "service");
        let signed = signer
            .sign_at(
                &SignableRequest {
                    method: "POST",
                    path_and_query: "/",
                    headers: vec![
                        ("Content-Type", "application/x-www-form-urlencoded"),
                        ("Content-Length", "13"),
                    ],
                    payload: SignablePayload::Bytes(b"Param1=value1"),
                },
                suite_time(),
            )
            .expect("signs");
        let headers: Vec<(&str, &str)> = signed.iter().collect();
        assert_eq!(
            headers.get(..3),
            Some(
                &[
                    (HOST, "example.amazonaws.com"),
                    (
                        X_AMZ_CONTENT_SHA256,
                        "9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e"
                    ),
                    (X_AMZ_DATE, "20150830T123600Z"),
                ][..]
            ),
            "post-x-www-form-urlencoded"
        );
        let (name, authorization) = headers.last().copied().expect("authorization");
        assert_eq!(name, AUTHORIZATION);
        assert!(
            authorization.contains(
                "SignedHeaders=content-length;content-type;host;x-amz-content-sha256;x-amz-date,"
            ),
            "{authorization}"
        );
        assert_eq!(
            signature_of(authorization),
            "d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b",
            "post-x-www-form-urlencoded"
        );
    }

    #[test]
    fn a_session_token_is_written_and_signed() {
        if runs_elsewhere("a_session_token_is_written_and_signed") {
            return;
        }
        let signer = suite_signer(Some("token-value"), "bedrock");
        let signed = signer
            .sign_at(&post(SignablePayload::Bytes(b"{}")), suite_time())
            .expect("signs");
        let headers: BTreeMap<&str, &str> = signed.iter().collect();
        assert_eq!(headers.get(X_AMZ_SECURITY_TOKEN), Some(&"token-value"));
        assert!(
            headers
                .get(AUTHORIZATION)
                .expect("authorization")
                .contains(";x-amz-security-token,"),
            "{headers:?}"
        );
    }

    #[test]
    fn an_unsigned_payload_is_signed_only_for_s3() {
        if runs_elsewhere("an_unsigned_payload_is_signed_only_for_s3") {
            return;
        }
        let signed = suite_signer(None, "s3")
            .sign_at(&post(SignablePayload::Unsigned), suite_time())
            .expect("s3 accepts an unsigned payload");
        let headers: BTreeMap<&str, &str> = signed.iter().collect();
        assert_eq!(headers.get(X_AMZ_CONTENT_SHA256), Some(&UNSIGNED_PAYLOAD));

        let refusal = suite_signer(None, "bedrock")
            .sign_at(&post(SignablePayload::Unsigned), suite_time())
            .expect_err("bedrock needs the body's hash");
        assert_eq!(refusal.code, CREDENTIAL_SIGNING_FAILED_CODE);
    }

    #[test]
    fn the_signer_owns_host_date_and_body_hash() {
        if runs_elsewhere("the_signer_owns_host_date_and_body_hash") {
            return;
        }
        let mut request = post(SignablePayload::Bytes(b"{}"));
        request.headers.extend([
            ("Host", "attacker.example"),
            ("X-Amz-Date", "20990101T000000Z"),
            ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
            ("authorization", "Bearer caller"),
        ]);
        let signed = suite_signer(None, "bedrock")
            .sign_at(&request, suite_time())
            .expect("signs");
        let headers: Vec<(&str, &str)> = signed.iter().collect();
        assert_eq!(headers.len(), 4, "{headers:?}");
        assert!(headers.contains(&(HOST, "example.amazonaws.com")));
        assert!(headers.contains(&(X_AMZ_DATE, "20150830T123600Z")));
        assert!(
            !headers.iter().any(|(_, value)| value.contains("attacker")
                || value.contains("2099")
                || value.contains("caller")),
            "{headers:?}"
        );
    }

    #[test]
    fn a_request_that_cannot_be_signed_is_refused() {
        if runs_elsewhere("a_request_that_cannot_be_signed_is_refused") {
            return;
        }
        for (method, path) in [("", "/"), ("post", "/"), ("POST", "model/m"), ("POST", "")] {
            let mut request = post(SignablePayload::Bytes(b"{}"));
            request.method = method;
            request.path_and_query = path;
            let refusal = suite_signer(None, "bedrock")
                .sign_at(&request, suite_time())
                .expect_err("refused");
            assert_eq!(
                refusal.code, CREDENTIAL_SIGNING_FAILED_CODE,
                "{method} {path}"
            );
        }
        for (key_id, secret) in [("", "secret"), ("AKID", " "), ("AKID\nx: y", "secret")] {
            let signer = RequestSigner::fixed(key_id, secret, None, "us-east-1", "bedrock", "h");
            assert!(!signer.can_sign(), "{key_id:?}");
            let refusal = signer
                .sign_at(&post(SignablePayload::Bytes(b"{}")), suite_time())
                .expect_err("refused");
            assert_eq!(refusal.code, CREDENTIAL_SIGNING_FAILED_CODE);
            assert!(!format!("{refusal:?}").contains("secret"), "{refusal:?}");
        }
    }

    #[test]
    fn debug_output_shows_no_key_token_or_signature() {
        if runs_elsewhere("debug_output_shows_no_key_token_or_signature") {
            return;
        }
        let signer = suite_signer(Some("token-value"), "bedrock");
        let signed = signer
            .sign_at(&post(SignablePayload::Bytes(b"{}")), suite_time())
            .expect("signs");
        let signature = signature_of(
            signed
                .iter()
                .find(|(name, _)| *name == AUTHORIZATION)
                .expect("authorization")
                .1,
        )
        .to_owned();
        for shown in [format!("{signer:?}"), format!("{signed:?}")] {
            for hidden in [
                "AKIDEXAMPLE",
                "wJalrXUtnFEMI",
                "token-value",
                signature.as_str(),
            ] {
                assert!(!shown.contains(hidden), "{shown}");
            }
        }
        assert_eq!(
            format!("{:?}", SignablePayload::Bytes(b"secret prompt")),
            "Bytes(13 bytes)"
        );
    }

    #[cfg(feature = "fips")]
    #[test]
    fn signing_without_the_fips_default_is_refused() {
        let refusal = suite_signer(None, "bedrock")
            .sign_at(&post(SignablePayload::Bytes(b"{}")), suite_time())
            .expect_err("HMAC needs the FIPS provider as the default");
        assert_eq!(refusal.code, CREDENTIAL_SIGNING_FAILED_CODE);
    }

    #[test]
    fn s3_paths_keep_their_shape_and_others_are_encoded_again() {
        for (path, normalize, canonical) in [
            ("/model/a:b/converse", true, "/model/a%3Ab/converse"),
            ("/model/a%3Ab/converse", true, "/model/a%253Ab/converse"),
            ("/bucket/a%20b", false, "/bucket/a%20b"),
            ("/bucket/a b", false, "/bucket/a%20b"),
            ("/bucket//x/../y", false, "/bucket//x/../y"),
            ("/a/%zz", false, "/a/%25zz"),
        ] {
            let (request, _) =
                canonical_request("GET", path, [], "-", normalize).expect("canonical");
            assert_eq!(
                request.lines().nth(1),
                Some(canonical),
                "{path} normalize={normalize}"
            );
        }
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    const SUITE_SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

    /// Whether the case `name` ran in a FIPS child process, so the caller
    /// returns. Without `fips`, and inside the child, the case runs here.
    #[cfg(feature = "fips")]
    fn runs_elsewhere(name: &str) -> bool {
        let mut ran_here = false;
        crate::crypto::fips_child::under_fips_default(&format!("sigv4::tests::{name}"), || {
            ran_here = true;
        });
        !ran_here
    }

    #[cfg(not(feature = "fips"))]
    fn runs_elsewhere(_name: &str) -> bool {
        false
    }

    fn suite_time() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2015, 8, 30, 12, 36, 0)
            .single()
            .expect("a valid time")
    }

    fn suite_signing(normalize_path: bool) -> Signing<'static> {
        Signing {
            key_id: "AKIDEXAMPLE",
            normalize_path,
            region: "us-east-1",
            secret: SUITE_SECRET,
            service: "service",
            time: suite_time(),
        }
    }

    fn suite_signer(token: Option<&str>, service: &str) -> RequestSigner {
        RequestSigner::fixed(
            "AKIDEXAMPLE",
            SUITE_SECRET,
            token,
            "us-east-1",
            service,
            "example.amazonaws.com",
        )
    }

    fn post(payload: SignablePayload<'static>) -> SignableRequest<'static> {
        SignableRequest {
            method: "POST",
            path_and_query: "/model/m/converse",
            headers: vec![("content-type", "application/json")],
            payload,
        }
    }

    fn signature_of(authorization: &str) -> &str {
        authorization
            .rsplit_once("Signature=")
            .map(|(_, signature)| signature)
            .expect("a signature")
    }
}
