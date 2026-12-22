// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

// 4-tier session-id resolver.
//
// **A client-asserted session id ranks below every verified one.** Letting a
// client name its own session reads like a feature, a smart client keeping its
// own session boundary, but a client that names a fresh value escapes its own
// tainted session. So an asserted id has its own tier, below the host and
// credential sessions, is bound to the subject like every tier (a client never
// reaches another subject's bucket), and is audited as `asserted` so a record
// shows that nothing verified it.
//
// The resolver walks these tiers in order, returning the first hit:
//
//   0. `agent`: `AgentExtension.session_id`, for a session the host or an
//      issuer established. Ranks first, and is **subject-bound** before use
//      (hashed with the subject), so it only scopes state WITHIN the
//      authenticated subject, never across principals. Falls through when
//      no subject is present. A host that copies a client-chosen value into
//      it (a request header, an A2A `contextId`) lets that client pick a
//      clean session and step around its own session-scoped taint; such a
//      value belongs in tier 2.
//
//   1. `credential`: the issuer-established session, read from the typed
//      `SecurityExtension.subject.session_id`. An identity resolver sets it
//      through the shared claim map's `subject.session_id`, from data it
//      verified or looked up: a signed token (every JWT preset reads
//      `session_id`), an introspection answer, or a key directory record.
//      Strongest binding among the *derived* tiers: the issuer chose this
//      session. Never read from the claims bag, which any resolver fills
//      with whatever it saw.
//      **Subject-bound** the same way (a signed claim is per-issuer and may
//      repeat across principals, so the key must still include the subject).
//
//   2. `asserted`: `AgentExtension.asserted_session_id`, a session the
//      request named and nothing verified, such as a header the host maps
//      on an operator's opt-in. Keyed by the identity triple and the value,
//      so it only splits the identity session of one user, calling workload
//      and gateway: an agent whose attested `client_id` differs cannot name
//      another's, though callers with no attested workload share one. Used
//      only when tiers 0 and 1 are empty, so it can split an
//      identity-derived session but never a host or credential one. Its
//      sessions count against their own per-owner budget (see
//      [`session_owner`]), so fresh asserted values cannot fill the
//      subject's per-owner slots; they still count toward the global cap.
//
//   3. `identity`   — derived: hash of (sub, caller_workload, this_workload).
//      No special infrastructure needed; the triple is already populated
//      by the JWT identity plugin's claim mapping. Same user + same agent +
//      same gateway = same session, stable across token refresh (the
//      claims are stable even when the token string isn't).
//
//   4. `none`       — no usable identifier; caller (CmfPluginInvoker)
//      skips hydration / persistence. Returns `Ok(None)` so the caller
//      can distinguish "no session" from "resolver error" if we ever
//      add an error variant.
//
// Each tier reads from a typed `Extensions` field, not raw JWT/HTTP
// payloads — those have already been mapped by upstream identity
// plugins (the JWT identity plugin). The resolver stays free of crypto /
// parsing logic.
//
// # Key encoding
//
// Every key is the full hex sha256 of a domain tag, the tier name, then the
// tier's fields, each length-prefixed (an absent field has its own marker).
// The encoding is injective, so a value chosen for one field or tier never
// equals another's: `alice` + `ops:x` differs from `alice:ops` + `x`, and an
// agent session id of `agent-007:gw` cannot name an identity bucket.

use praxis_policy_core::crypto::{CryptoError, Sha256};
use praxis_policy_core::extensions::Extensions;

/// Which tier produced the session id. Defined in `praxis_policy_core` so
/// audit can carry it on `security.session`; re-exported here so this path
/// still resolves.
pub use praxis_policy_core::extensions::SessionSource;

/// Domain tag hashed ahead of every session key. Bump it with any change to
/// the encoding below.
const SESSION_KEY_DOMAIN: &str = "praxis-policy/session-key/v2";

/// Domain tag hashed ahead of a session owner id.
const SESSION_OWNER_DOMAIN: &str = "praxis-policy/session-owner/v1";

/// Hash one optional field: `0` when absent, else `1`, its byte length as a
/// big-endian `u64`, then the bytes. No two field lists share an encoding.
fn hash_field(hasher: &mut Sha256, field: Option<&str>) -> Result<(), CryptoError> {
    let Some(field) = field else {
        return hasher.update([0]);
    };
    hasher.update([1])?;
    hasher.update((field.len() as u64).to_be_bytes())?;
    hasher.update(field.as_bytes())
}

/// The full hex `sha256` of the domain tag, the tier and `fields`. The tier is
/// part of the input, so a value from one tier never names another tier's
/// bucket.
fn session_key(source: SessionSource, fields: &[Option<&str>]) -> Result<String, CryptoError> {
    let mut hasher = Sha256::new()?;
    hash_field(&mut hasher, Some(SESSION_KEY_DOMAIN))?;
    hash_field(&mut hasher, Some(source.as_str()))?;
    for field in fields {
        hash_field(&mut hasher, *field)?;
    }
    let digest = hasher.finalize()?;
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Domain prefix for [`audit_id`], so the digest cannot collide with another
/// use of SHA-256 over a store key.
const AUDIT_ID_DOMAIN: &[u8] = b"ppe/session-audit/v1";

/// The opaque id audit records carry for a session: hex
/// `sha256("ppe/session-audit/v1" || store_key)`.
///
/// One-way, so a record never exposes the key that addresses the session's
/// state, and stable, so every record of one session carries the same id.
///
/// # Errors
/// Returns an error if the selected SHA-256 provider cannot hash.
pub(crate) fn audit_id(store_key: &str) -> Result<String, CryptoError> {
    let mut hasher = Sha256::new()?;
    hasher.update(AUDIT_ID_DOMAIN)?;
    hasher.update(store_key.as_bytes())?;
    let digest = hasher.finalize()?;
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Bind a client/upstream-supplied raw session value to the authenticated
/// subject and its tier, so a session id chosen by one principal cannot
/// address another principal's bucket, nor a bucket of another tier. Returns
/// `None` when there is no authenticated subject: a bare client value has no
/// safe scope, consistent with the identity tier, which also requires a
/// subject.
fn subject_scoped(
    subject_id: Option<&str>,
    source: SessionSource,
    raw: &str,
) -> Result<Option<String>, CryptoError> {
    let Some(sub) = subject_id else {
        return Ok(None);
    };
    Ok(Some(session_key(source, &[Some(sub), Some(raw)])?))
}

/// Resolve a session id from the request's `Extensions`. Returns
/// `Some((id, source))` on the first tier that hits, or `None` when
/// every tier comes up empty (anonymous request, no claims, no
/// asserted id, no identity).
///
/// Identity-tier (3) requires at minimum `security.subject.id` to be
/// populated — without an end-user identifier there's no meaningful
/// session boundary to hash against. The other two identity-triple
/// components (`caller_workload`, `this_workload`) are hashed as absent
/// when missing, which keeps the hash defined but
/// degrades to a (sub, *, *) session — usually fine for demos with
/// a single gateway and single agent.
///
/// # Errors
/// Returns an error if the selected SHA-256 provider cannot derive a session key.
pub fn resolve_session(ext: &Extensions) -> Result<Option<(String, SessionSource)>, CryptoError> {
    // The authenticated subject, populated by the identity resolvers
    // (the JWT identity plugin) before this runs. Every client/upstream-supplied
    // session value below is bound to it so one principal can't address
    // another's session bucket.
    let subject_id = subject_id(ext);

    // Tier 0: a session the host or an issuer established. It ranks first
    // and is subject-bound, so it only scopes state WITHIN the authenticated
    // subject. A client-chosen value copied in here (a request header, an
    // A2A `contextId`) would let the client pick a clean session and step
    // around its own session-scoped taint. Falls through when no subject is
    // present.
    if let Some(agent) = ext.agent.as_deref()
        && let Some(sid) = agent.session_id.as_deref()
        && !sid.is_empty()
        && let Some(bound) = subject_scoped(subject_id, SessionSource::Agent, sid)?
    {
        return Ok(Some((bound, SessionSource::Agent)));
    }

    // Tier 1: the issuer-established session, also subject-bound. Even a
    // signed claim is per-issuer and could repeat across principals, so the
    // store key must still incorporate the subject.
    if let Some(sec) = ext.security.as_deref()
        && let Some(subj) = sec.subject.as_ref()
        && let Some(sid) = subj.session_id.as_deref()
        && !sid.is_empty()
        && let Some(bound) = subject_scoped(subject_id, SessionSource::Credential, sid)?
    {
        return Ok(Some((bound, SessionSource::Credential)));
    }

    // Tier 2: a session the request asserted and nothing verified. Ranked
    // below the credential so a client cannot split a verified login, and
    // subject-bound like the tiers above.
    if let Some(agent) = ext.agent.as_deref()
        && let Some(sid) = agent.asserted_session_id.as_deref()
        && !sid.is_empty()
        && let Some(sub) = subject_id
    {
        let (actor, aud) = workload_ids(ext);
        let key = session_key(SessionSource::Asserted, &[Some(sub), actor, aud, Some(sid)])?;
        return Ok(Some((key, SessionSource::Asserted)));
    }

    // Tier 3: identity-derived. Hash the triple
    // (end-user : calling agent : our gateway) — stable across token
    // refresh because all three components survive token rotation.
    if let Some(sub) = subject_id {
        // A missing component is hashed as absent, which degrades the
        // session to (sub, *, *) rather than the resolver silently
        // returning None. Important for demos where the gateway
        // hasn't yet attested its own `this_workload` identity.
        let (actor, aud) = workload_ids(ext);
        let key = session_key(SessionSource::Identity, &[Some(sub), actor, aud])?;
        return Ok(Some((key, SessionSource::Identity)));
    }

    // Tier 4: no session.
    Ok(None)
}

/// The authenticated subject's id. An empty id is no subject: every token
/// with an empty `sub` would otherwise share one session and one budget.
fn subject_id(ext: &Extensions) -> Option<&str> {
    ext.security
        .as_deref()
        .and_then(|s| s.subject.as_ref())
        .and_then(|s| s.id.as_deref())
        .filter(|id| !id.is_empty())
}

/// The calling workload's and this gateway's client ids, the identity
/// triple's other two members. Either is `None` when not attested.
fn workload_ids(ext: &Extensions) -> (Option<&str>, Option<&str>) {
    let Some(sec) = ext.security.as_deref() else {
        return (None, None);
    };
    let actor = sec
        .caller_workload
        .as_ref()
        .and_then(|w| w.client_id.as_deref());
    let aud = sec
        .this_workload
        .as_ref()
        .and_then(|w| w.client_id.as_deref());
    (actor, aud)
}

/// The owner of the request's session: the hex `sha256` of a domain tag and
/// the subject id, which a store may count sessions under. `None` without a
/// subject; every tier of [`resolve_session`] needs one, so a resolved
/// session always has an owner. The agent, credential and identity tiers of
/// one subject share it. An asserted session has an owner of its own, so a
/// client naming fresh values fills only the asserted per-owner budget, not
/// the one verified and identity sessions use. Every owner shares a store's
/// global cap.
///
/// # Errors
/// Returns an error if the selected SHA-256 provider cannot derive the id.
pub(crate) fn session_owner(
    ext: &Extensions,
    source: SessionSource,
) -> Result<Option<String>, CryptoError> {
    let Some(sub) = subject_id(ext) else {
        return Ok(None);
    };
    let mut hasher = Sha256::new()?;
    hash_field(&mut hasher, Some(SESSION_OWNER_DOMAIN))?;
    hash_field(&mut hasher, Some(sub))?;
    if source == SessionSource::Asserted {
        hash_field(&mut hasher, Some(source.as_str()))?;
    }
    let digest = hasher.finalize()?;
    Ok(Some(digest.iter().map(|b| format!("{b:02x}")).collect()))
}

#[cfg(test)]
#[allow(
    clippy::field_reassign_with_default,
    clippy::manual_string_new,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;
    use praxis_policy_core::extensions::{
        AgentExtension, HttpExtension, SecurityExtension, SubjectExtension, WorkloadIdentity,
    };
    use std::sync::Arc;

    fn resolve_session(ext: &Extensions) -> Option<(String, SessionSource)> {
        super::resolve_session(ext).expect("selected SHA-256 backend is available")
    }

    fn subject_scoped(subject: Option<&str>, source: SessionSource, raw: &str) -> String {
        super::subject_scoped(subject, source, raw)
            .expect("selected SHA-256 backend is available")
            .expect("subject is present")
    }

    fn audit_id(key: &str) -> String {
        super::audit_id(key).expect("selected SHA-256 backend is available")
    }

    #[test]
    fn the_audit_id_is_a_domain_separated_digest_of_the_store_key() {
        let key = subject_scoped(Some("alice"), SessionSource::Credential, "kc-login-1");
        let id = audit_id(&key);
        assert_eq!(id, audit_id(&key), "stable for one session");
        assert_ne!(
            id,
            audit_id(&subject_scoped(
                Some("alice"),
                SessionSource::Credential,
                "kc-login-2"
            ))
        );
        assert_ne!(id, key);
        assert!(!id.contains(&key), "the store key is not a substring");
        assert_eq!(id.len(), 64);
        // Not a bare SHA-256 of the key: the domain prefix is in the input.
        let mut bare = Sha256::new().unwrap();
        bare.update(key.as_bytes()).unwrap();
        let bare: String = bare
            .finalize()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_ne!(id, bare);
    }

    fn extensions_with_security(sec: SecurityExtension) -> Extensions {
        Extensions {
            security: Some(Arc::new(sec)),
            ..Default::default()
        }
    }

    fn subject_with_session(id: Option<&str>, session_id: Option<&str>) -> SubjectExtension {
        SubjectExtension {
            id: id.map(String::from),
            session_id: session_id.map(String::from),
            ..Default::default()
        }
    }

    // Build Extensions carrying both an agent.session_id and a subject id.
    fn extensions_with_agent_and_subject(session_id: &str, subject_id: &str) -> Extensions {
        let mut agent = AgentExtension::default();
        agent.session_id = Some(session_id.into());
        Extensions {
            agent: Some(Arc::new(agent)),
            security: Some(Arc::new(SecurityExtension {
                subject: Some(subject_with_session(Some(subject_id), None)),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    #[test]
    fn tier0_agent_session_id_is_subject_bound() {
        // A pre-resolved (client-supplied) session id is hashed together
        // with the authenticated subject, never returned raw.
        let ext = extensions_with_agent_and_subject("sess-upstream", "alice");
        let (sid, src) = resolve_session(&ext).expect("should resolve");
        assert_eq!(src, SessionSource::Agent);
        assert_eq!(
            sid,
            subject_scoped(Some("alice"), SessionSource::Agent, "sess-upstream")
        );
        assert_eq!(
            sid,
            "6c57effa3496c2d84c665e0136ca87869194154b82cb58de4078aff16468de99"
        );
        assert_ne!(sid, "sess-upstream", "raw client value must not be the key");
    }

    #[test]
    fn tier0_same_session_id_different_subjects_are_distinct() {
        // Guarantee: principal A reusing principal B's
        // session id must NOT land in B's session bucket.
        let alice = extensions_with_agent_and_subject("shared-sid", "alice");
        let bob = extensions_with_agent_and_subject("shared-sid", "bob");
        let (sid_a, _) = resolve_session(&alice).unwrap();
        let (sid_b, _) = resolve_session(&bob).unwrap();
        assert_ne!(
            sid_a, sid_b,
            "same client session id under different subjects must not collide",
        );
    }

    #[test]
    fn tier0_stable_for_same_subject_and_session_id() {
        // Same subject + same client session id → same key, so a legit
        // user's taint persists across their own request/response cycles.
        let (sid1, _) = resolve_session(&extensions_with_agent_and_subject("s1", "bob")).unwrap();
        let (sid2, _) = resolve_session(&extensions_with_agent_and_subject("s1", "bob")).unwrap();
        assert_eq!(sid1, sid2);
    }

    #[test]
    fn tier0_no_subject_falls_through() {
        // A client session id with no authenticated subject has no safe
        // scope: do not honor it (no anonymous cross-readable bucket).
        let mut agent = AgentExtension::default();
        agent.session_id = Some("sess-upstream".into());
        let ext = Extensions {
            agent: Some(Arc::new(agent)),
            ..Default::default()
        };
        assert!(resolve_session(&ext).is_none());
    }

    #[test]
    fn tier0_skips_empty_agent_session_id() {
        // Empty agent.session_id should fall through, otherwise an
        // upstream that accidentally cleared the slot aliases every
        // such request to "".
        let mut agent = AgentExtension::default();
        agent.session_id = Some("".into());
        let ext = Extensions {
            agent: Some(Arc::new(agent)),
            security: Some(Arc::new(SecurityExtension {
                subject: Some(subject_with_session(Some("alice"), None)),
                ..Default::default()
            })),
            ..Default::default()
        };
        // Empty Tier 0 falls through; identity tier (subject present) hits.
        let (_, src) = resolve_session(&ext).expect("should fall through to identity");
        assert_eq!(src, SessionSource::Identity);
    }

    #[test]
    fn tier0_wins_over_credential() {
        // Pre-resolved value beats a JWT claim — upstream authority — and is
        // subject-bound rather than returned raw.
        let mut agent = AgentExtension::default();
        agent.session_id = Some("from-agent".into());
        let sec = SecurityExtension {
            subject: Some(subject_with_session(Some("alice"), Some("from-token"))),
            ..Default::default()
        };
        let ext = Extensions {
            agent: Some(Arc::new(agent)),
            security: Some(Arc::new(sec)),
            ..Default::default()
        };

        let (sid, src) = resolve_session(&ext).unwrap();
        assert_eq!(src, SessionSource::Agent);
        assert_eq!(
            sid,
            subject_scoped(Some("alice"), SessionSource::Agent, "from-agent")
        );
    }

    #[test]
    fn tier0_wins_over_identity() {
        // The agent tier (`agent.session_id`) must win over the identity
        // tier (identity triple) when both are available. Pins the walk
        // order explicitly so a future refactor regresses loudly.
        let mut agent = AgentExtension::default();
        agent.session_id = Some("from-agent".into());
        let sec = SecurityExtension {
            subject: Some(subject_with_session(Some("alice"), None)),
            caller_workload: Some(WorkloadIdentity {
                client_id: Some("agent-007".into()),
                ..Default::default()
            }),
            this_workload: Some(WorkloadIdentity {
                client_id: Some("praxis-gateway".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ext = Extensions {
            agent: Some(Arc::new(agent)),
            security: Some(Arc::new(sec)),
            ..Default::default()
        };

        let (sid, src) = resolve_session(&ext).unwrap();
        assert_eq!(
            src,
            SessionSource::Agent,
            "agent tier must win over identity tier when both are available",
        );
        assert_eq!(
            sid,
            subject_scoped(Some("alice"), SessionSource::Agent, "from-agent")
        );
    }

    #[test]
    fn tier1_credential_hits_when_session_id_claim_present() {
        let sec = SecurityExtension {
            subject: Some(subject_with_session(
                Some("alice@corp.com"),
                Some("sess-from-token-789"),
            )),
            ..Default::default()
        };
        let ext = extensions_with_security(sec);

        let (sid, src) = resolve_session(&ext).expect("should resolve");
        assert_eq!(src, SessionSource::Credential);
        // Subject-bound, not the raw claim value.
        assert_eq!(
            sid,
            subject_scoped(
                Some("alice@corp.com"),
                SessionSource::Credential,
                "sess-from-token-789"
            )
        );
        assert_ne!(sid, "sess-from-token-789");
    }

    #[test]
    fn tier1_skips_empty_session_id_claim() {
        // Empty claim values should NOT win tier 1 — they degrade to
        // identity-derived. Otherwise an issuer accidentally putting
        // an empty string in the claim would yield "" as the session
        // key, which would alias every such request.
        let sec = SecurityExtension {
            subject: Some(subject_with_session(Some("alice"), Some(""))),
            ..Default::default()
        };
        let ext = extensions_with_security(sec);

        let (_, src) = resolve_session(&ext).expect("should fall through to identity");
        assert_eq!(src, SessionSource::Identity);
    }

    #[test]
    fn tier1_same_session_id_claim_different_subjects_are_distinct() {
        // The cross-principal guarantee for the token-claim tier. An
        // issuer that reuses a session_id value across multiple principals
        // (multi-tenant naming conventions, counters that don't carry the
        // subject, etc.) must NOT let one principal land in another's
        // session bucket. Direct mirror of the agent-tier test above.
        let mk = |sub: &str| -> SecurityExtension {
            SecurityExtension {
                subject: Some(subject_with_session(Some(sub), Some("issuer-shared-sid"))),
                ..Default::default()
            }
        };
        let (sid_a, _) = resolve_session(&extensions_with_security(mk("alice"))).unwrap();
        let (sid_b, _) = resolve_session(&extensions_with_security(mk("bob"))).unwrap();
        assert_ne!(
            sid_a, sid_b,
            "same JWT session_id claim under different subjects must not collide",
        );
    }

    #[test]
    fn tier1_stable_for_same_subject_and_session_id_claim() {
        // Same subject + same claim value → same key. A legit user's
        // session stays consistent across requests carrying the same
        // claim, so accumulated taint persists where it should.
        let mk = || -> Extensions {
            extensions_with_security(SecurityExtension {
                subject: Some(subject_with_session(Some("alice"), Some("claim-value-42"))),
                ..Default::default()
            })
        };
        let (sid1, _) = resolve_session(&mk()).unwrap();
        let (sid2, _) = resolve_session(&mk()).unwrap();
        assert_eq!(sid1, sid2);
    }

    #[test]
    fn tier1_no_subject_id_falls_through() {
        // A JWT carries a `session_id` claim but has no `sub` (subject
        // present but `id == None`). The token-claim tier has no safe
        // scope without a subject — must fall through. The identity tier
        // also requires a subject, so resolution returns None overall.
        let sec = SecurityExtension {
            subject: Some(subject_with_session(None, Some("claim-value"))),
            ..Default::default()
        };
        let ext = extensions_with_security(sec);
        assert!(
            resolve_session(&ext).is_none(),
            "claim with no subject id has no safe scope; must not honor",
        );
    }

    #[test]
    fn a_session_id_left_in_the_claims_bag_does_not_select_tier1() {
        let sec = SecurityExtension {
            subject: Some(SubjectExtension {
                id: Some("alice".into()),
                claims: [("session_id".to_owned(), serde_json::json!("bag-value"))].into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (_, src) = resolve_session(&extensions_with_security(sec))
            .expect("the identity tier still resolves");
        assert_eq!(
            src,
            SessionSource::Identity,
            "only the typed session id, set from a verified claim, feeds tier 1"
        );
    }

    #[test]
    fn tier1_wins_over_identity() {
        // Both a JWT session_id claim AND a full identity triple are
        // present. The token-claim tier must win over the identity tier.
        // Pins the priority explicitly — the happy-path test above omits
        // identity-tier inputs, so otherwise the ordering is only implicit.
        let sec = SecurityExtension {
            subject: Some(subject_with_session(Some("alice"), Some("from-claim"))),
            caller_workload: Some(WorkloadIdentity {
                client_id: Some("agent-007".into()),
                ..Default::default()
            }),
            this_workload: Some(WorkloadIdentity {
                client_id: Some("praxis-gateway".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ext = extensions_with_security(sec);

        let (sid, src) = resolve_session(&ext).unwrap();
        assert_eq!(
            src,
            SessionSource::Credential,
            "token-claim tier must win over identity tier when both are available",
        );
        assert_eq!(
            sid,
            subject_scoped(Some("alice"), SessionSource::Credential, "from-claim")
        );
    }

    /// Extensions with an asserted session id, an optional agent session and
    /// an optional credential session, for `subject`.
    fn asserted_ext(
        subject: Option<&str>,
        asserted: &str,
        agent_session: Option<&str>,
        credential_session: Option<&str>,
    ) -> Extensions {
        let agent = AgentExtension {
            session_id: agent_session.map(String::from),
            asserted_session_id: Some(asserted.into()),
            ..Default::default()
        };
        Extensions {
            agent: Some(Arc::new(agent)),
            security: Some(Arc::new(SecurityExtension {
                subject: Some(subject_with_session(subject, credential_session)),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    #[test]
    fn tier2_asserted_wins_over_identity_and_is_subject_bound() {
        let (sid, src) = resolve_session(&asserted_ext(Some("alice"), "conv-1", None, None))
            .expect("should resolve");
        assert_eq!(src, SessionSource::Asserted);
        assert_eq!(sid, asserted_key("alice", None, "conv-1"));
        assert_ne!(sid, "conv-1", "raw asserted value must not be the key");

        let (bob, _) = resolve_session(&asserted_ext(Some("bob"), "conv-1", None, None)).unwrap();
        assert_ne!(sid, bob, "the same asserted value under another subject");
    }

    /// The asserted key for `sub`, an optional calling workload and `raw`.
    fn asserted_key(sub: &str, actor: Option<&str>, raw: &str) -> String {
        session_key(
            SessionSource::Asserted,
            &[Some(sub), actor, None, Some(raw)],
        )
        .expect("selected SHA-256 backend is available")
    }

    #[test]
    fn tier2_asserted_keys_never_name_another_tiers_bucket() {
        let asserted = asserted_key("alice", None, "s-1");
        assert_ne!(
            asserted,
            subject_scoped(Some("alice"), SessionSource::Agent, "s-1")
        );
        assert_ne!(
            asserted,
            subject_scoped(Some("alice"), SessionSource::Credential, "s-1")
        );
    }

    #[test]
    fn tier2_asserted_sessions_are_separate_per_calling_workload() {
        // Two agents acting for one user cannot join each other's asserted
        // session by naming the same value, as the identity tier keeps them
        // apart.
        let with_agent = |agent: &str| {
            let mut ext = asserted_ext(Some("alice"), "conv-1", None, None);
            ext.security = Some(Arc::new(SecurityExtension {
                subject: Some(subject_with_session(Some("alice"), None)),
                caller_workload: Some(WorkloadIdentity {
                    client_id: Some(agent.into()),
                    ..Default::default()
                }),
                ..Default::default()
            }));
            resolve_session(&ext).expect("should resolve")
        };
        let (a, src) = with_agent("agent-a");
        assert_eq!(src, SessionSource::Asserted);
        assert_eq!(a, asserted_key("alice", Some("agent-a"), "conv-1"));
        let (b, _) = with_agent("agent-b");
        assert_ne!(a, b);
    }

    #[test]
    fn an_asserted_session_has_an_owner_of_its_own() {
        let ext = asserted_ext(Some("alice"), "conv-1", None, None);
        let owner = |source| {
            session_owner(&ext, source)
                .expect("selected SHA-256 backend is available")
                .expect("subject is present")
        };
        let verified = owner(SessionSource::Credential);
        assert_eq!(verified, owner(SessionSource::Agent));
        assert_eq!(verified, owner(SessionSource::Identity));
        assert_ne!(verified, owner(SessionSource::Asserted));
    }

    #[tokio::test]
    async fn filling_the_asserted_budget_leaves_verified_sessions_room() {
        use crate::session_store::{MemorySessionStore, SessionStore as _, SessionStoreError};

        let store = MemorySessionStore::with_limits(100, 3);
        let asserted = |value: &str| {
            let ext = asserted_ext(Some("alice"), value, None, None);
            let (key, source) = resolve_session(&ext).expect("should resolve");
            let owner = session_owner(&ext, source).unwrap().unwrap();
            (owner, key)
        };
        for value in ["c-1", "c-2", "c-3"] {
            let (owner, key) = asserted(value);
            store
                .append_owned_labels(&owner, &key, &["l".to_owned()])
                .await
                .expect("within the asserted budget");
        }
        let (owner, key) = asserted("c-4");
        assert!(matches!(
            store
                .append_owned_labels(&owner, &key, &["l".to_owned()])
                .await,
            Err(SessionStoreError::CapacityExceeded)
        ));

        let login = asserted_ext(Some("alice"), "c-5", None, Some("kc-login"));
        let (key, source) = resolve_session(&login).expect("should resolve");
        assert_eq!(source, SessionSource::Credential);
        let owner = session_owner(&login, source).unwrap().unwrap();
        store
            .append_owned_labels(&owner, &key, &["l".to_owned()])
            .await
            .expect("a verified session keeps its own budget");
    }

    #[test]
    fn tier2_asserted_ranks_below_agent_and_credential() {
        let (_, src) =
            resolve_session(&asserted_ext(Some("alice"), "conv-1", Some("host"), None)).unwrap();
        assert_eq!(src, SessionSource::Agent);

        let (sid, src) =
            resolve_session(&asserted_ext(Some("alice"), "conv-1", None, Some("kc-1"))).unwrap();
        assert_eq!(src, SessionSource::Credential);
        assert_eq!(
            sid,
            subject_scoped(Some("alice"), SessionSource::Credential, "kc-1"),
            "an asserted id cannot split a verified login"
        );
    }

    #[test]
    fn tier2_asserted_skips_empty_and_subjectless_values() {
        let (_, src) = resolve_session(&asserted_ext(Some("alice"), "", None, None)).unwrap();
        assert_eq!(src, SessionSource::Identity);
        assert_eq!(
            resolve_session(&asserted_ext(None, "conv-1", None, None)),
            None
        );
    }

    // The resolver never reads a request header itself. A host that opts in
    // maps one into `asserted_session_id` (tier 2). A spoofing-regression
    // guard lives below in `header_x_policy_session_id_is_ignored`.

    #[test]
    fn tier3_identity_derived_when_no_claim() {
        let sec = SecurityExtension {
            subject: Some(subject_with_session(Some("alice@corp.com"), None)),
            caller_workload: Some(WorkloadIdentity {
                client_id: Some("agent-007".into()),
                ..Default::default()
            }),
            this_workload: Some(WorkloadIdentity {
                client_id: Some("praxis-gateway".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ext = extensions_with_security(sec);

        let (sid, src) = resolve_session(&ext).expect("should resolve");
        assert_eq!(src, SessionSource::Identity);
        assert_eq!(
            sid,
            "ffc25705589ef3a8b5405d61c2b25b4761fe283cdebfc7d061371dcbf92fbb65"
        );
        // The full sha256 digest, 64 hex chars.
        assert_eq!(sid.len(), 64);
        assert!(sid.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn tier3_identity_is_stable_across_calls() {
        // Same triple → same session id. Property guarantees that
        // a token refresh (which doesn't change sub/caller/this) keeps
        // the session intact.
        let mk = || -> SecurityExtension {
            SecurityExtension {
                subject: Some(subject_with_session(Some("alice@corp.com"), None)),
                caller_workload: Some(WorkloadIdentity {
                    client_id: Some("agent-007".into()),
                    ..Default::default()
                }),
                this_workload: Some(WorkloadIdentity {
                    client_id: Some("praxis-gateway".into()),
                    ..Default::default()
                }),
                ..Default::default()
            }
        };
        let ext1 = extensions_with_security(mk());
        let ext2 = extensions_with_security(mk());
        let (sid1, _) = resolve_session(&ext1).unwrap();
        let (sid2, _) = resolve_session(&ext2).unwrap();
        assert_eq!(sid1, sid2);
    }

    #[test]
    fn tier3_distinguishes_different_users() {
        let alice = SecurityExtension {
            subject: Some(subject_with_session(Some("alice"), None)),
            ..Default::default()
        };
        let bob = SecurityExtension {
            subject: Some(subject_with_session(Some("bob"), None)),
            ..Default::default()
        };
        let (sid_a, _) = resolve_session(&extensions_with_security(alice)).unwrap();
        let (sid_b, _) = resolve_session(&extensions_with_security(bob)).unwrap();
        assert_ne!(sid_a, sid_b);
    }

    #[test]
    fn tier3_distinguishes_different_agents() {
        // Same user, two different agents → different sessions.
        // Important so a malicious agent's accumulated taints don't
        // affect a different agent that user runs.
        let mk = |agent: &str| -> SecurityExtension {
            SecurityExtension {
                subject: Some(subject_with_session(Some("alice"), None)),
                caller_workload: Some(WorkloadIdentity {
                    client_id: Some(agent.into()),
                    ..Default::default()
                }),
                ..Default::default()
            }
        };
        let (sid1, _) = resolve_session(&extensions_with_security(mk("agent-a"))).unwrap();
        let (sid2, _) = resolve_session(&extensions_with_security(mk("agent-b"))).unwrap();
        assert_ne!(sid1, sid2);
    }

    #[test]
    fn tier4_no_session_when_no_data() {
        let ext = Extensions::default();
        assert!(resolve_session(&ext).is_none());
    }

    #[test]
    fn tier4_no_session_when_no_subject_id() {
        // Security exists but no subject id → identity can't hash.
        // Claim is absent too. Should be None.
        let sec = SecurityExtension {
            subject: Some(SubjectExtension::default()), // id = None
            ..Default::default()
        };
        let ext = extensions_with_security(sec);
        assert!(resolve_session(&ext).is_none());
    }

    #[test]
    fn an_empty_subject_id_has_no_session_and_no_owner() {
        // Tokens with an empty `sub` must not share one session or budget.
        let mut agent = extensions_with_agent_and_subject("s-1", "");
        let mut with_asserted = AgentExtension::clone(agent.agent.as_deref().unwrap());
        with_asserted.asserted_session_id = Some("conv-1".into());
        agent.agent = Some(Arc::new(with_asserted));
        assert!(resolve_session(&agent).is_none());
        let identity = extensions_with_security(SecurityExtension {
            subject: Some(subject_with_session(Some(""), Some("kc-login"))),
            ..Default::default()
        });
        assert!(resolve_session(&identity).is_none());
        for source in [SessionSource::Agent, SessionSource::Asserted] {
            assert!(session_owner(&agent, source).unwrap().is_none());
        }
    }

    #[test]
    fn a_colon_in_the_subject_does_not_shift_into_the_session_id() {
        // Fields are length-prefixed, so `alice:ops` + `x` and `alice` +
        // `ops:x` are different inputs, not the same `alice:ops:x` string.
        let a = extensions_with_agent_and_subject("ops:x", "alice");
        let b = extensions_with_agent_and_subject("x", "alice:ops");
        let (a_sid, _) = resolve_session(&a).expect("a");
        let (b_sid, _) = resolve_session(&b).expect("b");
        assert_ne!(a_sid, b_sid, "two subjects must not share a session bucket");
    }

    #[test]
    fn an_agent_session_id_cannot_address_an_identity_bucket() {
        // A client-chosen session id spelling `{actor}:{aud}` must not land
        // in the identity bucket of another agent acting for the same user.
        let identity = extensions_with_security(SecurityExtension {
            subject: Some(subject_with_session(Some("alice@corp.com"), None)),
            caller_workload: Some(WorkloadIdentity {
                client_id: Some("agent-007".into()),
                ..Default::default()
            }),
            this_workload: Some(WorkloadIdentity {
                client_id: Some("praxis-gateway".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        let (identity_sid, src) = resolve_session(&identity).expect("identity tier");
        assert_eq!(src, SessionSource::Identity);

        let chosen =
            extensions_with_agent_and_subject("agent-007:praxis-gateway", "alice@corp.com");
        let (agent_sid, src) = resolve_session(&chosen).expect("agent tier");
        assert_eq!(src, SessionSource::Agent);
        assert_ne!(agent_sid, identity_sid, "tiers must not share a key space");
    }

    #[test]
    fn the_same_value_as_agent_session_id_and_signed_claim_keys_different_buckets() {
        // The tier is part of the key: a client-supplied session id cannot
        // name the bucket of an issuer-signed session claim.
        let header = extensions_with_agent_and_subject("sess-1", "alice");
        let claim = extensions_with_security(SecurityExtension {
            subject: Some(subject_with_session(Some("alice"), Some("sess-1"))),
            ..Default::default()
        });
        let (header_sid, src) = resolve_session(&header).unwrap();
        assert_eq!(src, SessionSource::Agent);
        let (claim_sid, src) = resolve_session(&claim).unwrap();
        assert_eq!(src, SessionSource::Credential);
        assert_ne!(header_sid, claim_sid);
    }

    #[test]
    fn an_absent_workload_and_a_workload_named_dash_key_different_buckets() {
        let mk = |actor: Option<&str>| {
            extensions_with_security(SecurityExtension {
                subject: Some(subject_with_session(Some("alice"), None)),
                caller_workload: actor.map(|a| WorkloadIdentity {
                    client_id: Some(a.into()),
                    ..Default::default()
                }),
                ..Default::default()
            })
        };
        let (absent, _) = resolve_session(&mk(None)).unwrap();
        let (dash, _) = resolve_session(&mk(Some("-"))).unwrap();
        assert_ne!(absent, dash);
    }

    #[test]
    fn every_verified_session_of_one_subject_has_one_owner() {
        let owner = |sid: &str, sub: &str| {
            super::session_owner(
                &extensions_with_agent_and_subject(sid, sub),
                SessionSource::Agent,
            )
            .unwrap()
            .expect("a subject owns its sessions")
        };
        assert_eq!(
            owner("s1", "alice"),
            owner("s2", "alice"),
            "fresh session ids stay under one owner"
        );
        assert_ne!(owner("s1", "alice"), owner("s1", "bob"));
        assert_ne!(
            owner("s1", "alice"),
            "alice",
            "the owner is a hash, not the subject"
        );
        assert!(
            super::session_owner(&Extensions::default(), SessionSource::Identity)
                .unwrap()
                .is_none(),
            "no subject, no owner"
        );
    }

    #[test]
    fn header_x_policy_session_id_is_ignored() {
        // The resolver never reads a raw request header: a client-chosen
        // value reaches it only when the host maps one into
        // `asserted_session_id`, subject-bound and audited as `asserted`.
        // This test pins that: the header is present, no other session
        // exists, and the resolver still falls through to identity-derived
        // rather than honoring the header.
        let sec = SecurityExtension {
            subject: Some(subject_with_session(Some("alice"), None)),
            caller_workload: Some(WorkloadIdentity {
                client_id: Some("agent-007".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut http = HttpExtension::default();
        http.request_headers
            .insert("X-PPE-Session-Id".into(), "sess-bob-stolen".into());
        let ext = Extensions {
            security: Some(Arc::new(sec)),
            http: Some(Arc::new(http)),
            ..Default::default()
        };

        let (sid, src) = resolve_session(&ext).expect("identity should still hit");
        assert_eq!(
            src,
            SessionSource::Identity,
            "header tier was removed; resolver must NOT honor X-PPE-Session-Id",
        );
        assert_ne!(
            sid, "sess-bob-stolen",
            "header value must never become the session id",
        );
    }
}
