//! # `barbican-backend-dlc` — DLC capability admission as a barbican `PolicyBackend`
//!
//! Brick 1 of the "verified attested enforcement checkpoint": route barbican's
//! non-bypassable tool-call interception through DLC's **machine-checked**
//! capability admission. Every `Allow` this backend returns is a
//! [`dlc_d::admission::Decision::Admit`], whose positive verdict is backed by the
//! verified `admit_joint` theorem in `dlc-core` (*no false admits*): an
//! invocation is admitted **iff** the authenticated issuer really signed an
//! Ed25519 capability granting that exact tool.
//!
//! ## Where this sits
//!
//! This is the **authority / delegation** half of the checkpoint — "may this
//! principal, by a signed (and later delegated) capability, invoke this action?"
//! — evaluated at the harness boundary. The orthogonal **information-flow** half
//! ("does the data flow admit, at sufficient assurance?") stays in nucleus's
//! tool-proxy IFC kernel behind the routed `nucleus_*` tools. Both decisions are
//! over the same `CapabilityLattice` (DLC's `Label` is a Lean alias of nucleus's
//! type); brick 1 uses the proven *tool-capability* fragment, and the fuller
//! label-lattice + `⊓` delegation-chain evaluation is brick 2.
//!
//! ## Trust boundary (important)
//!
//! The caller **principal** must come from the authenticated session (its SVID),
//! NEVER from the presented credential — otherwise a caller could name itself.
//! [`CredentialSource`] encodes exactly that split: it resolves the principal
//! from trusted session state and pairs it with the credential the caller
//! presented for this tool. A missing principal or missing credential is a
//! fail-closed `Deny`.

use barbican_core::{Decision, PolicyBackend, ToolCall};
use dlc_core::principal::Principal;
use dlc_core::syntax::Signature;

pub use dlc_core::judgment::KeyRing;

/// A caller's authenticated identity paired with the capability they presented
/// for a specific tool call. The `issuer` is authoritative (from the session's
/// SVID); the `signature` is what the caller supplied and DLC will verify.
#[derive(Debug, Clone)]
pub struct ResolvedCredential {
    /// The authenticated caller principal (from the session SVID, not the wire).
    pub issuer: Principal,
    /// The Ed25519 capability signature the caller presented for this tool.
    pub signature: Signature,
}

/// Resolve the authenticated caller and their presented capability for a call.
///
/// Implementors MUST derive `issuer` from trusted session state (the SVID keyed
/// by [`ToolCall::session_id`]), and return `None` whenever there is no
/// authenticated principal or no credential presented for the requested tool —
/// which the backend turns into a fail-closed `Deny`.
pub trait CredentialSource {
    /// Return the `(issuer, signature)` for this call, or `None` to deny.
    fn resolve(&self, call: &ToolCall) -> Option<ResolvedCredential>;
}

/// A barbican `PolicyBackend` whose verdict is DLC capability admission.
///
/// Construct with the trusted [`KeyRing`] (the issuers whose signatures are
/// honored) and a [`CredentialSource`] (how a call maps to an authenticated
/// principal + presented credential).
pub struct DlcBackend<C: CredentialSource> {
    keyring: KeyRing,
    credentials: C,
}

impl<C: CredentialSource> DlcBackend<C> {
    /// Build a backend over a trusted keyring and a credential source.
    pub fn new(keyring: KeyRing, credentials: C) -> Self {
        Self {
            keyring,
            credentials,
        }
    }
}

impl<C: CredentialSource> PolicyBackend for DlcBackend<C> {
    fn decide(&self, call: &ToolCall) -> Decision {
        // No authenticated principal or no presented credential ⇒ fail-closed.
        let Some(cred) = self.credentials.resolve(call) else {
            return Decision::Deny {
                reason: format!(
                    "no DLC capability presented for tool `{}` (fail-closed)",
                    call.tool
                ),
            };
        };
        // The verified admission check: Admit iff `issuer` signed a capability
        // for THIS tool (Ed25519 over the tool's cap message). Any failure —
        // bad signature, unknown issuer, or a cap minted for a different tool —
        // is a fail-closed Deny (this is what `admit_joint` rules out for Admit).
        match dlc_d::admission::decide(&self.keyring, &cred.issuer, &call.tool, &cred.signature) {
            dlc_d::admission::Decision::Admit => Decision::Allow,
            dlc_d::admission::Decision::Deny(reason) => Decision::Deny {
                reason: format!("DLC deny: {reason}"),
            },
        }
    }
}

/// The capabilities an authenticated session carries: its principal plus the
/// per-tool signatures it has been granted. Models "the session's SVID gives the
/// principal, and the agent presents the signed caps it holds."
#[derive(Debug, Clone, Default)]
pub struct SessionCredentials {
    /// The authenticated principal for this session (from its SVID).
    pub issuer: Option<Principal>,
    /// Signed capabilities the session holds, keyed by tool name.
    pub caps: std::collections::HashMap<String, Signature>,
}

/// An in-memory [`CredentialSource`] keyed by `session_id`. Suitable for tests
/// and simple deployments; a production source resolves the principal from the
/// live SVID and the signature from the presented credential.
#[derive(Debug, Clone, Default)]
pub struct MapCredentialSource {
    /// `session_id` → the session's authenticated principal + held capabilities.
    pub sessions: std::collections::HashMap<String, SessionCredentials>,
}

impl CredentialSource for MapCredentialSource {
    fn resolve(&self, call: &ToolCall) -> Option<ResolvedCredential> {
        let session = self.sessions.get(call.session_id.as_deref()?)?;
        let issuer = session.issuer.clone()?;
        let signature = session.caps.get(&call.tool)?.clone();
        Some(ResolvedCredential { issuer, signature })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dlc_core::principal::{KeyRecord, PrincipalId};
    use std::collections::HashMap;

    /// Mint an issuer keypair, a keyring trusting it, and a signed capability for
    /// `tool` — mirroring `dlc-d`'s own admission-test construction.
    fn issuer_and_keyring(seed: u8) -> (Principal, KeyRing, [u8; 32]) {
        let s = [seed; 32];
        let pk = dlc_crypto::ed25519::public_key(&s);
        let issuer = Principal::Atom(PrincipalId(pk));
        let keyring = KeyRing {
            entries: vec![KeyRecord {
                principal: PrincipalId(pk),
                alg: 0,
                public_key: pk.to_vec(),
            }],
        };
        (issuer, keyring, s)
    }

    /// Sign a capability granting `tool`, from the seed's key.
    fn sign_cap(seed: &[u8; 32], tool: &str) -> Signature {
        let mut msg = b"dlc-d/cap-invoke:".to_vec();
        msg.extend_from_slice(&dlc_d::admission::cap_atom(tool).to_le_bytes());
        Signature {
            alg: 0,
            bytes: dlc_crypto::ed25519::sign(seed, &msg).to_vec(),
        }
    }

    fn call(tool: &str, session: Option<&str>) -> ToolCall {
        ToolCall {
            tool: tool.to_string(),
            input: serde_json::json!({}),
            session_id: session.map(str::to_string),
            cwd: None,
        }
    }

    /// A session that holds a real signed cap for `tool` is ADMITTED for it.
    #[test]
    fn valid_capability_is_admitted() {
        let (issuer, keyring, seed) = issuer_and_keyring(5);
        let mut caps = HashMap::new();
        caps.insert("Bash".to_string(), sign_cap(&seed, "Bash"));
        let mut sessions = HashMap::new();
        sessions.insert(
            "s1".to_string(),
            SessionCredentials {
                issuer: Some(issuer),
                caps,
            },
        );
        let backend = DlcBackend::new(keyring, MapCredentialSource { sessions });

        assert_eq!(backend.decide(&call("Bash", Some("s1"))), Decision::Allow);
    }

    /// A tool the session holds NO cap for is denied, fail-closed (the credential
    /// source returns `None`, so DLC is never even consulted — deny by default).
    #[test]
    fn tool_without_a_capability_is_denied() {
        let (issuer, keyring, seed) = issuer_and_keyring(5);
        let mut caps = HashMap::new();
        caps.insert("Bash".to_string(), sign_cap(&seed, "Bash"));
        let mut sessions = HashMap::new();
        sessions.insert(
            "s1".to_string(),
            SessionCredentials {
                issuer: Some(issuer),
                caps,
            },
        );
        let backend = DlcBackend::new(keyring, MapCredentialSource { sessions });

        // Holds a cap for Bash, but calls WebFetch.
        assert!(matches!(
            backend.decide(&call("WebFetch", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// **Anti-vacuity + tool-binding:** a cap genuinely signed for `Bash`, but
    /// PRESENTED under a `WebFetch` call, is denied — DLC verifies the signature
    /// over `cap_atom(WebFetch)`, which the `Bash` signature does not satisfy.
    /// This proves the backend actually runs the cryptographic check (a
    /// pass-through would have admitted it) and that caps are tool-bound.
    #[test]
    fn a_capability_for_one_tool_does_not_admit_another() {
        let (issuer, keyring, seed) = issuer_and_keyring(5);
        // The session presents its Bash-signed cap under the WebFetch tool name.
        let mut caps = HashMap::new();
        caps.insert("WebFetch".to_string(), sign_cap(&seed, "Bash"));
        let mut sessions = HashMap::new();
        sessions.insert(
            "s1".to_string(),
            SessionCredentials {
                issuer: Some(issuer),
                caps,
            },
        );
        let backend = DlcBackend::new(keyring, MapCredentialSource { sessions });

        assert!(matches!(
            backend.decide(&call("WebFetch", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// A forged signature (random bytes) is denied, fail-closed.
    #[test]
    fn a_forged_signature_is_denied() {
        let (issuer, keyring, _seed) = issuer_and_keyring(5);
        let mut caps = HashMap::new();
        caps.insert(
            "Bash".to_string(),
            Signature {
                alg: 0,
                bytes: vec![0u8; 64],
            },
        );
        let mut sessions = HashMap::new();
        sessions.insert(
            "s1".to_string(),
            SessionCredentials {
                issuer: Some(issuer),
                caps,
            },
        );
        let backend = DlcBackend::new(keyring, MapCredentialSource { sessions });

        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// **Anti-vacuity control:** a genuinely-signed cap whose issuer is NOT in
    /// the trusted keyring is denied — proving the keyring check is load-bearing,
    /// not that `Deny` is a constant. The `valid_capability_is_admitted` test is
    /// the same construction WITH the issuer trusted, so the verdict flips on
    /// exactly the trust fact.
    #[test]
    fn a_signed_cap_from_an_untrusted_issuer_is_denied() {
        let (issuer, _issuer_keyring, seed) = issuer_and_keyring(5);
        // Trust a DIFFERENT issuer (seed 9), not the one who signed.
        let (_other, foreign_keyring, _) = issuer_and_keyring(9);
        let mut caps = HashMap::new();
        caps.insert("Bash".to_string(), sign_cap(&seed, "Bash"));
        let mut sessions = HashMap::new();
        sessions.insert(
            "s1".to_string(),
            SessionCredentials {
                issuer: Some(issuer),
                caps,
            },
        );
        let backend = DlcBackend::new(foreign_keyring, MapCredentialSource { sessions });

        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// A call with no authenticated session is denied (no principal ⇒ no
    /// authority).
    #[test]
    fn a_call_without_a_session_is_denied() {
        let (_issuer, keyring, _seed) = issuer_and_keyring(5);
        let backend = DlcBackend::new(keyring, MapCredentialSource::default());

        assert!(matches!(
            backend.decide(&call("Bash", None)),
            Decision::Deny { .. }
        ));
    }
}
