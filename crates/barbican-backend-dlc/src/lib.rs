//! # `barbican-backend-dlc` — DLC capability admission as a barbican `PolicyBackend`
//!
//! Routes barbican's non-bypassable tool-call interception through DLC's
//! **machine-checked** capability admission — the *authority / delegation* half
//! of the verified attested enforcement checkpoint. (The orthogonal
//! *information-flow* half stays in nucleus's proven IFC kernel behind the routed
//! `nucleus_*` tools.)
//!
//! Two credential shapes are admitted:
//!
//! * **Direct** (brick 1) — the caller is itself a trusted issuer holding a
//!   signed capability for the tool. `Allow` iff [`dlc_d::admission::decide`]
//!   admits, whose positive verdict is backed by the verified `admit_joint`
//!   theorem (*no false admits*).
//!
//! * **Delegated** (brick 2) — the caller derived its authority from a signed,
//!   no-splice-verified **delegation** by a trusted root (DLC's `⊓` "acting-as"
//!   chain). The caller need NOT be a trusted issuer itself; the delegation is
//!   *load-bearing*. `Allow` requires all three fences, joined not collapsed:
//!     1. the caller authentically signed the invocation (checked against its
//!        own SVID key — authenticity, not authority);
//!     2. a **trusted root** signed a delegation of *this tool* to *this caller*
//!        ([`verify_in_keyring`](dlc_crypto::signed_term::verify_in_keyring), real
//!        Ed25519);
//!     3. the delegation type-checks with **no chain-splicing**
//!        ([`decide_pure`](dlc_core::decide::decide_pure) over `Term::Delegate`,
//!        the verified `rust_infer_sound` fragment).
//!
//! ## Trust boundary
//!
//! The caller **principal** and its **authenticating key** come from the
//! authenticated session (its SVID), never from the presented credential — see
//! [`CredentialSource`]. The backend's own [`KeyRing`] holds only **trusted
//! roots** (authorities); a delegated caller's key is used solely to verify that
//! the caller signed its own invocation, never as a grant of authority.
//!
//! ## Honest scope
//!
//! `decide_pure`'s `says-I` signature check is stubbed (Tier-2), so this backend
//! verifies every signature *itself* with real Ed25519 and uses `decide_pure`
//! only for the delegation *structure* (no-splicing) — the two fences DLC's own
//! runtime documents as "joined at admission, not collapsed". Attenuating the
//! delegated authority over nucleus's `CapabilityLattice` (DLC's `Label`) is the
//! next brick; DLC's Rust `Label` is still a placeholder, so it is deferred here.

use barbican_core::{Decision, PolicyBackend, ToolCall};
use dlc_core::decide::decide_pure;
use dlc_core::judgment::{Ctx, KeyRing, TypingProblem};
use dlc_core::principal::{KeyRecord, Principal};
use dlc_core::syntax::{Prop, Signature, Term};

pub use dlc_core::judgment::KeyRing as TrustedKeyRing;

/// A trusted root's signed delegation of a tool capability to the caller.
#[derive(Debug, Clone)]
pub struct Delegation {
    /// The delegating principal — MUST be a trusted authority (in the backend's
    /// keyring) for the delegation to carry weight.
    pub root: Principal,
    /// The root's Ed25519 signature over `delegate-invoke:<agent-id><tool-atom>`,
    /// binding the delegation to exactly this caller and tool.
    pub signature: Signature,
}

/// A caller's authenticated identity, its own key, and the capability it
/// presented for a specific call.
#[derive(Debug, Clone)]
pub struct ResolvedCredential {
    /// The authenticated caller principal (from the session SVID, not the wire).
    pub issuer: Principal,
    /// The caller's own signing key (from its SVID). Required for a delegated
    /// credential — it verifies the caller signed its *own* invocation. Optional
    /// for a direct credential, where the caller is looked up in the trusted
    /// keyring instead.
    pub issuer_key: Option<KeyRecord>,
    /// The caller's Ed25519 signature over the tool's capability atom.
    pub invocation_sig: Signature,
    /// Present iff the caller's authority is delegated (brick 2). Absent for a
    /// direct capability (brick 1).
    pub delegation: Option<Delegation>,
}

/// Resolve the authenticated caller + presented credential for a call.
///
/// Implementors MUST derive `issuer` (and `issuer_key`) from trusted session
/// state keyed by [`ToolCall::session_id`], and return `None` whenever there is
/// no authenticated principal or no credential presented — a fail-closed `Deny`.
pub trait CredentialSource {
    /// Return the resolved credential for this call, or `None` to deny.
    fn resolve(&self, call: &ToolCall) -> Option<ResolvedCredential>;
}

/// A barbican `PolicyBackend` whose verdict is DLC capability admission.
///
/// Construct with the trusted [`KeyRing`] (the **roots** whose signatures are
/// honored as authority) and a [`CredentialSource`].
pub struct DlcBackend<C: CredentialSource> {
    keyring: KeyRing,
    credentials: C,
}

impl<C: CredentialSource> DlcBackend<C> {
    /// Build a backend over a trusted-root keyring and a credential source.
    pub fn new(keyring: KeyRing, credentials: C) -> Self {
        Self {
            keyring,
            credentials,
        }
    }
}

/// The domain-separated message a root signs to delegate `invoke(tool)` to
/// `agent`: binds the grant to exactly this delegatee AND tool, so a delegation
/// cannot be replayed for another agent or another tool. Returns `None` for a
/// non-atomic principal (delegation targets a concrete agent id).
///
/// NOTE: this encoding is provisional — the canonical delegation wire format is a
/// reserved decision. It mirrors the shape of `dlc-d`'s `cap-invoke` message.
fn delegation_message(agent: &Principal, tool: &str) -> Option<Vec<u8>> {
    let Principal::Atom(pid) = agent else {
        return None;
    };
    let mut m = b"dlc-d/delegate-invoke:".to_vec();
    m.extend_from_slice(&pid.0);
    m.extend_from_slice(&dlc_d::admission::cap_atom(tool).to_le_bytes());
    Some(m)
}

/// The delegation composes with **no chain-splicing**, via DLC's verified
/// `decide_pure`: `root says (agent speaks-for root)` and `agent says
/// Atom(tool_atom)` compose to `(root ⊓ agent) says Atom(tool_atom)`. Returns
/// `false` for any structure the verified `Term::Delegate` rule rejects.
fn delegation_well_typed(root: &Principal, agent: &Principal, tool_atom: u32) -> bool {
    let speaks_for = Prop::SpeaksFor(agent.clone(), root.clone());
    let phi = Prop::Atom(tool_atom);
    // decide_pure's `says-I` signature slot is stubbed (we verify signatures
    // separately with real Ed25519), so a placeholder signature is correct here.
    let placeholder = Signature {
        alg: 0,
        bytes: vec![0u8; 64],
    };
    // m : root says (agent speaks-for root);  n : agent says Atom(tool_atom)
    let m = Term::Sign(root.clone(), Box::new(Term::Var(0)), placeholder.clone());
    let n = Term::Sign(agent.clone(), Box::new(Term::Var(1)), placeholder);
    // Var(0) : speaks_for (head), Var(1) : phi.
    let ctx = Ctx::empty().cons_a(phi.clone()).cons_a(speaks_for);
    let term = Term::Delegate(Box::new(m), Box::new(n));
    let prop = Prop::Says(
        Principal::Acting(Box::new(root.clone()), Box::new(agent.clone())),
        Box::new(phi),
    );
    decide_pure(&TypingProblem { ctx, term, prop })
}

impl<C: CredentialSource> PolicyBackend for DlcBackend<C> {
    fn decide(&self, call: &ToolCall) -> Decision {
        let Some(cred) = self.credentials.resolve(call) else {
            return Decision::Deny {
                reason: format!(
                    "no DLC capability presented for tool `{}` (fail-closed)",
                    call.tool
                ),
            };
        };

        match &cred.delegation {
            // --- Direct capability (brick 1): the caller is a trusted issuer. ---
            None => {
                match dlc_d::admission::decide(
                    &self.keyring,
                    &cred.issuer,
                    &call.tool,
                    &cred.invocation_sig,
                ) {
                    dlc_d::admission::Decision::Admit => Decision::Allow,
                    dlc_d::admission::Decision::Deny(reason) => Decision::Deny {
                        reason: format!("DLC deny: {reason}"),
                    },
                }
            }

            // --- Delegated authority (brick 2): trusted root ⊓ caller. ---
            Some(deleg) => {
                // (1) Authenticity: the caller signed its OWN invocation, checked
                // against its SVID key — NOT the trusted keyring (which would
                // grant it direct authority). No key ⇒ cannot even authenticate.
                let Some(agent_key) = &cred.issuer_key else {
                    return Decision::Deny {
                        reason: "delegated credential is missing the caller's authenticating key"
                            .into(),
                    };
                };
                let agent_keyring = KeyRing {
                    entries: vec![agent_key.clone()],
                };
                if !dlc_d::admission::decide(
                    &agent_keyring,
                    &cred.issuer,
                    &call.tool,
                    &cred.invocation_sig,
                )
                .is_admit()
                {
                    return Decision::Deny {
                        reason: format!(
                            "caller did not authentically sign an invocation of `{}`",
                            call.tool
                        ),
                    };
                }

                // (2) Authority: a TRUSTED root signed a delegation of this tool
                // to this exact caller (real Ed25519 over the bound message).
                let Some(msg) = delegation_message(&cred.issuer, &call.tool) else {
                    return Decision::Deny {
                        reason: "caller is not an atomic principal; cannot bind a delegation"
                            .into(),
                    };
                };
                if dlc_crypto::signed_term::verify_in_keyring(
                    &self.keyring,
                    &deleg.root,
                    &msg,
                    &deleg.signature,
                )
                .is_err()
                {
                    return Decision::Deny {
                        reason: format!(
                            "no trusted-root delegation of `{}` to this caller",
                            call.tool
                        ),
                    };
                }

                // (3) Structure: the delegation type-checks with no splicing
                // (DLC's verified decide_pure over Term::Delegate).
                if !delegation_well_typed(
                    &deleg.root,
                    &cred.issuer,
                    dlc_d::admission::cap_atom(&call.tool),
                ) {
                    return Decision::Deny {
                        reason: "delegation does not type-check (chain-splicing rejected)".into(),
                    };
                }

                Decision::Allow
            }
        }
    }
}

/// A capability a session holds for one tool: its invocation signature and, if
/// its authority is delegated, the trusted-root delegation that grants it.
#[derive(Debug, Clone)]
pub struct HeldCap {
    /// The caller's signature over the tool's capability atom.
    pub invocation_sig: Signature,
    /// Present iff this capability is delegated (brick 2).
    pub delegation: Option<Delegation>,
}

/// The capabilities an authenticated session carries.
#[derive(Debug, Clone, Default)]
pub struct SessionCredentials {
    /// The authenticated principal for this session (from its SVID).
    pub issuer: Option<Principal>,
    /// The caller's own signing key (from its SVID) — needed for delegated caps.
    pub issuer_key: Option<KeyRecord>,
    /// Held capabilities, keyed by tool name.
    pub caps: std::collections::HashMap<String, HeldCap>,
}

/// An in-memory [`CredentialSource`] keyed by `session_id`. For tests and simple
/// deployments; a production source resolves the principal + key from the live
/// SVID and the signatures from the presented credential.
#[derive(Debug, Clone, Default)]
pub struct MapCredentialSource {
    /// `session_id` → the session's principal, key, and held capabilities.
    pub sessions: std::collections::HashMap<String, SessionCredentials>,
}

impl CredentialSource for MapCredentialSource {
    fn resolve(&self, call: &ToolCall) -> Option<ResolvedCredential> {
        let session = self.sessions.get(call.session_id.as_deref()?)?;
        let held = session.caps.get(&call.tool)?;
        Some(ResolvedCredential {
            issuer: session.issuer.clone()?,
            issuer_key: session.issuer_key.clone(),
            invocation_sig: held.invocation_sig.clone(),
            delegation: held.delegation.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dlc_core::principal::PrincipalId;
    use std::collections::HashMap;

    /// A minted principal: its Ed25519 seed, atomic principal, and key record.
    struct Party {
        seed: [u8; 32],
        principal: Principal,
        key: KeyRecord,
    }

    fn party(seed: u8) -> Party {
        let s = [seed; 32];
        let pk = dlc_crypto::ed25519::public_key(&s);
        Party {
            seed: s,
            principal: Principal::Atom(PrincipalId(pk)),
            key: KeyRecord {
                principal: PrincipalId(pk),
                alg: 0,
                public_key: pk.to_vec(),
            },
        }
    }

    fn keyring_of(parties: &[&Party]) -> KeyRing {
        KeyRing {
            entries: parties.iter().map(|p| p.key.clone()).collect(),
        }
    }

    /// Sign a capability granting `tool` (the caller asserting the invocation).
    fn sign_invocation(seed: &[u8; 32], tool: &str) -> Signature {
        let mut msg = b"dlc-d/cap-invoke:".to_vec();
        msg.extend_from_slice(&dlc_d::admission::cap_atom(tool).to_le_bytes());
        Signature {
            alg: 0,
            bytes: dlc_crypto::ed25519::sign(seed, &msg).to_vec(),
        }
    }

    /// A root signs a delegation of `invoke(tool)` to `agent`.
    fn sign_delegation(root_seed: &[u8; 32], agent: &Principal, tool: &str) -> Signature {
        let msg = delegation_message(agent, tool).unwrap();
        Signature {
            alg: 0,
            bytes: dlc_crypto::ed25519::sign(root_seed, &msg).to_vec(),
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

    fn one_session(sc: SessionCredentials) -> MapCredentialSource {
        let mut sessions = HashMap::new();
        sessions.insert("s1".to_string(), sc);
        MapCredentialSource { sessions }
    }

    // ----------------------------- Brick 1: direct -----------------------------

    #[test]
    fn direct_valid_capability_is_admitted() {
        let issuer = party(5);
        let caps = HashMap::from([(
            "Bash".to_string(),
            HeldCap {
                invocation_sig: sign_invocation(&issuer.seed, "Bash"),
                delegation: None,
            },
        )]);
        let src = one_session(SessionCredentials {
            issuer: Some(issuer.principal.clone()),
            issuer_key: None,
            caps,
        });
        let backend = DlcBackend::new(keyring_of(&[&issuer]), src);
        assert_eq!(backend.decide(&call("Bash", Some("s1"))), Decision::Allow);
    }

    #[test]
    fn direct_tool_without_a_capability_is_denied() {
        let issuer = party(5);
        let caps = HashMap::from([(
            "Bash".to_string(),
            HeldCap {
                invocation_sig: sign_invocation(&issuer.seed, "Bash"),
                delegation: None,
            },
        )]);
        let src = one_session(SessionCredentials {
            issuer: Some(issuer.principal.clone()),
            issuer_key: None,
            caps,
        });
        let backend = DlcBackend::new(keyring_of(&[&issuer]), src);
        assert!(matches!(
            backend.decide(&call("WebFetch", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// Anti-vacuity + tool-binding: a `Bash`-signed cap presented under `WebFetch`
    /// is denied — proves the crypto check runs and caps are tool-bound.
    #[test]
    fn direct_capability_for_one_tool_does_not_admit_another() {
        let issuer = party(5);
        let caps = HashMap::from([(
            "WebFetch".to_string(),
            HeldCap {
                invocation_sig: sign_invocation(&issuer.seed, "Bash"),
                delegation: None,
            },
        )]);
        let src = one_session(SessionCredentials {
            issuer: Some(issuer.principal.clone()),
            issuer_key: None,
            caps,
        });
        let backend = DlcBackend::new(keyring_of(&[&issuer]), src);
        assert!(matches!(
            backend.decide(&call("WebFetch", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn direct_untrusted_issuer_is_denied() {
        let issuer = party(5);
        let foreign = party(9);
        let caps = HashMap::from([(
            "Bash".to_string(),
            HeldCap {
                invocation_sig: sign_invocation(&issuer.seed, "Bash"),
                delegation: None,
            },
        )]);
        let src = one_session(SessionCredentials {
            issuer: Some(issuer.principal.clone()),
            issuer_key: None,
            caps,
        });
        // Trust only `foreign`, not the signer.
        let backend = DlcBackend::new(keyring_of(&[&foreign]), src);
        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn no_session_is_denied() {
        let issuer = party(5);
        let backend = DlcBackend::new(keyring_of(&[&issuer]), MapCredentialSource::default());
        assert!(matches!(
            backend.decide(&call("Bash", None)),
            Decision::Deny { .. }
        ));
    }

    // -------------------------- Brick 2: delegation ----------------------------

    /// A valid delegation: a trusted root delegates `invoke(Bash)` to an agent
    /// that is NOT itself a trusted issuer; the agent signs the invocation → Allow.
    #[test]
    fn delegated_valid_authority_is_admitted() {
        let root = party(1);
        let agent = party(2);
        let caps = HashMap::from([(
            "Bash".to_string(),
            HeldCap {
                invocation_sig: sign_invocation(&agent.seed, "Bash"),
                delegation: Some(Delegation {
                    root: root.principal.clone(),
                    signature: sign_delegation(&root.seed, &agent.principal, "Bash"),
                }),
            },
        )]);
        let src = one_session(SessionCredentials {
            issuer: Some(agent.principal.clone()),
            issuer_key: Some(agent.key.clone()),
            caps,
        });
        // Keyring trusts ONLY the root — the agent has no direct authority.
        let backend = DlcBackend::new(keyring_of(&[&root]), src);
        assert_eq!(backend.decide(&call("Bash", Some("s1"))), Decision::Allow);
    }

    /// **The delegation is load-bearing:** the same agent + invocation, but with
    /// no delegation, is denied — the agent is not a trusted issuer, so only the
    /// trusted-root delegation admits it. The verdict flips on exactly the
    /// delegation.
    #[test]
    fn without_the_delegation_the_agent_is_denied() {
        let root = party(1);
        let agent = party(2);
        let caps = HashMap::from([(
            "Bash".to_string(),
            HeldCap {
                invocation_sig: sign_invocation(&agent.seed, "Bash"),
                delegation: None, // <- removed
            },
        )]);
        let src = one_session(SessionCredentials {
            issuer: Some(agent.principal.clone()),
            issuer_key: Some(agent.key.clone()),
            caps,
        });
        let backend = DlcBackend::new(keyring_of(&[&root]), src);
        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// A delegation signed by an UNTRUSTED root (not in the keyring) is denied.
    #[test]
    fn delegation_from_an_untrusted_root_is_denied() {
        let real_root = party(1);
        let impostor = party(7);
        let agent = party(2);
        let caps = HashMap::from([(
            "Bash".to_string(),
            HeldCap {
                invocation_sig: sign_invocation(&agent.seed, "Bash"),
                // Signed by the impostor, who is NOT in the trusted keyring.
                delegation: Some(Delegation {
                    root: impostor.principal.clone(),
                    signature: sign_delegation(&impostor.seed, &agent.principal, "Bash"),
                }),
            },
        )]);
        let src = one_session(SessionCredentials {
            issuer: Some(agent.principal.clone()),
            issuer_key: Some(agent.key.clone()),
            caps,
        });
        let backend = DlcBackend::new(keyring_of(&[&real_root]), src);
        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// A delegation minted for a DIFFERENT agent cannot be replayed by this one
    /// (the delegation message binds the delegatee id).
    #[test]
    fn a_delegation_bound_to_another_agent_is_denied() {
        let root = party(1);
        let agent = party(2);
        let other_agent = party(3);
        let caps = HashMap::from([(
            "Bash".to_string(),
            HeldCap {
                invocation_sig: sign_invocation(&agent.seed, "Bash"),
                // Root delegated to `other_agent`, but `agent` presents it.
                delegation: Some(Delegation {
                    root: root.principal.clone(),
                    signature: sign_delegation(&root.seed, &other_agent.principal, "Bash"),
                }),
            },
        )]);
        let src = one_session(SessionCredentials {
            issuer: Some(agent.principal.clone()),
            issuer_key: Some(agent.key.clone()),
            caps,
        });
        let backend = DlcBackend::new(keyring_of(&[&root]), src);
        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// A delegation for a DIFFERENT tool cannot authorize this one.
    #[test]
    fn a_delegation_for_another_tool_is_denied() {
        let root = party(1);
        let agent = party(2);
        let caps = HashMap::from([(
            "WebFetch".to_string(),
            HeldCap {
                invocation_sig: sign_invocation(&agent.seed, "WebFetch"),
                // Root delegated `Bash`, but the caller invokes `WebFetch`.
                delegation: Some(Delegation {
                    root: root.principal.clone(),
                    signature: sign_delegation(&root.seed, &agent.principal, "Bash"),
                }),
            },
        )]);
        let src = one_session(SessionCredentials {
            issuer: Some(agent.principal.clone()),
            issuer_key: Some(agent.key.clone()),
            caps,
        });
        let backend = DlcBackend::new(keyring_of(&[&root]), src);
        assert!(matches!(
            backend.decide(&call("WebFetch", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// A forged agent invocation (garbage signature) is denied even with a valid
    /// root delegation — all three fences must hold.
    #[test]
    fn a_forged_invocation_under_a_valid_delegation_is_denied() {
        let root = party(1);
        let agent = party(2);
        let caps = HashMap::from([(
            "Bash".to_string(),
            HeldCap {
                invocation_sig: Signature {
                    alg: 0,
                    bytes: vec![0u8; 64],
                },
                delegation: Some(Delegation {
                    root: root.principal.clone(),
                    signature: sign_delegation(&root.seed, &agent.principal, "Bash"),
                }),
            },
        )]);
        let src = one_session(SessionCredentials {
            issuer: Some(agent.principal.clone()),
            issuer_key: Some(agent.key.clone()),
            caps,
        });
        let backend = DlcBackend::new(keyring_of(&[&root]), src);
        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// **Anti-vacuity for the structural gate:** DLC's `decide_pure` rejects a
    /// spliced delegation — `root says (agent speaks-for a THIRD party)` does not
    /// compose to `(root ⊓ agent) says φ`. Proves the no-splicing check is real.
    #[test]
    fn decide_pure_rejects_a_spliced_delegation() {
        let root = party(1);
        let agent = party(2);
        let third = party(3);
        let phi = Prop::Atom(dlc_d::admission::cap_atom("Bash"));
        let placeholder = Signature {
            alg: 0,
            bytes: vec![0u8; 64],
        };
        // root says (THIRD speaks-for root)  — not `agent`.
        let m = Term::Sign(
            root.principal.clone(),
            Box::new(Term::Var(0)),
            placeholder.clone(),
        );
        let n = Term::Sign(agent.principal.clone(), Box::new(Term::Var(1)), placeholder);
        let ctx = Ctx::empty().cons_a(phi.clone()).cons_a(Prop::SpeaksFor(
            third.principal.clone(),
            root.principal.clone(),
        ));
        let term = Term::Delegate(Box::new(m), Box::new(n));
        // Claim it authorizes (root ⊓ agent) anyway — must be rejected.
        let prop = Prop::Says(
            Principal::Acting(
                Box::new(root.principal.clone()),
                Box::new(agent.principal.clone()),
            ),
            Box::new(phi),
        );
        assert!(!decide_pure(&TypingProblem { ctx, term, prop }));

        // And the well-formed builder accepts the honest chain (non-vacuous).
        assert!(delegation_well_typed(
            &root.principal,
            &agent.principal,
            dlc_d::admission::cap_atom("Bash")
        ));
    }
}
