//! # `barbican-backend-dlc` — DLC capability admission as a barbican `PolicyBackend`
//!
//! Routes barbican's non-bypassable tool-call interception through DLC's
//! **machine-checked** capability admission — the *authority / delegation* half
//! of the verified attested enforcement checkpoint. A tool call is `Allow`ed only
//! when BOTH hold:
//!
//! 1. **Authority** — the caller holds a valid capability for the tool, either a
//!    direct trusted-issuer signature (brick 1, backed by DLC's `admit_joint`) or
//!    a signed, no-splice-verified **delegation** from a trusted root (brick 2,
//!    DLC's `⊓` acting-as chain over the verified `decide_pure`).
//! 2. **Capability** — the caller's *granted* capability dominates the tool's
//!    *required* capability over **nucleus's proven `CapabilityLattice`** (brick
//!    3): `required.leq(&granted)`, the pointwise order carrying nucleus's 165
//!    lattice theorems — the same lattice DLC's `Label` aliases in Lean.
//!
//! ## Where the rest of the checkpoint lives
//!
//! This crate is the harness-boundary *authority + capability* gate. The
//! orthogonal halves are the tool-proxy's, by design, because they need state
//! this boundary does not hold:
//!
//! * **Information-flow (taint)** — whether the *data flow* admits — needs the
//!   session's accumulated taint, which lives in nucleus's tool-proxy IFC kernel
//!   (the proven 5-axis `IFCLabel::flows_to`), reached via the routed `nucleus_*`
//!   tools. It cannot be decided from a single `ToolCall`.
//! * **Assurance floor** — an attested-identity minimum — is enforced here as a
//!   lightweight ordered gate ([`AssuranceLevel`]) over the caller's attested
//!   level; the full attestation verification is the tool-proxy's `enforce_floor`.
//! * **Obligation → `MediationReceipt`** — binding a discharged DLC obligation
//!   into the signed forensic receipt is receipt-emission, which the tool-proxy
//!   owns. Left as the composition's final wire, out of scope for this crate.
//!
//! ## Trust boundary
//!
//! The caller **principal**, its **authenticating key**, its **granted
//! capability**, and its **assurance level** all come from the authenticated
//! session (its SVID / signed credential), never from the presented wire
//! arguments — see [`CredentialSource`]. The backend's [`KeyRing`] holds only
//! trusted roots.

use barbican_core::{Decision, PolicyBackend, ToolCall};
use dlc_core::decide::decide_pure;
use dlc_core::judgment::{Ctx, KeyRing, TypingProblem};
use dlc_core::principal::{KeyRecord, Principal};
use dlc_core::syntax::{Prop, Signature, Term};
use nucleus_ifc_kernel::{CapabilityLattice, CapabilityLevel};

pub use dlc_core::judgment::KeyRing as TrustedKeyRing;
pub use nucleus_ifc_kernel::{CapabilityLattice as Capability, CapabilityLevel as CapLevel};

/// An attested-identity assurance floor — a lightweight mirror of nucleus's
/// `AssuranceLevel` (`L0Bearer < L1Software < L2Device < L3MeasuredBoot`). The
/// backend admits only callers whose attested level meets its floor; the full
/// attestation verification remains the tool-proxy's `enforce_floor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum AssuranceLevel {
    /// Bearer only — no hardware/software attestation.
    #[default]
    L0Bearer = 0,
    /// Software-attested launch.
    L1Software = 1,
    /// Device-attested (e.g. TPM DevID / Apple SEP).
    L2Device = 2,
    /// Measured-boot attested.
    L3MeasuredBoot = 3,
}

/// The forensic record of a checkpoint authorization — *what* admitted a call:
/// the tool, the caller, the delegating root (if any), the granted capability,
/// and the attested assurance. A tool-proxy binds it into a signed
/// [`MediationReceipt`] by hashing [`AuthorityRecord::canonical_bytes`] into the
/// receipt's existing `art12_record_hash` field, so the signed receipt attests
/// exactly which authority the checkpoint accepted — no receipt schema change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityRecord {
    /// The tool the call invoked.
    pub tool: String,
    /// The authenticated caller.
    pub issuer: Principal,
    /// The delegating root, for a delegated capability (brick 2); `None` for a
    /// direct one.
    pub delegated_by: Option<Principal>,
    /// The capability granted to the caller (brick 3).
    pub granted: CapabilityLattice,
    /// The caller's attested assurance.
    pub assurance: AssuranceLevel,
}

fn principal_id_bytes(p: &Principal) -> Vec<u8> {
    match p {
        // Atomic principals (SVID identities) carry a 32-byte id.
        Principal::Atom(pid) => {
            let mut v = vec![0u8];
            v.extend_from_slice(&pid.0);
            v
        }
        // Composite principals are marked; the checkpoint's issuer/root are atoms.
        _ => vec![1u8],
    }
}

impl AuthorityRecord {
    /// A stable, domain-separated serialization of the record. The tool-proxy
    /// hashes THIS into a receipt's `art12_record_hash`; equal records ⇒ equal
    /// bytes, and any field change ⇒ different bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut b = b"barbican/authority-record:v1\n".to_vec();
        b.extend_from_slice(self.tool.as_bytes());
        b.push(0);
        b.extend_from_slice(&principal_id_bytes(&self.issuer));
        b.push(0);
        match &self.delegated_by {
            Some(root) => {
                b.push(1);
                b.extend_from_slice(&principal_id_bytes(root));
            }
            None => b.push(0),
        }
        b.push(0);
        // Granted capability, canonical: `to_map` is a BTreeMap (sorted keys).
        for (dim, level) in self.granted.to_map() {
            b.extend_from_slice(dim.as_bytes());
            b.push(b'=');
            b.extend_from_slice(level.to_string().as_bytes());
            b.push(b';');
        }
        b.push(0);
        b.push(self.assurance as u8);
        b
    }
}

/// The composed checkpoint verdict: the harness-boundary authority + capability +
/// assurance decision (this backend) AND the tool-proxy's information-flow (taint)
/// verdict. `record` is present iff the FULL composition admits — the forensic
/// record a tool-proxy binds into a [`MediationReceipt`].
#[derive(Debug, Clone)]
pub struct CheckpointVerdict {
    /// The composed admit/deny.
    pub decision: Decision,
    /// The forensic authority record, present iff `decision` is `Allow`.
    pub record: Option<AuthorityRecord>,
}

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

/// A caller's authenticated identity, key, presented capability, granted
/// capability label, and attested assurance for a specific call.
#[derive(Debug, Clone)]
pub struct ResolvedCredential {
    /// The authenticated caller principal (from the session SVID, not the wire).
    pub issuer: Principal,
    /// The caller's own signing key (from its SVID). Required for a delegated
    /// credential; optional for a direct one (looked up in the trusted keyring).
    pub issuer_key: Option<KeyRecord>,
    /// The caller's Ed25519 signature over the tool's capability atom.
    pub invocation_sig: Signature,
    /// Present iff the caller's authority is delegated (brick 2).
    pub delegation: Option<Delegation>,
    /// The capability the caller has been *granted* — checked against the tool's
    /// requirement over nucleus's proven `CapabilityLattice` (brick 3). From the
    /// authenticated credential, not the wire.
    pub granted: CapabilityLattice,
    /// The caller's attested assurance level (from its SVID attestation).
    pub assurance: AssuranceLevel,
}

/// Resolve the authenticated caller + presented credential for a call.
pub trait CredentialSource {
    /// Return the resolved credential for this call, or `None` to deny.
    fn resolve(&self, call: &ToolCall) -> Option<ResolvedCredential>;
}

/// Map a tool to the capability it *requires* — the requirement a caller's
/// granted capability must dominate (`required.leq(&granted)`).
pub trait CapabilityPolicy {
    /// The capability lattice a call to `tool` requires.
    fn required(&self, tool: &str) -> CapabilityLattice;
}

/// The default policy: map each known harness tool to the single lattice
/// dimension it exercises, required at `LowRisk` (everything else `Never`, i.e.
/// bottom, which any grant dominates). An UNKNOWN tool requires `top()` — a
/// fail-safe so an unrecognized tool is admitted only by an all-capable grant.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultToolPolicy;

impl CapabilityPolicy for DefaultToolPolicy {
    fn required(&self, tool: &str) -> CapabilityLattice {
        let dim = match tool {
            "Read" => "read_files",
            "Write" => "write_files",
            "Edit" => "edit_files",
            "Bash" => "run_bash",
            "Glob" => "glob_search",
            "Grep" => "grep_search",
            "WebSearch" => "web_search",
            "WebFetch" => "web_fetch",
            _ => return CapabilityLattice::top(),
        };
        let mut req = CapabilityLattice::bottom();
        // The dimension name is a known key, so `set` succeeds.
        let _ = req.set(dim, CapabilityLevel::LowRisk);
        req
    }
}

/// A barbican `PolicyBackend` whose verdict is DLC authority admission gated by a
/// capability-lattice requirement and an assurance floor.
pub struct DlcBackend<C: CredentialSource, P: CapabilityPolicy = DefaultToolPolicy> {
    keyring: KeyRing,
    credentials: C,
    policy: P,
    min_assurance: AssuranceLevel,
}

impl<C: CredentialSource> DlcBackend<C, DefaultToolPolicy> {
    /// Build a backend with the [`DefaultToolPolicy`] and no assurance floor.
    pub fn new(keyring: KeyRing, credentials: C) -> Self {
        Self {
            keyring,
            credentials,
            policy: DefaultToolPolicy,
            min_assurance: AssuranceLevel::L0Bearer,
        }
    }
}

impl<C: CredentialSource, P: CapabilityPolicy> DlcBackend<C, P> {
    /// Build a backend over a trusted-root keyring, credential source, and policy.
    pub fn with_policy(keyring: KeyRing, credentials: C, policy: P) -> Self {
        Self {
            keyring,
            credentials,
            policy,
            min_assurance: AssuranceLevel::L0Bearer,
        }
    }

    /// Require callers to meet at least `level` attested assurance.
    #[must_use]
    pub fn with_min_assurance(mut self, level: AssuranceLevel) -> Self {
        self.min_assurance = level;
        self
    }

    /// The authority half (bricks 1–2): `Ok(())` iff the caller holds a valid
    /// direct or delegated capability for `tool`.
    fn authorize(&self, cred: &ResolvedCredential, tool: &str) -> Result<(), String> {
        match &cred.delegation {
            // Direct capability: the caller is itself a trusted issuer.
            None => match dlc_d::admission::decide(
                &self.keyring,
                &cred.issuer,
                tool,
                &cred.invocation_sig,
            ) {
                dlc_d::admission::Decision::Admit => Ok(()),
                dlc_d::admission::Decision::Deny(reason) => Err(format!("DLC deny: {reason}")),
            },
            // Delegated authority: trusted root ⊓ caller.
            Some(deleg) => {
                // (1) Authenticity: the caller signed its OWN invocation, checked
                // against its SVID key (an ephemeral one-entry keyring), never the
                // trusted keyring.
                let agent_key = cred
                    .issuer_key
                    .as_ref()
                    .ok_or("delegated credential is missing the caller's authenticating key")?;
                let agent_keyring = KeyRing {
                    entries: vec![agent_key.clone()],
                };
                if !dlc_d::admission::decide(
                    &agent_keyring,
                    &cred.issuer,
                    tool,
                    &cred.invocation_sig,
                )
                .is_admit()
                {
                    return Err(format!(
                        "caller did not authentically sign an invocation of `{tool}`"
                    ));
                }
                // (2) Authority: a TRUSTED root signed a delegation of this tool
                // to this exact caller.
                let msg = delegation_message(&cred.issuer, tool)
                    .ok_or("caller is not an atomic principal; cannot bind a delegation")?;
                if dlc_crypto::signed_term::verify_in_keyring(
                    &self.keyring,
                    &deleg.root,
                    &msg,
                    &deleg.signature,
                )
                .is_err()
                {
                    return Err(format!(
                        "no trusted-root delegation of `{tool}` to this caller"
                    ));
                }
                // (3) Structure: the delegation type-checks with no splicing.
                if !delegation_well_typed(
                    &deleg.root,
                    &cred.issuer,
                    dlc_d::admission::cap_atom(tool),
                ) {
                    return Err("delegation does not type-check (chain-splicing rejected)".into());
                }
                Ok(())
            }
        }
    }
}

/// The domain-separated message a root signs to delegate `invoke(tool)` to
/// `agent`, binding the grant to exactly this delegatee AND tool. `None` for a
/// non-atomic principal. NOTE: provisional encoding (wire format is reserved).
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
/// `decide_pure` over `Term::Delegate`.
fn delegation_well_typed(root: &Principal, agent: &Principal, tool_atom: u32) -> bool {
    let speaks_for = Prop::SpeaksFor(agent.clone(), root.clone());
    let phi = Prop::Atom(tool_atom);
    let placeholder = Signature {
        alg: 0,
        bytes: vec![0u8; 64],
    };
    let m = Term::Sign(root.clone(), Box::new(Term::Var(0)), placeholder.clone());
    let n = Term::Sign(agent.clone(), Box::new(Term::Var(1)), placeholder);
    let ctx = Ctx::empty().cons_a(phi.clone()).cons_a(speaks_for);
    let term = Term::Delegate(Box::new(m), Box::new(n));
    let prop = Prop::Says(
        Principal::Acting(Box::new(root.clone()), Box::new(agent.clone())),
        Box::new(phi),
    );
    decide_pure(&TypingProblem { ctx, term, prop })
}

impl<C: CredentialSource, P: CapabilityPolicy> DlcBackend<C, P> {
    /// The harness-boundary verdict — assurance floor → authority (bricks 1–2) →
    /// capability (brick 3) — plus, on admit, the forensic [`AuthorityRecord`].
    /// [`PolicyBackend::decide`] is this without the record.
    fn evaluate(&self, call: &ToolCall) -> (Decision, Option<AuthorityRecord>) {
        let Some(cred) = self.credentials.resolve(call) else {
            return (
                Decision::Deny {
                    reason: format!(
                        "no DLC capability presented for tool `{}` (fail-closed)",
                        call.tool
                    ),
                },
                None,
            );
        };

        // (a) Assurance floor — the attested-identity minimum.
        if cred.assurance < self.min_assurance {
            return (
                Decision::Deny {
                    reason: format!(
                        "attested assurance {:?} is below the required floor {:?}",
                        cred.assurance, self.min_assurance
                    ),
                },
                None,
            );
        }

        // (b) Authority — a valid direct or delegated capability (bricks 1–2).
        if let Err(reason) = self.authorize(&cred, &call.tool) {
            return (Decision::Deny { reason }, None);
        }

        // (c) Capability — the granted label dominates the tool's requirement over
        // nucleus's proven CapabilityLattice (brick 3).
        let required = self.policy.required(&call.tool);
        if !required.leq(&cred.granted) {
            return (
                Decision::Deny {
                    reason: format!(
                        "granted capability does not satisfy the requirement for `{}` (lattice)",
                        call.tool
                    ),
                },
                None,
            );
        }

        let record = AuthorityRecord {
            tool: call.tool.clone(),
            issuer: cred.issuer.clone(),
            delegated_by: cred.delegation.as_ref().map(|d| d.root.clone()),
            granted: cred.granted.clone(),
            assurance: cred.assurance,
        };
        (Decision::Allow, Some(record))
    }

    /// **The composed checkpoint (brick 4).** Combine this backend's
    /// authority+capability+assurance verdict with the tool-proxy's
    /// information-flow (taint) verdict: admit iff BOTH admit. On admit, returns
    /// the forensic [`AuthorityRecord`] the tool-proxy binds into a
    /// [`MediationReceipt`]'s `art12_record_hash` (existing schema — no
    /// wire-format change). The IFC-flow verdict is the tool-proxy's, because it
    /// needs the session's accumulated taint this boundary does not hold.
    pub fn checkpoint(&self, call: &ToolCall, ifc_flow_admits: bool) -> CheckpointVerdict {
        match self.evaluate(call) {
            (Decision::Allow, record) if ifc_flow_admits => CheckpointVerdict {
                decision: Decision::Allow,
                record,
            },
            (Decision::Allow, _) => CheckpointVerdict {
                decision: Decision::Deny {
                    reason: format!(
                        "information-flow verdict from the tool-proxy denied `{}`",
                        call.tool
                    ),
                },
                record: None,
            },
            (deny, _) => CheckpointVerdict {
                decision: deny,
                record: None,
            },
        }
    }
}

impl<C: CredentialSource, P: CapabilityPolicy> PolicyBackend for DlcBackend<C, P> {
    fn decide(&self, call: &ToolCall) -> Decision {
        self.evaluate(call).0
    }
}

/// A capability a session holds for one tool.
#[derive(Debug, Clone)]
pub struct HeldCap {
    /// The caller's signature over the tool's capability atom.
    pub invocation_sig: Signature,
    /// Present iff this capability is delegated (brick 2).
    pub delegation: Option<Delegation>,
    /// The capability label granted for this tool (brick 3).
    pub granted: CapabilityLattice,
}

/// The capabilities an authenticated session carries.
#[derive(Debug, Clone, Default)]
pub struct SessionCredentials {
    /// The authenticated principal for this session (from its SVID).
    pub issuer: Option<Principal>,
    /// The caller's own signing key (from its SVID) — needed for delegated caps.
    pub issuer_key: Option<KeyRecord>,
    /// The caller's attested assurance level.
    pub assurance: AssuranceLevel,
    /// Held capabilities, keyed by tool name.
    pub caps: std::collections::HashMap<String, HeldCap>,
}

/// An in-memory [`CredentialSource`] keyed by `session_id`.
#[derive(Debug, Clone, Default)]
pub struct MapCredentialSource {
    /// `session_id` → the session's principal, key, assurance, and capabilities.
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
            granted: held.granted.clone(),
            assurance: session.assurance,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dlc_core::principal::PrincipalId;
    use std::collections::HashMap;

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

    fn sign_invocation(seed: &[u8; 32], tool: &str) -> Signature {
        let mut msg = b"dlc-d/cap-invoke:".to_vec();
        msg.extend_from_slice(&dlc_d::admission::cap_atom(tool).to_le_bytes());
        Signature {
            alg: 0,
            bytes: dlc_crypto::ed25519::sign(seed, &msg).to_vec(),
        }
    }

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

    /// A held cap with a `top()` grant — passes the brick-3 lattice check so a
    /// test can focus on the authority (bricks 1–2) verdict.
    fn held_authz(invocation_sig: Signature, delegation: Option<Delegation>) -> HeldCap {
        HeldCap {
            invocation_sig,
            delegation,
            granted: CapabilityLattice::top(),
        }
    }

    /// A grant with exactly one dimension raised to `Always`.
    fn grant(dim: &str) -> CapabilityLattice {
        let mut g = CapabilityLattice::bottom();
        let _ = g.set(dim, CapabilityLevel::Always);
        g
    }

    fn session(issuer: &Party, caps: HashMap<String, HeldCap>) -> MapCredentialSource {
        let mut sessions = HashMap::new();
        sessions.insert(
            "s1".to_string(),
            SessionCredentials {
                issuer: Some(issuer.principal.clone()),
                issuer_key: Some(issuer.key.clone()),
                assurance: AssuranceLevel::L0Bearer,
                caps,
            },
        );
        MapCredentialSource { sessions }
    }

    // ----------------------------- Brick 1: direct -----------------------------

    #[test]
    fn direct_valid_capability_is_admitted() {
        let issuer = party(5);
        let caps = HashMap::from([(
            "Bash".to_string(),
            held_authz(sign_invocation(&issuer.seed, "Bash"), None),
        )]);
        let backend = DlcBackend::new(keyring_of(&[&issuer]), session(&issuer, caps));
        assert_eq!(backend.decide(&call("Bash", Some("s1"))), Decision::Allow);
    }

    #[test]
    fn direct_tool_without_a_capability_is_denied() {
        let issuer = party(5);
        let caps = HashMap::from([(
            "Bash".to_string(),
            held_authz(sign_invocation(&issuer.seed, "Bash"), None),
        )]);
        let backend = DlcBackend::new(keyring_of(&[&issuer]), session(&issuer, caps));
        assert!(matches!(
            backend.decide(&call("WebFetch", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn direct_capability_for_one_tool_does_not_admit_another() {
        let issuer = party(5);
        let caps = HashMap::from([(
            "WebFetch".to_string(),
            held_authz(sign_invocation(&issuer.seed, "Bash"), None),
        )]);
        let backend = DlcBackend::new(keyring_of(&[&issuer]), session(&issuer, caps));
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
            held_authz(sign_invocation(&issuer.seed, "Bash"), None),
        )]);
        let backend = DlcBackend::new(keyring_of(&[&foreign]), session(&issuer, caps));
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

    #[test]
    fn delegated_valid_authority_is_admitted() {
        let root = party(1);
        let agent = party(2);
        let caps = HashMap::from([(
            "Bash".to_string(),
            held_authz(
                sign_invocation(&agent.seed, "Bash"),
                Some(Delegation {
                    root: root.principal.clone(),
                    signature: sign_delegation(&root.seed, &agent.principal, "Bash"),
                }),
            ),
        )]);
        let backend = DlcBackend::new(keyring_of(&[&root]), session(&agent, caps));
        assert_eq!(backend.decide(&call("Bash", Some("s1"))), Decision::Allow);
    }

    #[test]
    fn without_the_delegation_the_agent_is_denied() {
        let root = party(1);
        let agent = party(2);
        let caps = HashMap::from([(
            "Bash".to_string(),
            held_authz(sign_invocation(&agent.seed, "Bash"), None),
        )]);
        let backend = DlcBackend::new(keyring_of(&[&root]), session(&agent, caps));
        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn delegation_from_an_untrusted_root_is_denied() {
        let real_root = party(1);
        let impostor = party(7);
        let agent = party(2);
        let caps = HashMap::from([(
            "Bash".to_string(),
            held_authz(
                sign_invocation(&agent.seed, "Bash"),
                Some(Delegation {
                    root: impostor.principal.clone(),
                    signature: sign_delegation(&impostor.seed, &agent.principal, "Bash"),
                }),
            ),
        )]);
        let backend = DlcBackend::new(keyring_of(&[&real_root]), session(&agent, caps));
        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn a_delegation_bound_to_another_agent_is_denied() {
        let root = party(1);
        let agent = party(2);
        let other_agent = party(3);
        let caps = HashMap::from([(
            "Bash".to_string(),
            held_authz(
                sign_invocation(&agent.seed, "Bash"),
                Some(Delegation {
                    root: root.principal.clone(),
                    signature: sign_delegation(&root.seed, &other_agent.principal, "Bash"),
                }),
            ),
        )]);
        let backend = DlcBackend::new(keyring_of(&[&root]), session(&agent, caps));
        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn a_forged_invocation_under_a_valid_delegation_is_denied() {
        let root = party(1);
        let agent = party(2);
        let caps = HashMap::from([(
            "Bash".to_string(),
            held_authz(
                Signature {
                    alg: 0,
                    bytes: vec![0u8; 64],
                },
                Some(Delegation {
                    root: root.principal.clone(),
                    signature: sign_delegation(&root.seed, &agent.principal, "Bash"),
                }),
            ),
        )]);
        let backend = DlcBackend::new(keyring_of(&[&root]), session(&agent, caps));
        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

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
        let prop = Prop::Says(
            Principal::Acting(
                Box::new(root.principal.clone()),
                Box::new(agent.principal.clone()),
            ),
            Box::new(phi),
        );
        assert!(!decide_pure(&TypingProblem { ctx, term, prop }));
        assert!(delegation_well_typed(
            &root.principal,
            &agent.principal,
            dlc_d::admission::cap_atom("Bash")
        ));
    }

    // ---------------------- Brick 3: capability lattice ------------------------

    /// A grant that dominates the tool's requirement over nucleus's lattice is
    /// admitted (Bash needs `run_bash ≥ LowRisk`; grant has it at `Always`).
    #[test]
    fn a_grant_dominating_the_requirement_is_admitted() {
        let issuer = party(5);
        let mut cap = held_authz(sign_invocation(&issuer.seed, "Bash"), None);
        cap.granted = grant("run_bash");
        let caps = HashMap::from([("Bash".to_string(), cap)]);
        let backend = DlcBackend::new(keyring_of(&[&issuer]), session(&issuer, caps));
        assert_eq!(backend.decide(&call("Bash", Some("s1"))), Decision::Allow);
    }

    /// **The lattice check is load-bearing:** valid authority for Bash, but a
    /// grant lacking the `run_bash` capability (all `Never`) is denied — the
    /// authority passes yet the capability requirement does not, over nucleus's
    /// proven `leq`.
    #[test]
    fn insufficient_capability_is_denied_despite_valid_authority() {
        let issuer = party(5);
        let mut cap = held_authz(sign_invocation(&issuer.seed, "Bash"), None);
        cap.granted = CapabilityLattice::bottom(); // run_bash = Never < LowRisk
        let caps = HashMap::from([("Bash".to_string(), cap)]);
        let backend = DlcBackend::new(keyring_of(&[&issuer]), session(&issuer, caps));
        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// A grant for the WRONG dimension does not admit the tool: a `web_fetch`
    /// grant does not satisfy Bash's `run_bash` requirement.
    #[test]
    fn a_grant_on_the_wrong_dimension_is_denied() {
        let issuer = party(5);
        let mut cap = held_authz(sign_invocation(&issuer.seed, "Bash"), None);
        cap.granted = grant("web_fetch");
        let caps = HashMap::from([("Bash".to_string(), cap)]);
        let backend = DlcBackend::new(keyring_of(&[&issuer]), session(&issuer, caps));
        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// Capability gates delegated authority too: a valid delegation for Bash with
    /// an insufficient grant is denied.
    #[test]
    fn delegated_authority_still_requires_sufficient_capability() {
        let root = party(1);
        let agent = party(2);
        let mut cap = held_authz(
            sign_invocation(&agent.seed, "Bash"),
            Some(Delegation {
                root: root.principal.clone(),
                signature: sign_delegation(&root.seed, &agent.principal, "Bash"),
            }),
        );
        cap.granted = CapabilityLattice::bottom();
        let caps = HashMap::from([("Bash".to_string(), cap)]);
        let backend = DlcBackend::new(keyring_of(&[&root]), session(&agent, caps));
        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// An unknown tool requires `top()` (fail-safe): a non-top grant is denied.
    #[test]
    fn an_unknown_tool_requires_a_top_grant() {
        let issuer = party(5);
        let mut cap = held_authz(sign_invocation(&issuer.seed, "MysteryTool"), None);
        cap.granted = grant("run_bash"); // not top
        let caps = HashMap::from([("MysteryTool".to_string(), cap)]);
        let backend = DlcBackend::new(keyring_of(&[&issuer]), session(&issuer, caps));
        assert!(matches!(
            backend.decide(&call("MysteryTool", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    // --------------------------- Assurance floor -------------------------------

    /// A caller below the assurance floor is denied even with valid authority +
    /// capability.
    #[test]
    fn assurance_below_the_floor_is_denied() {
        let issuer = party(5);
        let caps = HashMap::from([(
            "Bash".to_string(),
            held_authz(sign_invocation(&issuer.seed, "Bash"), None),
        )]);
        // Session attests only L0; backend floor is L2.
        let backend = DlcBackend::new(keyring_of(&[&issuer]), session(&issuer, caps))
            .with_min_assurance(AssuranceLevel::L2Device);
        assert!(matches!(
            backend.decide(&call("Bash", Some("s1"))),
            Decision::Deny { .. }
        ));
    }

    /// Meeting the assurance floor admits (all three gates pass).
    #[test]
    fn meeting_the_assurance_floor_is_admitted() {
        let issuer = party(5);
        let caps = HashMap::from([(
            "Bash".to_string(),
            held_authz(sign_invocation(&issuer.seed, "Bash"), None),
        )]);
        let mut src = session(&issuer, caps);
        src.sessions.get_mut("s1").unwrap().assurance = AssuranceLevel::L3MeasuredBoot;
        let backend = DlcBackend::new(keyring_of(&[&issuer]), src)
            .with_min_assurance(AssuranceLevel::L2Device);
        assert_eq!(backend.decide(&call("Bash", Some("s1"))), Decision::Allow);
    }

    // -------------------- Brick 4: composed checkpoint -------------------------

    /// The checkpoint admits only when BOTH the authority+capability+assurance
    /// verdict AND the tool-proxy IFC-flow verdict admit; the forensic record is
    /// present exactly then.
    #[test]
    fn checkpoint_requires_both_authority_and_ifc_flow() {
        let issuer = party(5);
        let mut cap = held_authz(sign_invocation(&issuer.seed, "Bash"), None);
        cap.granted = grant("run_bash");
        let caps = HashMap::from([("Bash".to_string(), cap)]);
        let backend = DlcBackend::new(keyring_of(&[&issuer]), session(&issuer, caps));

        let admit = backend.checkpoint(&call("Bash", Some("s1")), true);
        assert_eq!(admit.decision, Decision::Allow);
        assert!(admit.record.is_some());

        let flow_denied = backend.checkpoint(&call("Bash", Some("s1")), false);
        assert!(matches!(flow_denied.decision, Decision::Deny { .. }));
        assert!(flow_denied.record.is_none());
    }

    /// When authority fails, the checkpoint denies regardless of the IFC-flow
    /// verdict, and yields no record.
    #[test]
    fn checkpoint_denies_when_authority_fails_even_if_flow_admits() {
        let issuer = party(5);
        let mut cap = held_authz(sign_invocation(&issuer.seed, "Bash"), None);
        cap.granted = grant("run_bash");
        let caps = HashMap::from([("Bash".to_string(), cap)]);
        let backend = DlcBackend::new(keyring_of(&[&issuer]), session(&issuer, caps));
        // Holds no capability for WebFetch, yet the flow verdict admits.
        let v = backend.checkpoint(&call("WebFetch", Some("s1")), true);
        assert!(matches!(v.decision, Decision::Deny { .. }));
        assert!(v.record.is_none());
    }

    /// The forensic record captures the admitting authority, and its canonical
    /// bytes are deterministic and change with the decision — so a receipt's
    /// `art12_record_hash` binds the specific authorization.
    #[test]
    fn authority_record_binds_the_decision() {
        let issuer = party(5);
        let mut cap = held_authz(sign_invocation(&issuer.seed, "Bash"), None);
        cap.granted = grant("run_bash");
        let caps = HashMap::from([("Bash".to_string(), cap)]);
        let backend = DlcBackend::new(keyring_of(&[&issuer]), session(&issuer, caps));
        let rec = backend
            .checkpoint(&call("Bash", Some("s1")), true)
            .record
            .expect("admit yields a record");
        assert_eq!(rec.tool, "Bash");
        assert_eq!(rec.issuer, issuer.principal);
        assert!(rec.delegated_by.is_none());

        // Deterministic.
        assert_eq!(rec.canonical_bytes(), rec.canonical_bytes());
        // A different granted capability => different bytes (anti-vacuity).
        let mut other = rec.clone();
        other.granted = grant("web_fetch");
        assert_ne!(rec.canonical_bytes(), other.canonical_bytes());
        // A delegated record differs from a direct one.
        let mut deleg = rec.clone();
        deleg.delegated_by = Some(party(1).principal);
        assert_ne!(rec.canonical_bytes(), deleg.canonical_bytes());
    }
}
