// SPDX-License-Identifier: MIT OR Apache-2.0
//! ADR-0007 management principals, RBAC, WebAuthn passkey counter checks, HKDF-derived enrollment/recovery
//! verifier keys, and Ed25519 proof-of-possession (PoP) session authentication (M5).
//!
//! Rule N1 (ADR-0007 §D3): no reusable management secret ever transits `front-mgmt`. Every API request is signed
//! with a non-extractable client session key over length-prefixed `F(tag, f1, ..., fn)` canonical framing.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vn_types::{ID53_MAX, WorldId};

/// Maximum display name length in bytes (ADR-0007 §D2).
pub const MAX_DISPLAY_NAME_BYTES: usize = 64;
/// Maximum lifetime of a service principal key (90 days; ADR-0007 §D2 `[INVENTED]`).
pub const MAX_SERVICE_KEY_TTL_S: u64 = 90 * 24 * 3600;
/// Recovery hold duration on R3 / owner-tier operations (24 hours; ADR-0007 §D2 `[INVENTED]`).
pub const RECOVERY_HOLD_S: u64 = 24 * 3600;
/// Default step-up freshness window (5 minutes; ADR-0007 §D5 `[INVENTED]`).
pub const STEP_UP_WINDOW_S: u64 = 300;
/// Allowed request timestamp skew (±60 s; ADR-0007 §D3).
pub const POP_TIMESTAMP_SKEW_S: u64 = 60;
/// Replay-protection nonce cache cap per session.
pub const MAX_REPLAY_NONCES: usize = 4096;

/// Management account identifier (`1 <= id < 2^53`, never linked to a player `PlayerId`; ADR-0007 §D2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MgmtAccountId(u64);

impl MgmtAccountId {
    /// Validates `1 <= raw <= ID53_MAX`.
    pub const fn new(raw: u64) -> Option<Self> {
        if raw == 0 || raw > ID53_MAX {
            None
        } else {
            Some(Self(raw))
        }
    }

    /// Raw value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Lifecycle state of a management account (ADR-0007 §D2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountState {
    /// Awaiting initial enrollment completion.
    Pending,
    /// Active account.
    Active,
    /// Administratively disabled.
    Disabled,
    /// Disabled after world restore (ADR-0008 §D6) until explicitly re-enabled locally.
    RestoreDisabled,
}

/// Hierarchical management RBAC roles (ADR-0007 §D4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MgmtRole {
    /// Read-only inspection (`status`, `top`, `sessions`, `leases`, `partitions`, `cluster.nodes.list`).
    Viewer,
    /// In-world moderation actions (`kick`).
    Moderator,
    /// Cluster operations (`reload`, `cluster.nodes.drain`, `cluster.relays.add`).
    Operator,
    /// Full world authority (`cluster.enroll`, `cluster.nodes.revoke`, `cluster.voters.*`, `accounts.*`, `backup`, `stop`).
    Owner,
}

impl MgmtRole {
    /// Minimum role required to invoke operation `op`.
    pub fn required_for_op(op: &str) -> Self {
        match op {
            "status" | "top" | "sessions" | "leases" | "partitions" | "cluster.nodes.list" => {
                Self::Viewer
            }
            "kick" => Self::Moderator,
            "reload" | "cluster.nodes.drain" | "cluster.relays.add" => Self::Operator,
            _ => Self::Owner,
        }
    }

    /// True if operation `op` is a step-up / R3 / owner-tier action (ADR-0007 §D5).
    pub fn requires_step_up(op: &str) -> bool {
        matches!(
            op,
            "cluster.enroll"
                | "cluster.nodes.revoke"
                | "cluster.voters.add"
                | "cluster.voters.remove"
                | "backup"
                | "stop"
                | "accounts.grant"
                | "accounts.disable"
        )
    }

    /// True if `self` grants at least `required`.
    pub const fn satisfies(self, required: Self) -> bool {
        matches!(
            (self, required),
            (Self::Owner, _)
                | (
                    Self::Operator,
                    Self::Viewer | Self::Moderator | Self::Operator
                )
                | (Self::Moderator, Self::Viewer | Self::Moderator)
                | (Self::Viewer, Self::Viewer)
        )
    }
}

/// Errors from RBAC, passkey, recovery, or proof-of-possession verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RbacError {
    /// Account id not found or inactive.
    #[error("account inactive or unknown")]
    UnknownAccount,
    /// Account display name invalid.
    #[error("invalid display name")]
    InvalidDisplayName,
    /// Operation would leave zero active owners with passkeys (ADR-0007 §D2).
    #[error("refusing to remove or disable last active owner with a passkey")]
    LastOwnerProtected,
    /// WebAuthn L3 §6.1.1 non-increasing non-zero signature counter (clone suspected).
    #[error("credential signature counter did not increase (possible clone)")]
    CloneSuspected,
    /// Credential id not found on account.
    #[error("unknown passkey credential")]
    UnknownCredential,
    /// Recovery or enrollment code signature failed or selector unknown.
    #[error("invalid enrollment or recovery code proof")]
    InvalidCodeProof,
    /// Proof-of-possession session unknown or expired.
    #[error("unknown or expired PoP session")]
    UnknownSession,
    /// Proof-of-possession signature invalid.
    #[error("invalid PoP signature")]
    InvalidSignature,
    /// Proof-of-possession timestamp outside skew window.
    #[error("request timestamp outside allowed skew")]
    TimestampSkew,
    /// Nonce already used in this session (replay).
    #[error("replayed request nonce")]
    ReplayedNonce,
    /// Role lacks permission for the requested operation.
    #[error("insufficient role for operation")]
    Forbidden,
    /// Operation requires a fresh passkey step-up assertion.
    #[error("fresh passkey step-up required")]
    StepUpRequired,
    /// Account is in 24-hour post-recovery hold for R3/owner operations.
    #[error("account is in post-recovery hold for privileged operations")]
    RecoveryHoldActive,
    /// Recovery session may only manage credentials/recovery codes.
    #[error("recovery session is restricted to credential management")]
    RecoverySessionRestricted,
    /// Service principal exceeded 90-day TTL or attempted a forbidden role/operation.
    #[error("service principal policy violation")]
    ServicePolicyViolation,
}

/// Length-prefixed canonical framing `F(tag, f1, ..., fn)` (ADR-0007 §D3 rev 1.1).
///
/// Format: `tag` bytes followed by `(len as u32 BE || field_bytes)` for every field, eliminating boundary
/// ambiguity across signatures and hashes.
pub fn encode_frame(tag: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut cap = tag.len();
    for f in fields {
        cap = cap.saturating_add(4).saturating_add(f.len());
    }
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(tag);
    for f in fields {
        let len = u32::try_from(f.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// Crockford base32 encoding for 128-bit enrollment (`VNE-...`) and recovery (`VNR-...`) codes (ADR-0007 §D2).
pub fn format_crockford_code(prefix: &str, secret: &[u8; 16]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut bits = 0_u32;
    let mut bit_count = 0_u8;
    let mut chars = Vec::with_capacity(26);
    for &b in secret {
        bits = (bits << 8) | u32::from(b);
        bit_count = bit_count.saturating_add(8);
        while bit_count >= 5 {
            bit_count = bit_count.saturating_sub(5);
            let idx = usize::try_from((bits >> bit_count) & 0x1F).unwrap_or(0);
            if let Some(&c) = ALPHABET.get(idx) {
                chars.push(char::from(c));
            }
        }
    }
    if bit_count > 0 {
        let idx = usize::try_from((bits << (5_u8.saturating_sub(bit_count))) & 0x1F).unwrap_or(0);
        if let Some(&c) = ALPHABET.get(idx) {
            chars.push(char::from(c));
        }
    }
    let mut out = String::from(prefix);
    for (i, ch) in chars.iter().enumerate() {
        if i % 4 == 0 {
            out.push('-');
        }
        out.push(*ch);
    }
    out
}

/// Derives an Ed25519 keypair + 8-byte public selector from a 128-bit enrollment or recovery code (ADR-0007 §D2):
/// `seed = HKDF-SHA-256(ikm = code, salt = WorldId || user_handle, info = "vn-mgmt/" || purpose)`.
///
/// The client performs this derivation locally and uploads **only** `(selector, verifying_key)`; the code never
/// transits `front-mgmt`.
pub fn derive_code_keypair(
    code: &[u8; 16],
    world: WorldId,
    user_handle: &[u8; 16],
    purpose: &str,
) -> (SigningKey, [u8; 8]) {
    let mut salt = [0_u8; 24];
    salt[..8].copy_from_slice(&world.get().to_be_bytes());
    salt[8..].copy_from_slice(user_handle);
    let hk = Hkdf::<Sha256>::new(Some(&salt), code);
    let mut info = Vec::with_capacity(8_usize.saturating_add(purpose.len()));
    info.extend_from_slice(b"vn-mgmt/");
    info.extend_from_slice(purpose.as_bytes());
    let mut seed = [0_u8; 32];
    // 32 bytes is always valid for HKDF-SHA-256 (max 255 * 32).
    let _ = hk.expand(&info, &mut seed);
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    let digest: [u8; 32] = Sha256::digest(pk).into();
    let mut selector = [0_u8; 8];
    selector.copy_from_slice(&digest[..8]);
    (sk, selector)
}

/// Passkey credential registered on a human management account (ADR-0007 §D2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCredential {
    /// Credential identifier.
    pub credential_id: Vec<u8>,
    /// Ed25519 verifying key (from `getPublicKey()` SPKI).
    pub verifying_key: VerifyingKey,
    /// Last observed WebAuthn signature counter (WebAuthn L3 §6.1.1).
    pub sign_count: u32,
    /// Backup Eligibility (BE) flag.
    pub backup_eligible: bool,
    /// Backup State (BS) flag.
    pub backup_state: bool,
}

impl PasskeyCredential {
    /// Validates a WebAuthn L3 §6.1.1 counter update: if either stored or new counter is non-zero and
    /// `new_count <= self.sign_count`, returns [`RbacError::CloneSuspected`]. `0 -> 0` is permitted (A4).
    pub fn check_and_advance_counter(&mut self, new_count: u32) -> Result<(), RbacError> {
        if (self.sign_count != 0 || new_count != 0) && new_count <= self.sign_count {
            return Err(RbacError::CloneSuspected);
        }
        self.sign_count = new_count;
        Ok(())
    }
}

/// Stored recovery verifier key (server never stores plaintext codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryVerifier {
    /// 8-byte SHA-256 prefix of `verifying_key`.
    pub selector: [u8; 8],
    /// Ed25519 verifying key derived from the recovery code.
    pub verifying_key: VerifyingKey,
    /// True once consumed (single-use).
    pub used: bool,
}

/// Human management account record.
#[derive(Debug, Clone)]
pub struct MgmtAccount {
    /// Account id (`< 2^53`).
    pub id: MgmtAccountId,
    /// Display name (≤64 B).
    pub display_name: String,
    /// 16-byte WebAuthn user handle.
    pub user_handle: [u8; 16],
    /// Lifecycle state.
    pub state: AccountState,
    /// Granted RBAC role.
    pub role: MgmtRole,
    /// Registered passkeys.
    pub passkeys: Vec<PasskeyCredential>,
    /// Single-use recovery verifier keys.
    pub recovery_verifiers: Vec<RecoveryVerifier>,
    /// Post-recovery hold expiry (Unix seconds), if any.
    pub recovery_hold_until_s: Option<u64>,
}

/// Non-human automation principal (ADR-0007 §D2).
#[derive(Debug, Clone)]
pub struct ServicePrincipal {
    /// Unique identifier (`service:<id>`).
    pub id: String,
    /// Registered Ed25519 verifying key.
    pub verifying_key: VerifyingKey,
    /// Granted role (never `Owner`).
    pub role: MgmtRole,
    /// Expiry timestamp (Unix seconds, ≤90 days from creation).
    pub expires_at_s: u64,
}

/// Active proof-of-possession session bound to a client-held Ed25519 key (ADR-0007 §D3).
#[derive(Debug, Clone)]
pub struct PoPSession {
    /// Opaque session id sent in `Vn-Mgmt-Session`.
    pub session_id: String,
    /// Principal owning this session.
    pub principal: SessionPrincipal,
    /// Client's non-extractable session verifying key.
    pub session_key: VerifyingKey,
    /// Session expiry (Unix seconds).
    pub expires_at_s: u64,
    /// Last verified passkey step-up timestamp (Unix seconds), if any.
    pub last_step_up_s: Option<u64>,
    /// True if opened via recovery code (restricted to credential management only).
    pub recovery_only: bool,
    /// Recent nonces accepted for replay protection.
    seen_nonces: BTreeSet<String>,
}

/// Principal bound to a [`PoPSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionPrincipal {
    /// Human account.
    Human(MgmtAccountId),
    /// Automation service principal.
    Service(String),
}

/// Signed HTTP/API request fields verified by [`RbacStore::verify_pop_request`].
#[derive(Debug, Clone, Copy)]
pub struct PoPRequest<'a> {
    /// Session id (`Vn-Mgmt-Session`).
    pub session_id: &'a str,
    /// HTTP method (`POST` or `GET`).
    pub method: &'a str,
    /// Target path (`/mgmt/v1/op/<op>` or `/mgmt/v1/stream`).
    pub path: &'a str,
    /// Operation id (e.g. `"status"`, `"kick"`, `"cluster.nodes.revoke"`).
    pub op: &'a str,
    /// Request timestamp in Unix seconds (`Vn-Mgmt-Ts`).
    pub timestamp_s: u64,
    /// Unique per-request nonce (`Vn-Mgmt-Nonce`).
    pub nonce: &'a str,
    /// Raw request body bytes.
    pub body: &'a [u8],
    /// 64-byte Ed25519 signature over [`pop_signing_input`].
    pub signature: &'a [u8; 64],
}

/// Computes the canonical signing input for a PoP management request (ADR-0007 §D3).
pub fn pop_signing_input(
    world: WorldId,
    session_id: &str,
    method: &str,
    path: &str,
    timestamp_s: u64,
    nonce: &str,
    body: &[u8],
) -> Vec<u8> {
    let body_hash: [u8; 32] = Sha256::digest(body).into();
    let world_be = world.get().to_be_bytes();
    let ts_be = timestamp_s.to_be_bytes();
    encode_frame(
        b"vn-mgmt-pop/1",
        &[
            &world_be,
            session_id.as_bytes(),
            method.as_bytes(),
            path.as_bytes(),
            &ts_be,
            nonce.as_bytes(),
            &body_hash,
        ],
    )
}

/// Signs a PoP request with `session_sk`.
#[allow(clippy::too_many_arguments)]
pub fn sign_pop_request(
    session_sk: &SigningKey,
    world: WorldId,
    session_id: &str,
    method: &str,
    path: &str,
    timestamp_s: u64,
    nonce: &str,
    body: &[u8],
) -> [u8; 64] {
    let msg = pop_signing_input(world, session_id, method, path, timestamp_s, nonce, body);
    session_sk.sign(&msg).to_bytes()
}

/// In-memory authoritative RBAC, passkey, recovery, and PoP session directory for `vn-mgmt`.
#[derive(Debug, Clone)]
pub struct RbacStore {
    world: WorldId,
    accounts: BTreeMap<MgmtAccountId, MgmtAccount>,
    services: HashMap<String, ServicePrincipal>,
    sessions: HashMap<String, PoPSession>,
}

impl RbacStore {
    /// Creates a new empty store for `world`.
    pub fn new(world: WorldId) -> Self {
        Self {
            world,
            accounts: BTreeMap::new(),
            services: HashMap::new(),
            sessions: HashMap::new(),
        }
    }

    /// World id bound to this store.
    pub const fn world(&self) -> WorldId {
        self.world
    }

    /// Registers a human account.
    pub fn insert_account(&mut self, account: MgmtAccount) -> Result<(), RbacError> {
        if account.display_name.is_empty() || account.display_name.len() > MAX_DISPLAY_NAME_BYTES {
            return Err(RbacError::InvalidDisplayName);
        }
        self.accounts.insert(account.id, account);
        Ok(())
    }

    /// Looks up a human account.
    pub fn account(&self, id: MgmtAccountId) -> Option<&MgmtAccount> {
        self.accounts.get(&id)
    }

    /// Counts active `Owner` accounts with at least one passkey (ADR-0007 §D2 last-owner rule).
    pub fn active_owner_count(&self) -> usize {
        self.accounts
            .values()
            .filter(|a| {
                a.state == AccountState::Active
                    && a.role == MgmtRole::Owner
                    && !a.passkeys.is_empty()
            })
            .count()
    }

    /// Disables an account while enforcing the last-owner invariant unless `local_force` is true.
    pub fn disable_account(
        &mut self,
        id: MgmtAccountId,
        local_force: bool,
    ) -> Result<(), RbacError> {
        let is_active_owner = self.accounts.get(&id).is_some_and(|a| {
            a.state == AccountState::Active && a.role == MgmtRole::Owner && !a.passkeys.is_empty()
        });
        if is_active_owner && self.active_owner_count() <= 1 && !local_force {
            return Err(RbacError::LastOwnerProtected);
        }
        let acc = self
            .accounts
            .get_mut(&id)
            .ok_or(RbacError::UnknownAccount)?;
        acc.state = AccountState::Disabled;
        self.sessions
            .retain(|_, s| s.principal != SessionPrincipal::Human(id));
        Ok(())
    }

    /// Registers a service principal (enforces role != `Owner` and TTL ≤ 90 days; ADR-0007 §D2).
    pub fn register_service(
        &mut self,
        service: ServicePrincipal,
        now_s: u64,
    ) -> Result<(), RbacError> {
        if service.role == MgmtRole::Owner
            || service.expires_at_s <= now_s
            || service.expires_at_s.saturating_sub(now_s) > MAX_SERVICE_KEY_TTL_S
        {
            return Err(RbacError::ServicePolicyViolation);
        }
        self.services.insert(service.id.clone(), service);
        Ok(())
    }

    /// Authenticates a passkey assertion, enforces WebAuthn L3 §6.1.1 counter rules, and opens a [`PoPSession`].
    #[allow(clippy::too_many_arguments)]
    pub fn login_with_passkey(
        &mut self,
        account_id: MgmtAccountId,
        credential_id: &[u8],
        new_sign_count: u32,
        challenge: &[u8],
        assertion_sig: &[u8; 64],
        session_id: String,
        session_key: VerifyingKey,
        now_s: u64,
        ttl_s: u64,
    ) -> Result<(), RbacError> {
        let acc = self
            .accounts
            .get_mut(&account_id)
            .filter(|a| a.state == AccountState::Active)
            .ok_or(RbacError::UnknownAccount)?;
        let cred = acc
            .passkeys
            .iter_mut()
            .find(|c| c.credential_id == credential_id)
            .ok_or(RbacError::UnknownCredential)?;
        let sig = Signature::from_bytes(assertion_sig);
        cred.verifying_key
            .verify(challenge, &sig)
            .map_err(|_| RbacError::InvalidSignature)?;
        cred.check_and_advance_counter(new_sign_count)?;
        self.sessions.insert(
            session_id.clone(),
            PoPSession {
                session_id,
                principal: SessionPrincipal::Human(account_id),
                session_key,
                expires_at_s: now_s.saturating_add(ttl_s),
                last_step_up_s: Some(now_s),
                recovery_only: false,
                seen_nonces: BTreeSet::new(),
            },
        );
        Ok(())
    }

    /// Opens a service-principal PoP session (no step-up capability).
    pub fn open_service_session(
        &mut self,
        service_id: &str,
        session_id: String,
        now_s: u64,
        ttl_s: u64,
    ) -> Result<(), RbacError> {
        let svc = self
            .services
            .get(service_id)
            .filter(|s| s.expires_at_s > now_s)
            .ok_or(RbacError::UnknownAccount)?;
        let exp = now_s.saturating_add(ttl_s).min(svc.expires_at_s);
        self.sessions.insert(
            session_id.clone(),
            PoPSession {
                session_id,
                principal: SessionPrincipal::Service(svc.id.clone()),
                session_key: svc.verifying_key,
                expires_at_s: exp,
                last_step_up_s: None,
                recovery_only: false,
                seen_nonces: BTreeSet::new(),
            },
        );
        Ok(())
    }

    /// Consumes a single-use recovery code verifier proof, revokes the account's other sessions, sets the
    /// 24-hour privileged hold, and opens a restricted recovery session (ADR-0007 §D2).
    #[allow(clippy::too_many_arguments)]
    pub fn recover_with_code(
        &mut self,
        account_id: MgmtAccountId,
        selector: [u8; 8],
        nonce: &[u8],
        session_id: String,
        session_key: VerifyingKey,
        code_sig: &[u8; 64],
        now_s: u64,
    ) -> Result<(), RbacError> {
        let world_be = self.world.get().to_be_bytes();
        let sk_digest: [u8; 32] = Sha256::digest(session_key.to_bytes()).into();
        let challenge_raw = encode_frame(b"vn-mgmt-recover/1", &[&world_be, nonce, &sk_digest]);
        let challenge: [u8; 32] = Sha256::digest(&challenge_raw).into();

        let acc = self
            .accounts
            .get_mut(&account_id)
            .filter(|a| a.state == AccountState::Active)
            .ok_or(RbacError::UnknownAccount)?;
        let rv = acc
            .recovery_verifiers
            .iter_mut()
            .find(|v| !v.used && v.selector == selector)
            .ok_or(RbacError::InvalidCodeProof)?;
        let sig = Signature::from_bytes(code_sig);
        rv.verifying_key
            .verify(&challenge, &sig)
            .map_err(|_| RbacError::InvalidCodeProof)?;
        rv.used = true;
        acc.recovery_hold_until_s = Some(now_s.saturating_add(RECOVERY_HOLD_S));

        // Revoke all other sessions for this account.
        self.sessions
            .retain(|_, s| s.principal != SessionPrincipal::Human(account_id));
        self.sessions.insert(
            session_id.clone(),
            PoPSession {
                session_id,
                principal: SessionPrincipal::Human(account_id),
                session_key,
                expires_at_s: now_s.saturating_add(900),
                last_step_up_s: None,
                recovery_only: true,
                seen_nonces: BTreeSet::new(),
            },
        );
        Ok(())
    }

    /// Records a fresh passkey step-up on `session_id`.
    pub fn record_step_up(
        &mut self,
        session_id: &str,
        credential_id: &[u8],
        new_sign_count: u32,
        challenge: &[u8],
        assertion_sig: &[u8; 64],
        now_s: u64,
    ) -> Result<(), RbacError> {
        let account_id = match self.sessions.get(session_id) {
            Some(PoPSession {
                principal: SessionPrincipal::Human(id),
                expires_at_s,
                ..
            }) if *expires_at_s > now_s => *id,
            _ => return Err(RbacError::UnknownSession),
        };
        let acc = self
            .accounts
            .get_mut(&account_id)
            .ok_or(RbacError::UnknownAccount)?;
        let cred = acc
            .passkeys
            .iter_mut()
            .find(|c| c.credential_id == credential_id)
            .ok_or(RbacError::UnknownCredential)?;
        let sig = Signature::from_bytes(assertion_sig);
        cred.verifying_key
            .verify(challenge, &sig)
            .map_err(|_| RbacError::InvalidSignature)?;
        cred.check_and_advance_counter(new_sign_count)?;
        if let Some(sess) = self.sessions.get_mut(session_id) {
            sess.last_step_up_s = Some(now_s);
        }
        Ok(())
    }

    /// Verifies a signed PoP request, enforcing timestamp skew, nonce replay protection, RBAC role, recovery hold,
    /// and step-up freshness. Returns the authenticated principal and effective role.
    pub fn verify_pop_request(
        &mut self,
        req: &PoPRequest<'_>,
        now_s: u64,
    ) -> Result<(SessionPrincipal, MgmtRole), RbacError> {
        let diff = now_s.abs_diff(req.timestamp_s);
        if diff > POP_TIMESTAMP_SKEW_S {
            return Err(RbacError::TimestampSkew);
        }
        let world = self.world;
        let sess = self
            .sessions
            .get_mut(req.session_id)
            .filter(|s| s.expires_at_s > now_s)
            .ok_or(RbacError::UnknownSession)?;

        if req.nonce.is_empty() || sess.seen_nonces.contains(req.nonce) {
            return Err(RbacError::ReplayedNonce);
        }
        let signing_input = pop_signing_input(
            world,
            req.session_id,
            req.method,
            req.path,
            req.timestamp_s,
            req.nonce,
            req.body,
        );
        let sig = Signature::from_bytes(req.signature);
        sess.session_key
            .verify(&signing_input, &sig)
            .map_err(|_| RbacError::InvalidSignature)?;

        if sess.seen_nonces.len() >= MAX_REPLAY_NONCES {
            sess.seen_nonces.clear();
        }
        sess.seen_nonces.insert(req.nonce.to_owned());

        let principal = sess.principal.clone();
        let last_step_up_s = sess.last_step_up_s;
        let recovery_only = sess.recovery_only;

        if recovery_only {
            let allowed_in_recovery = matches!(
                req.op,
                "accounts.passkey.add" | "accounts.passkey.remove" | "accounts.recovery.rotate"
            );
            if !allowed_in_recovery {
                return Err(RbacError::RecoverySessionRestricted);
            }
            return Ok((principal, MgmtRole::Viewer));
        }

        let required = MgmtRole::required_for_op(req.op);
        let needs_step_up = MgmtRole::requires_step_up(req.op);

        match &principal {
            SessionPrincipal::Human(acc_id) => {
                let acc = self
                    .accounts
                    .get(acc_id)
                    .filter(|a| a.state == AccountState::Active)
                    .ok_or(RbacError::UnknownAccount)?;
                if !acc.role.satisfies(required) {
                    return Err(RbacError::Forbidden);
                }
                if needs_step_up {
                    if acc.recovery_hold_until_s.is_some_and(|until| now_s < until) {
                        return Err(RbacError::RecoveryHoldActive);
                    }
                    let fresh =
                        last_step_up_s.is_some_and(|t| now_s.saturating_sub(t) <= STEP_UP_WINDOW_S);
                    if !fresh {
                        return Err(RbacError::StepUpRequired);
                    }
                }
                Ok((principal, acc.role))
            }
            SessionPrincipal::Service(svc_id) => {
                let svc = self
                    .services
                    .get(svc_id)
                    .filter(|s| s.expires_at_s > now_s)
                    .ok_or(RbacError::UnknownAccount)?;
                if needs_step_up || !svc.role.satisfies(required) {
                    return Err(RbacError::Forbidden);
                }
                Ok((principal, svc.role))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_world() -> WorldId {
        WorldId::new(0x0007_0001)
    }

    #[test]
    fn crockford_code_and_hkdf_recovery_session_hold() {
        let code = [0x42_u8; 16];
        let pretty = format_crockford_code("VNR", &code);
        assert!(pretty.starts_with("VNR-"));
        let handle = [0x99_u8; 16];
        let (rec_sk, selector) = derive_code_keypair(&code, test_world(), &handle, "recovery");
        let passkey_sk = SigningKey::from_bytes(&[0x11; 32]);
        let acc_id = MgmtAccountId::new(1).unwrap();

        let mut store = RbacStore::new(test_world());
        store
            .insert_account(MgmtAccount {
                id: acc_id,
                display_name: "Alice".into(),
                user_handle: handle,
                state: AccountState::Active,
                role: MgmtRole::Owner,
                passkeys: vec![PasskeyCredential {
                    credential_id: b"cred-1".to_vec(),
                    verifying_key: passkey_sk.verifying_key(),
                    sign_count: 1,
                    backup_eligible: false,
                    backup_state: false,
                }],
                recovery_verifiers: vec![RecoveryVerifier {
                    selector,
                    verifying_key: rec_sk.verifying_key(),
                    used: false,
                }],
                recovery_hold_until_s: None,
            })
            .unwrap();

        // Last-owner disable refused without local_force.
        assert_eq!(
            store.disable_account(acc_id, false),
            Err(RbacError::LastOwnerProtected)
        );

        // Passkey login + WebAuthn L3 counter clone detection.
        let sess_sk = SigningKey::from_bytes(&[0x22; 32]);
        let challenge = b"login-chal";
        let sig = passkey_sk.sign(challenge).to_bytes();
        store
            .login_with_passkey(
                acc_id,
                b"cred-1",
                2,
                challenge,
                &sig,
                "s1".into(),
                sess_sk.verifying_key(),
                1_000,
                3_600,
            )
            .unwrap();
        // Non-increasing non-zero counter -> CloneSuspected.
        assert_eq!(
            store.login_with_passkey(
                acc_id,
                b"cred-1",
                2,
                challenge,
                &sig,
                "s2".into(),
                sess_sk.verifying_key(),
                1_001,
                3_600,
            ),
            Err(RbacError::CloneSuspected)
        );

        // Signed PoP request succeeds, replay rejected, stale step-up rejected on privileged op.
        let body = b"{}";
        let pop_sig = sign_pop_request(
            &sess_sk,
            test_world(),
            "s1",
            "POST",
            "/mgmt/v1/op/cluster.nodes.revoke",
            1_010,
            "n1",
            body,
        );
        let req = PoPRequest {
            session_id: "s1",
            method: "POST",
            path: "/mgmt/v1/op/cluster.nodes.revoke",
            op: "cluster.nodes.revoke",
            timestamp_s: 1_010,
            nonce: "n1",
            body,
            signature: &pop_sig,
        };
        assert!(store.verify_pop_request(&req, 1_010).is_ok());
        assert_eq!(
            store.verify_pop_request(&req, 1_011),
            Err(RbacError::ReplayedNonce)
        );
        // Past 300s step-up window -> StepUpRequired.
        let pop_sig2 = sign_pop_request(
            &sess_sk,
            test_world(),
            "s1",
            "POST",
            "/mgmt/v1/op/cluster.nodes.revoke",
            1_400,
            "n2",
            body,
        );
        let req2 = PoPRequest {
            nonce: "n2",
            timestamp_s: 1_400,
            signature: &pop_sig2,
            ..req
        };
        assert_eq!(
            store.verify_pop_request(&req2, 1_400),
            Err(RbacError::StepUpRequired)
        );

        // Recovery code opens restricted recovery session, revokes s1, and imposes 24h hold.
        let rec_sess_sk = SigningKey::from_bytes(&[0x33; 32]);
        let world_be = test_world().get().to_be_bytes();
        let sk_digest: [u8; 32] = Sha256::digest(rec_sess_sk.verifying_key().to_bytes()).into();
        let rec_chal: [u8; 32] = Sha256::digest(encode_frame(
            b"vn-mgmt-recover/1",
            &[&world_be, b"rn1", &sk_digest],
        ))
        .into();
        let rec_sig = rec_sk.sign(&rec_chal).to_bytes();
        store
            .recover_with_code(
                acc_id,
                selector,
                b"rn1",
                "s-rec".into(),
                rec_sess_sk.verifying_key(),
                &rec_sig,
                1_500,
            )
            .unwrap();
        // s1 was revoked.
        assert_eq!(
            store.verify_pop_request(
                &PoPRequest {
                    timestamp_s: 1_500,
                    ..req2
                },
                1_500
            ),
            Err(RbacError::UnknownSession)
        );
        // Recovery session cannot call `status`, only credential management.
        let rec_pop = sign_pop_request(
            &rec_sess_sk,
            test_world(),
            "s-rec",
            "POST",
            "/mgmt/v1/op/status",
            1_505,
            "r1",
            body,
        );
        assert_eq!(
            store.verify_pop_request(
                &PoPRequest {
                    session_id: "s-rec",
                    method: "POST",
                    path: "/mgmt/v1/op/status",
                    op: "status",
                    timestamp_s: 1_505,
                    nonce: "r1",
                    body,
                    signature: &rec_pop,
                },
                1_505,
            ),
            Err(RbacError::RecoverySessionRestricted)
        );
    }

    #[test]
    fn service_principal_cannot_hold_owner_or_call_step_up_ops() {
        let mut store = RbacStore::new(test_world());
        let svc_sk = SigningKey::from_bytes(&[0x55; 32]);
        assert_eq!(
            store.register_service(
                ServicePrincipal {
                    id: "bot".into(),
                    verifying_key: svc_sk.verifying_key(),
                    role: MgmtRole::Owner,
                    expires_at_s: 10_000,
                },
                1_000,
            ),
            Err(RbacError::ServicePolicyViolation)
        );
        store
            .register_service(
                ServicePrincipal {
                    id: "ci".into(),
                    verifying_key: svc_sk.verifying_key(),
                    role: MgmtRole::Operator,
                    expires_at_s: 10_000,
                },
                1_000,
            )
            .unwrap();
        store
            .open_service_session("ci", "svc-1".into(), 1_000, 600)
            .unwrap();

        // Operator op `reload` succeeds; Owner/step-up op `backup` forbidden.
        let sig_ok = sign_pop_request(
            &svc_sk,
            test_world(),
            "svc-1",
            "POST",
            "/mgmt/v1/op/reload",
            1_010,
            "n1",
            b"{}",
        );
        assert!(
            store
                .verify_pop_request(
                    &PoPRequest {
                        session_id: "svc-1",
                        method: "POST",
                        path: "/mgmt/v1/op/reload",
                        op: "reload",
                        timestamp_s: 1_010,
                        nonce: "n1",
                        body: b"{}",
                        signature: &sig_ok,
                    },
                    1_010,
                )
                .is_ok()
        );
        let sig_bad = sign_pop_request(
            &svc_sk,
            test_world(),
            "svc-1",
            "POST",
            "/mgmt/v1/op/backup",
            1_011,
            "n2",
            b"{}",
        );
        assert_eq!(
            store.verify_pop_request(
                &PoPRequest {
                    session_id: "svc-1",
                    method: "POST",
                    path: "/mgmt/v1/op/backup",
                    op: "backup",
                    timestamp_s: 1_011,
                    nonce: "n2",
                    body: b"{}",
                    signature: &sig_bad,
                },
                1_011,
            ),
            Err(RbacError::Forbidden)
        );
    }
}
