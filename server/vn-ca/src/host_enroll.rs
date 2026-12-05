// SPDX-License-Identifier: MIT OR Apache-2.0
//! Multi-host enrollment (`vn-enroll/1`), join bundles and per-host role grants (ADR-0014 §D2–§D3).
//!
//! Security invariants enforced here:
//! - **The enrollment secret never crosses the wire (§D3).** A [`JoinBundle`] carries `(WorldId, root_spki_sha256,
//!   secret)` out of band; the joining host derives `(token_id, mac_key)` from `secret` and sends
//!   `(token_id, MAC, CSR, roles, failure_domain, advertise)` over TLS server-authenticated with the pinned root.
//! - **Single-use & burn-on-mismatch (§D3).** Any presentation naming an outstanding `token_id` consumes it before
//!   checking the MAC, roles, host-key pin or CSR.
//! - **Mandatory `--host-key` for core grants (§D3).** When `R_h` includes any `TrustDomain::Core` role (`store`,
//!   `auth`), `host_key_sha256` MUST be pinned at token creation.
//! - **CA host has empty grant (§D2).** `ca`, `cell-manager`, `mgmt` and `relay` can never appear in `R_h`; the CA
//!   host's own agent is registered with `RoleSet::EMPTY` so it can never mint child certificates.
//! - **Per-host rate & live-child limits (§D2).** At most 8 child certificates/s (burst 64) and at most 512 live
//!   NodeIds per host.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use sha2::{Digest, Sha256};
use vn_types::codec::{
    BoundedBytes, BoundedString, Decode, DecodeError, Encode, EncodeError, Reader, Writer,
};
use vn_types::{HOST_ID_DOMAIN, HostId, NodeId, Role, RoleSet, TrustDomain, UnixMillis, WorldId};
use zeroize::Zeroizing;

use crate::authority::MAX_CSR_DER;
use crate::enroll::{MAX_OUTSTANDING_TOKENS, MAX_TOKEN_TTL};
use crate::secrets::{fill_random, hex_lower};

/// ALPN identifier for host enrollment connections (ADR-0014 §D3).
pub const ENROLL_ALPN: &[u8] = b"vn-enroll/1";
/// Prefix for out-of-band join bundles (recognisable to secret scanners).
pub const JOIN_BUNDLE_PREFIX: &str = "vnjoin1_";
/// Maximum wire bytes of one enrollment request or response (16 KiB `[INVENTED]`).
pub const MAX_ENROLL_WIRE_BYTES: usize = 16_384;
/// Maximum sustained child certificate issuance rate per host (ADR-0014 §D2).
pub const HOST_ISSUE_RATE_PER_SEC: f64 = 8.0;
/// Maximum child certificate burst per host (ADR-0014 §D2).
pub const HOST_ISSUE_BURST: f64 = 64.0;
/// Maximum live child NodeIds per host (ADR-0014 §D2).
pub const HOST_MAX_LIVE_NODES: usize = 512;

/// Roles eligible for a remote host's grant `R_h` in M3 (ADR-0014 §D2).
///
/// `ca`, `cell-manager` and `mgmt` run only on the CA host; `relay` enrolls in the reverse direction; `host` is the
/// agent's own identity and never minted as a child.
pub const REMOTE_GRANTABLE_ROLES: RoleSet = RoleSet::of(&[
    Role::Store,
    Role::Auth,
    Role::Gateway,
    Role::Front,
    Role::Egress,
    Role::Assets,
    Role::CellWorker,
    Role::Services,
    Role::PluginHost,
]);

/// Computes `SHA-256(subjectPublicKeyInfo)` for an X.509 DER certificate (used as the root CA pin in [`JoinBundle`]).
pub fn cert_spki_sha256(cert_der: &[u8]) -> Result<[u8; 32], HostEnrollError> {
    use x509_parser::prelude::FromDer;
    let (rem, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der)
        .map_err(|_| HostEnrollError::BadCertificate("malformed DER certificate"))?;
    if !rem.is_empty() {
        return Err(HostEnrollError::BadCertificate(
            "trailing bytes in certificate",
        ));
    }
    Ok(Sha256::digest(cert.tbs_certificate.subject_pki.raw).into())
}

/// Computes `HostId = SHA-256("vn-host/1" || world_le || pubkey)[..16]` (ADR-0014 §D1).
pub fn derive_host_id(world: WorldId, host_pubkey: &[u8; 32]) -> Result<HostId, HostEnrollError> {
    let mut h = Sha256::new();
    h.update(HOST_ID_DOMAIN);
    h.update(world.get().to_le_bytes());
    h.update(host_pubkey);
    let digest: [u8; 32] = h.finalize().into();
    HostId::from_digest_prefix(&digest).map_err(|_| HostEnrollError::BadCsr("zero host id"))
}

/// Computes `SHA-256(host_pubkey)` for `--host-key` pinning.
pub fn host_key_fingerprint(host_pubkey: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(host_pubkey).into()
}

fn derive_token_id(world: WorldId, secret: &[u8; 32]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"vn-enroll/1/id\0");
    h.update(world.get().to_le_bytes());
    h.update(secret);
    let digest: [u8; 32] = h.finalize().into();
    let mut id = [0u8; 16];
    id.copy_from_slice(digest.get(..16).unwrap_or(&[0u8; 16]));
    id
}

fn derive_mac_key(world: WorldId, secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"vn-enroll/1/mac\0");
    h.update(world.get().to_le_bytes());
    h.update(secret);
    Zeroizing::new(h.finalize().into())
}

/// RFC 2104 HMAC-SHA256 over `msg` with 32-byte `key`.
fn hmac_sha256(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &b) in key.iter().enumerate() {
        if let Some(slot) = ipad.get_mut(i) {
            *slot ^= b;
        }
        if let Some(slot) = opad.get_mut(i) {
            *slot ^= b;
        }
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn mac_input(
    world: WorldId,
    token_id: &[u8; 16],
    csr_der: &[u8],
    roles: RoleSet,
    failure_domain: &str,
    advertise: &str,
) -> Result<Vec<u8>, HostEnrollError> {
    let mut w = Writer::new(MAX_ENROLL_WIRE_BYTES);
    w.write_bytes(b"vn-enroll/1/req\0", 32)
        .map_err(|_| HostEnrollError::WireOverflow)?;
    world
        .encode(&mut w)
        .map_err(|_| HostEnrollError::WireOverflow)?;
    token_id
        .encode(&mut w)
        .map_err(|_| HostEnrollError::WireOverflow)?;
    w.write_bytes(csr_der, MAX_CSR_DER)
        .map_err(|_| HostEnrollError::WireOverflow)?;
    roles
        .encode(&mut w)
        .map_err(|_| HostEnrollError::WireOverflow)?;
    w.write_bytes(failure_domain.as_bytes(), 64)
        .map_err(|_| HostEnrollError::WireOverflow)?;
    w.write_bytes(advertise.as_bytes(), 256)
        .map_err(|_| HostEnrollError::WireOverflow)?;
    Ok(w.into_vec())
}

fn parse_hex_exact<const N: usize>(s: &str) -> Result<[u8; N], HostEnrollError> {
    if s.len() != N.saturating_mul(2) {
        return Err(HostEnrollError::MalformedBundle);
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let start = i.saturating_mul(2);
        let pair = s
            .get(start..start.saturating_add(2))
            .ok_or(HostEnrollError::MalformedBundle)?;
        if !pair
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(HostEnrollError::MalformedBundle);
        }
        *slot = u8::from_str_radix(pair, 16).map_err(|_| HostEnrollError::MalformedBundle)?;
    }
    Ok(out)
}

/// Out-of-band join bundle handed to a joining host via file or stdin (never argv/env; ADR-0014 §D3).
#[derive(Clone)]
pub struct JoinBundle {
    /// Target world id.
    pub world: WorldId,
    /// Pinned SHA-256 of the world root CA's `SubjectPublicKeyInfo`.
    pub root_spki_sha256: [u8; 32],
    /// High-entropy 256-bit enrollment secret (never transmitted on the wire).
    secret: Zeroizing<[u8; 32]>,
    /// Token expiry timestamp (UTC).
    pub expires: UnixMillis,
}

impl core::fmt::Debug for JoinBundle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JoinBundle")
            .field("world", &self.world)
            .field("root_spki_sha256", &hex_lower(&self.root_spki_sha256[..8]))
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

impl JoinBundle {
    /// Encodes the bundle as a single-line ASCII token:
    /// `vnjoin1_<world-16hex>_<root-spki-64hex>_<secret-64hex>_<expires-ms-16hex>`.
    pub fn encode_string(&self) -> Zeroizing<String> {
        const CAP: usize = JOIN_BUNDLE_PREFIX.len() + 16 + 1 + 64 + 1 + 64 + 1 + 16;
        let mut s = String::with_capacity(CAP);
        s.push_str(JOIN_BUNDLE_PREFIX);
        s.push_str(&format!("{:016x}", self.world.get()));
        s.push('_');
        s.push_str(&hex_lower(&self.root_spki_sha256));
        s.push('_');
        s.push_str(&hex_lower(&self.secret[..]));
        s.push('_');
        s.push_str(&format!("{:016x}", self.expires.get()));
        Zeroizing::new(s)
    }

    /// Parses an encoded join bundle (trims surrounding ASCII whitespace).
    pub fn parse(raw: &str) -> Result<Self, HostEnrollError> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix(JOIN_BUNDLE_PREFIX)
            .ok_or(HostEnrollError::MalformedBundle)?;
        let mut parts = rest.split('_');
        let world_hex = parts.next().ok_or(HostEnrollError::MalformedBundle)?;
        let spki_hex = parts.next().ok_or(HostEnrollError::MalformedBundle)?;
        let secret_hex = parts.next().ok_or(HostEnrollError::MalformedBundle)?;
        let exp_hex = parts.next().ok_or(HostEnrollError::MalformedBundle)?;
        if parts.next().is_some() {
            return Err(HostEnrollError::MalformedBundle);
        }
        let world_bytes = parse_hex_exact::<8>(world_hex)?;
        let world = WorldId::new(u64::from_be_bytes(world_bytes));
        let root_spki_sha256 = parse_hex_exact::<32>(spki_hex)?;
        let secret = Zeroizing::new(parse_hex_exact::<32>(secret_hex)?);
        let exp_bytes = parse_hex_exact::<8>(exp_hex)?;
        let expires = UnixMillis::new(u64::from_be_bytes(exp_bytes));
        Ok(Self {
            world,
            root_spki_sha256,
            secret,
            expires,
        })
    }

    /// Loggable token identifier derived from the secret (never reveals the secret).
    pub fn token_id(&self) -> [u8; 16] {
        derive_token_id(self.world, &self.secret)
    }

    /// Builds a signed [`HostEnrollWireRequest`] proving possession of the secret without sending it on the wire.
    pub fn build_request(
        &self,
        csr_der: Vec<u8>,
        roles: RoleSet,
        failure_domain: String,
        advertise: String,
    ) -> Result<HostEnrollWireRequest, HostEnrollError> {
        let token_id = self.token_id();
        let mac_key = derive_mac_key(self.world, &self.secret);
        let input = mac_input(
            self.world,
            &token_id,
            &csr_der,
            roles,
            &failure_domain,
            &advertise,
        )?;
        let mac = hmac_sha256(&mac_key, &input);
        Ok(HostEnrollWireRequest {
            world: self.world,
            token_id,
            mac,
            roles,
            failure_domain: BoundedString::try_from(failure_domain)
                .map_err(|_| HostEnrollError::WireOverflow)?,
            advertise: BoundedString::try_from(advertise)
                .map_err(|_| HostEnrollError::WireOverflow)?,
            csr_der: BoundedBytes::try_from(csr_der).map_err(|_| HostEnrollError::WireOverflow)?,
        })
    }
}

/// Wire request sent over `vn-enroll/1` (ADR-0014 §D3: secret never sent on the wire).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEnrollWireRequest {
    /// Target world id.
    pub world: WorldId,
    /// Derived token identifier (`SHA-256("vn-enroll/1/id\0" || world || secret)[..16]`).
    pub token_id: [u8; 16],
    /// HMAC-SHA256 over `(world, token_id, csr_der, roles, failure_domain, advertise)`.
    pub mac: [u8; 32],
    /// Requested host role grant `R_h` (must match the token's grant).
    pub roles: RoleSet,
    /// Host's declared failure-domain label (empty → defaults to hex `HostId`).
    pub failure_domain: BoundedString<64>,
    /// Host's advertised `ip:port` cluster bus address.
    pub advertise: BoundedString<256>,
    /// PKCS#10 DER CSR carrying the host's Ed25519 key.
    pub csr_der: BoundedBytes<MAX_CSR_DER>,
}

impl Encode for HostEnrollWireRequest {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.world.encode(w)?;
        self.token_id.encode(w)?;
        self.mac.encode(w)?;
        self.roles.encode(w)?;
        self.failure_domain.encode(w)?;
        self.advertise.encode(w)?;
        self.csr_der.encode(w)
    }
}

impl<'de> Decode<'de> for HostEnrollWireRequest {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            world: WorldId::decode(r)?,
            token_id: <[u8; 16]>::decode(r)?,
            mac: <[u8; 32]>::decode(r)?,
            roles: RoleSet::decode(r)?,
            failure_domain: BoundedString::decode(r)?,
            advertise: BoundedString::decode(r)?,
            csr_der: BoundedBytes::decode(r)?,
        })
    }
}

/// Wire response returned over `vn-enroll/1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEnrollWireResponse {
    /// True if enrollment succeeded.
    pub accepted: bool,
    /// Diagnostic error message (empty on success).
    pub error: BoundedString<128>,
    /// Derived host identity (zeroed if rejected).
    pub host_id: Option<HostId>,
    /// Allocated agent [`NodeId`].
    pub agent_node: NodeId,
    /// Signed host leaf DER certificate.
    pub cert_der: BoundedBytes<4096>,
    /// Intermediate CA DER certificate.
    pub intermediate_der: BoundedBytes<4096>,
    /// Certificate expiry timestamp.
    pub not_after_ms: UnixMillis,
}

impl Encode for HostEnrollWireResponse {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.accepted.encode(w)?;
        self.error.encode(w)?;
        self.host_id.encode(w)?;
        self.agent_node.encode(w)?;
        self.cert_der.encode(w)?;
        self.intermediate_der.encode(w)?;
        self.not_after_ms.encode(w)
    }
}

impl<'de> Decode<'de> for HostEnrollWireResponse {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            accepted: bool::decode(r)?,
            error: BoundedString::decode(r)?,
            host_id: Option::<HostId>::decode(r)?,
            agent_node: NodeId::decode(r)?,
            cert_der: BoundedBytes::decode(r)?,
            intermediate_der: BoundedBytes::decode(r)?,
            not_after_ms: UnixMillis::decode(r)?,
        })
    }
}

/// Host grant recorded when an operator issues a join bundle (`vn cluster enroll`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostGrant {
    /// Agent [`NodeId`] allocated by `cell-manager` for this host.
    pub agent_node: NodeId,
    /// Roles the host is authorised to run (`R_h`). May span domains; subset of [`REMOTE_GRANTABLE_ROLES`].
    pub roles: RoleSet,
    /// Optional SHA-256 of the host's Ed25519 public key (`--host-key`). Mandatory when `roles` contains core roles.
    pub host_key_sha256: Option<[u8; 32]>,
}

impl HostGrant {
    /// Validates `self` against ADR-0014 §D2–§D3 rules.
    pub fn validate(&self) -> Result<(), HostEnrollError> {
        if self.roles.is_empty() {
            return Err(HostEnrollError::EmptyGrant);
        }
        if !self.roles.is_subset_of(REMOTE_GRANTABLE_ROLES) {
            return Err(HostEnrollError::ForbiddenRoles(self.roles));
        }
        let has_core = self.roles.iter().any(|r| r.domain() == TrustDomain::Core);
        if has_core && self.host_key_sha256.is_none() {
            return Err(HostEnrollError::CoreGrantRequiresHostKey);
        }
        Ok(())
    }
}

/// Receipt recorded for an issued host join bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostTokenReceipt {
    /// Derived token identifier.
    pub token_id: [u8; 16],
    /// Host grant bound to this token.
    pub grant: HostGrant,
    /// Token expiry.
    pub expires: UnixMillis,
}

/// Errors in host enrollment and per-host child issuance.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HostEnrollError {
    /// Malformed join bundle text.
    #[error("malformed join bundle")]
    MalformedBundle,
    /// Wire encoding/bounds exceeded.
    #[error("enrollment wire payload exceeds size cap")]
    WireOverflow,
    /// Invalid certificate when extracting SPKI pin.
    #[error("invalid certificate: {0}")]
    BadCertificate(&'static str),
    /// Invalid CSR or weak key.
    #[error("invalid CSR: {0}")]
    BadCsr(&'static str),
    /// Token TTL out of `(0, 15 min]`.
    #[error("enrollment token TTL must be in (0, 15 min]")]
    BadTtl,
    /// Grant has no roles.
    #[error("host grant must include at least one role")]
    EmptyGrant,
    /// Grant includes a role forbidden on remote hosts (`ca`, `cell-manager`, `mgmt`, `relay`, `host`).
    #[error("host grant contains forbidden roles: {0:?}")]
    ForbiddenRoles(RoleSet),
    /// Core roles require `--host-key` pinning (ADR-0014 §D3).
    #[error("host grant with core roles requires --host-key pinning")]
    CoreGrantRequiresHostKey,
    /// Too many outstanding enrollment tokens.
    #[error("too many outstanding host enrollment tokens")]
    TooManyTokens,
    /// Unknown token id.
    #[error("unknown host enrollment token")]
    UnknownToken,
    /// Token expired.
    #[error("host enrollment token expired")]
    Expired,
    /// Token already consumed (replay).
    #[error("host enrollment token already used")]
    AlreadyUsed,
    /// Wrong world id.
    #[error("world id mismatch")]
    WrongWorld,
    /// Request MAC did not verify (token burned).
    #[error("enrollment MAC verification failed")]
    BadMac,
    /// Requested roles differ from grant (token burned).
    #[error("requested roles do not match grant")]
    RoleMismatch,
    /// Host key does not match `--host-key` pin (token burned).
    #[error("host public key does not match pinned --host-key fingerprint")]
    HostKeyMismatch,
    /// Host is unknown to the grant book.
    #[error("unknown host {0}")]
    UnknownHost(HostId),
    /// Host has been permanently revoked.
    #[error("host {0} is revoked")]
    HostRevoked(HostId),
    /// Requested child roles are not a subset of the host's grant (or span multiple domains).
    #[error("child roles {0:?} exceed host grant or mix trust domains")]
    GrantExceeded(RoleSet),
    /// Child NodeId already issued or does not belong to this host.
    #[error("child node {0} ownership/duplication error")]
    ChildNodeMismatch(NodeId),
    /// Host exceeded per-host child cert issuance rate (8/s burst 64; ADR-0014 §D2).
    #[error("host {0} exceeded child certificate issuance rate limit")]
    RateLimited(HostId),
    /// Host exceeded 512 live child NodeIds (ADR-0014 §D2).
    #[error("host {0} exceeded live child NodeId limit")]
    LiveNodeLimit(HostId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenState {
    Outstanding,
    Consumed,
}

struct HostTokenEntry {
    mac_key: Zeroizing<[u8; 32]>,
    grant: HostGrant,
    expires: UnixMillis,
    state: TokenState,
}

/// Bounded book of single-use MAC-authenticated host join tokens (ADR-0014 §D3).
pub struct HostEnrollBook {
    world: WorldId,
    entries: HashMap<[u8; 16], HostTokenEntry>,
    max: usize,
}

impl core::fmt::Debug for HostEnrollBook {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HostEnrollBook")
            .field("world", &self.world)
            .field("entries", &self.entries.len())
            .finish()
    }
}

impl HostEnrollBook {
    /// Creates an empty book for `world`.
    pub fn new(world: WorldId) -> Self {
        Self {
            world,
            entries: HashMap::new(),
            max: MAX_OUTSTANDING_TOKENS,
        }
    }

    /// Prunes expired entries.
    pub fn prune(&mut self, now: UnixMillis) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| now < e.expires);
        before.saturating_sub(self.entries.len())
    }

    /// True while at least one unexpired, unconsumed host enrollment token exists (ADR-0014 §D3 enrollment window).
    pub fn has_open_window(&self, now: UnixMillis) -> bool {
        self.entries
            .values()
            .any(|e| e.state == TokenState::Outstanding && now < e.expires)
    }

    /// Issues a new out-of-band [`JoinBundle`] for `grant`.
    pub fn issue(
        &mut self,
        root_spki_sha256: [u8; 32],
        grant: HostGrant,
        ttl: Duration,
        now: UnixMillis,
    ) -> Result<(JoinBundle, HostTokenReceipt), HostEnrollError> {
        if ttl.is_zero() || ttl > MAX_TOKEN_TTL {
            return Err(HostEnrollError::BadTtl);
        }
        grant.validate()?;
        if self.entries.len() >= self.max {
            self.prune(now);
            if self.entries.len() >= self.max {
                return Err(HostEnrollError::TooManyTokens);
            }
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        fill_random(&mut secret[..]);
        let token_id = derive_token_id(self.world, &secret);
        let mac_key = derive_mac_key(self.world, &secret);
        let expires = now.saturating_add(ttl);
        self.entries.insert(
            token_id,
            HostTokenEntry {
                mac_key,
                grant,
                expires,
                state: TokenState::Outstanding,
            },
        );
        let bundle = JoinBundle {
            world: self.world,
            root_spki_sha256,
            secret,
            expires,
        };
        let receipt = HostTokenReceipt {
            token_id,
            grant,
            expires,
        };
        Ok((bundle, receipt))
    }

    /// Redeems a [`HostEnrollWireRequest`]: single-use (burns on any presentation matching `token_id`), verifies
    /// constant-time MAC, role match, and optional `--host-key` pin.
    pub fn redeem(
        &mut self,
        req: &HostEnrollWireRequest,
        host_pubkey: &[u8; 32],
        now: UnixMillis,
    ) -> Result<HostGrant, HostEnrollError> {
        if req.world != self.world {
            return Err(HostEnrollError::WrongWorld);
        }
        let Some(entry) = self.entries.get_mut(&req.token_id) else {
            return Err(HostEnrollError::UnknownToken);
        };
        if now >= entry.expires {
            self.entries.remove(&req.token_id);
            return Err(HostEnrollError::Expired);
        }
        if entry.state == TokenState::Consumed {
            return Err(HostEnrollError::AlreadyUsed);
        }
        // Single-use: burn on first presentation regardless of what fails next (ADR-0014 §D3).
        entry.state = TokenState::Consumed;

        let input = mac_input(
            req.world,
            &req.token_id,
            req.csr_der.as_slice(),
            req.roles,
            req.failure_domain.as_str(),
            req.advertise.as_str(),
        )?;
        let expected_mac = hmac_sha256(&entry.mac_key, &input);
        if !ct_eq_32(&expected_mac, &req.mac) {
            return Err(HostEnrollError::BadMac);
        }
        if req.roles != entry.grant.roles {
            return Err(HostEnrollError::RoleMismatch);
        }
        if let Some(pinned) = entry.grant.host_key_sha256 {
            let got = host_key_fingerprint(host_pubkey);
            if !ct_eq_32(&pinned, &got) {
                return Err(HostEnrollError::HostKeyMismatch);
            }
        }
        Ok(entry.grant)
    }
}

/// Active or revoked host record maintained by `ca` to enforce child-certificate grants and rate limits (ADR-0014 §D2).
#[derive(Debug, Clone)]
pub struct EnrolledHost {
    /// Stable host identity.
    pub host_id: HostId,
    /// Host agent's NodeId.
    pub agent_node: NodeId,
    /// Host's Ed25519 public key.
    pub host_pubkey: [u8; 32],
    /// Granted roles `R_h` (empty on the CA host).
    pub granted_roles: RoleSet,
    /// True once permanently revoked (`vn cluster nodes revoke`).
    pub revoked: bool,
    /// Live child NodeIds currently owned by this host.
    pub live_children: HashSet<NodeId>,
    rate_tokens: f64,
    last_refill: UnixMillis,
}

/// Per-host grant and rate-limit enforcement book (ADR-0014 §D2).
#[derive(Debug, Default)]
pub struct HostGrantBook {
    hosts: HashMap<HostId, EnrolledHost>,
    by_agent: HashMap<NodeId, HostId>,
}

impl HostGrantBook {
    /// Creates an empty grant book.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the CA host's own agent with an **empty** grant (`RoleSet::EMPTY`, ADR-0014 §D2).
    pub fn register_ca_host(
        &mut self,
        host_id: HostId,
        agent_node: NodeId,
        host_pubkey: [u8; 32],
        now: UnixMillis,
    ) -> Result<(), HostEnrollError> {
        if let Some(existing) = self.hosts.get(&host_id)
            && existing.revoked
        {
            return Err(HostEnrollError::HostRevoked(host_id));
        }
        self.by_agent.insert(agent_node, host_id);
        self.hosts.insert(
            host_id,
            EnrolledHost {
                host_id,
                agent_node,
                host_pubkey,
                granted_roles: RoleSet::EMPTY,
                revoked: false,
                live_children: HashSet::new(),
                rate_tokens: HOST_ISSUE_BURST,
                last_refill: now,
            },
        );
        Ok(())
    }

    /// Registers a newly enrolled remote host (or re-enrolls a non-revoked host with unchanged `HostId`).
    pub fn register_enrolled(
        &mut self,
        host_id: HostId,
        agent_node: NodeId,
        host_pubkey: [u8; 32],
        granted_roles: RoleSet,
        now: UnixMillis,
    ) -> Result<(), HostEnrollError> {
        if let Some(existing) = self.hosts.get(&host_id)
            && existing.revoked
        {
            return Err(HostEnrollError::HostRevoked(host_id));
        }
        self.by_agent.insert(agent_node, host_id);
        self.hosts.insert(
            host_id,
            EnrolledHost {
                host_id,
                agent_node,
                host_pubkey,
                granted_roles,
                revoked: false,
                live_children: HashSet::new(),
                rate_tokens: HOST_ISSUE_BURST,
                last_refill: now,
            },
        );
        Ok(())
    }

    /// Looks up the `HostId` associated with a host agent's `NodeId`.
    pub fn host_for_agent(&self, agent_node: NodeId) -> Option<HostId> {
        self.by_agent.get(&agent_node).copied()
    }

    /// Looks up an enrolled host record.
    pub fn get(&self, host_id: HostId) -> Option<&EnrolledHost> {
        self.hosts.get(&host_id)
    }

    /// Checks and accounts for one child certificate issuance on `host_id` (ADR-0014 §D2).
    pub fn authorize_child_issue(
        &mut self,
        host_id: HostId,
        child_node: NodeId,
        roles: RoleSet,
        now: UnixMillis,
    ) -> Result<TrustDomain, HostEnrollError> {
        let host = self
            .hosts
            .get_mut(&host_id)
            .ok_or(HostEnrollError::UnknownHost(host_id))?;
        if host.revoked {
            return Err(HostEnrollError::HostRevoked(host_id));
        }
        if roles.is_empty() || !roles.is_subset_of(host.granted_roles) {
            return Err(HostEnrollError::GrantExceeded(roles));
        }
        let domain = roles
            .domain()
            .map_err(|_| HostEnrollError::GrantExceeded(roles))?;
        if host.live_children.contains(&child_node) {
            return Err(HostEnrollError::ChildNodeMismatch(child_node));
        }
        if host.live_children.len() >= HOST_MAX_LIVE_NODES {
            return Err(HostEnrollError::LiveNodeLimit(host_id));
        }
        // Token-bucket refill (≤8/s, burst 64).
        let elapsed_ms = now.get().saturating_sub(host.last_refill.get());
        if elapsed_ms > 0 {
            let refill = (elapsed_ms as f64 / 1000.0) * HOST_ISSUE_RATE_PER_SEC;
            host.rate_tokens = (host.rate_tokens + refill).min(HOST_ISSUE_BURST);
            host.last_refill = now;
        }
        if host.rate_tokens < 1.0 {
            return Err(HostEnrollError::RateLimited(host_id));
        }
        host.rate_tokens -= 1.0;
        host.live_children.insert(child_node);
        Ok(domain)
    }

    /// Records that `child_node` exited on `host_id` (frees its live-node slot).
    pub fn record_child_exit(
        &mut self,
        host_id: HostId,
        child_node: NodeId,
    ) -> Result<(), HostEnrollError> {
        let host = self
            .hosts
            .get_mut(&host_id)
            .ok_or(HostEnrollError::UnknownHost(host_id))?;
        if !host.live_children.remove(&child_node) {
            return Err(HostEnrollError::ChildNodeMismatch(child_node));
        }
        Ok(())
    }

    /// Permanently revokes `host_id` and returns all NodeIds (agent + live children) to deny-list (ADR-0014 §D3).
    pub fn revoke_host(&mut self, host_id: HostId) -> Result<Vec<NodeId>, HostEnrollError> {
        let host = self
            .hosts
            .get_mut(&host_id)
            .ok_or(HostEnrollError::UnknownHost(host_id))?;
        host.revoked = true;
        let mut to_deny = Vec::with_capacity(host.live_children.len().saturating_add(1));
        to_deny.push(host.agent_node);
        to_deny.extend(host.live_children.drain());
        Ok(to_deny)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{DEFAULT_INTERMEDIATE_LIFETIME, DEFAULT_ROOT_LIFETIME, RootCa};
    use crate::node_key::NodeKey;
    use vn_types::codec::{decode_exact, encode_to_vec};

    const WORLD: WorldId = WorldId::new(0x0123_4567_89ab_cdef);
    const NOW: UnixMillis = UnixMillis::new(1_764_400_000_000);

    #[test]
    fn join_bundle_round_trip_and_secret_never_on_wire() {
        let root = RootCa::generate(WORLD, NOW, DEFAULT_ROOT_LIFETIME).unwrap();
        let inter = root
            .issue_intermediate(NOW, DEFAULT_INTERMEDIATE_LIFETIME)
            .unwrap();
        let spki = cert_spki_sha256(inter.root_der()).unwrap();

        let mut book = HostEnrollBook::new(WORLD);
        let grant = HostGrant {
            agent_node: NodeId::new(10),
            roles: RoleSet::of(&[Role::CellWorker, Role::Gateway]),
            host_key_sha256: None,
        };
        let (bundle, _rcpt) = book
            .issue(spki, grant, Duration::from_secs(300), NOW)
            .unwrap();
        assert!(book.has_open_window(NOW));

        let text = bundle.encode_string();
        assert!(text.starts_with(JOIN_BUNDLE_PREFIX));
        let parsed = JoinBundle::parse(&text).unwrap();
        assert_eq!(parsed.world, WORLD);
        assert_eq!(parsed.root_spki_sha256, spki);
        assert_eq!(parsed.token_id(), bundle.token_id());

        let key = NodeKey::generate().unwrap();
        let csr = key.csr_der().unwrap();
        let req = parsed
            .build_request(
                csr,
                grant.roles,
                "rack-1".to_owned(),
                "10.0.0.2:7443".to_owned(),
            )
            .unwrap();

        // Wire bytes must not contain the raw 32-byte secret.
        let wire = encode_to_vec(&req, MAX_ENROLL_WIRE_BYTES).unwrap();
        assert!(
            !wire.windows(32).any(|w| w == &bundle.secret[..]),
            "raw secret must never appear on the wire"
        );
        let decoded: HostEnrollWireRequest = decode_exact(&wire).unwrap();
        assert_eq!(decoded, req);

        // Redeem succeeds once, then replay is refused.
        let redeemed = book.redeem(&decoded, &[0x44; 32], NOW).unwrap();
        assert_eq!(redeemed, grant);
        assert!(!book.has_open_window(NOW));
        assert_eq!(
            book.redeem(&decoded, &[0x44; 32], NOW),
            Err(HostEnrollError::AlreadyUsed)
        );
    }

    #[test]
    fn core_grant_requires_host_key_and_forbidden_roles_refused() {
        let mut book = HostEnrollBook::new(WORLD);
        // Core role without host_key_sha256 -> refused.
        let core_unpinned = HostGrant {
            agent_node: NodeId::new(11),
            roles: RoleSet::single(Role::Store),
            host_key_sha256: None,
        };
        assert_eq!(
            book.issue([1; 32], core_unpinned, Duration::from_secs(60), NOW)
                .map(|_| ()),
            Err(HostEnrollError::CoreGrantRequiresHostKey)
        );

        // Forbidden roles (ca, cell-manager, mgmt, relay, host) -> refused.
        for bad in [
            Role::Ca,
            Role::CellManager,
            Role::Mgmt,
            Role::Relay,
            Role::Host,
        ] {
            let g = HostGrant {
                agent_node: NodeId::new(12),
                roles: RoleSet::single(bad),
                host_key_sha256: Some([2; 32]),
            };
            assert!(matches!(
                book.issue([1; 32], g, Duration::from_secs(60), NOW),
                Err(HostEnrollError::ForbiddenRoles(_))
            ));
        }

        // Core role WITH host_key_sha256 succeeds and enforces exact key match.
        let pubkey = [0x77u8; 32];
        let good = HostGrant {
            agent_node: NodeId::new(13),
            roles: RoleSet::single(Role::Store),
            host_key_sha256: Some(host_key_fingerprint(&pubkey)),
        };
        let (bundle, _) = book
            .issue([1; 32], good, Duration::from_secs(60), NOW)
            .unwrap();
        let key = NodeKey::generate().unwrap();
        let req = bundle
            .build_request(
                key.csr_der().unwrap(),
                good.roles,
                "az-1".to_owned(),
                "10.0.0.3:7443".to_owned(),
            )
            .unwrap();
        // Wrong key burns the token!
        assert_eq!(
            book.redeem(&req, &[0x88; 32], NOW),
            Err(HostEnrollError::HostKeyMismatch)
        );
        assert_eq!(
            book.redeem(&req, &pubkey, NOW),
            Err(HostEnrollError::AlreadyUsed)
        );
    }

    #[test]
    fn bad_mac_and_role_mismatch_burn_token() {
        let mut book = HostEnrollBook::new(WORLD);
        let grant = HostGrant {
            agent_node: NodeId::new(20),
            roles: RoleSet::single(Role::Gateway),
            host_key_sha256: None,
        };
        let (bundle, _) = book
            .issue([1; 32], grant, Duration::from_secs(60), NOW)
            .unwrap();
        let mut req = bundle
            .build_request(
                vec![1, 2, 3],
                grant.roles,
                "rack-a".to_owned(),
                "10.0.0.4:7443".to_owned(),
            )
            .unwrap();
        req.mac[0] ^= 0xff;
        assert_eq!(
            book.redeem(&req, &[0x11; 32], NOW),
            Err(HostEnrollError::BadMac)
        );
        // Burned even if MAC is restored.
        req.mac[0] ^= 0xff;
        assert_eq!(
            book.redeem(&req, &[0x11; 32], NOW),
            Err(HostEnrollError::AlreadyUsed)
        );
    }

    #[test]
    fn host_grant_book_enforces_ca_empty_grant_subset_rate_limit_and_revoke() {
        let mut grants = HostGrantBook::new();
        let ca_host = derive_host_id(WORLD, &[0x11; 32]).unwrap();
        let remote_host = derive_host_id(WORLD, &[0x22; 32]).unwrap();

        grants
            .register_ca_host(ca_host, NodeId::new(1), [0x11; 32], NOW)
            .unwrap();
        // CA host has empty grant: cannot issue any child cert.
        assert!(matches!(
            grants.authorize_child_issue(
                ca_host,
                NodeId::new(50),
                RoleSet::single(Role::Gateway),
                NOW
            ),
            Err(HostEnrollError::GrantExceeded(_))
        ));

        grants
            .register_enrolled(
                remote_host,
                NodeId::new(2),
                [0x22; 32],
                RoleSet::of(&[Role::CellWorker, Role::Gateway]),
                NOW,
            )
            .unwrap();
        // Role outside grant refused.
        assert!(matches!(
            grants.authorize_child_issue(
                remote_host,
                NodeId::new(51),
                RoleSet::single(Role::Store),
                NOW
            ),
            Err(HostEnrollError::GrantExceeded(_))
        ));
        // Mixed domains refused even though both roles are in the host's grant.
        assert!(matches!(
            grants.authorize_child_issue(
                remote_host,
                NodeId::new(52),
                RoleSet::of(&[Role::CellWorker, Role::Gateway]),
                NOW
            ),
            Err(HostEnrollError::GrantExceeded(_))
        ));

        // Burst of 64 succeeds at NOW; 65th at same instant is rate-limited.
        for i in 0..64u32 {
            grants
                .authorize_child_issue(
                    remote_host,
                    NodeId::new(100 + i),
                    RoleSet::single(Role::CellWorker),
                    NOW,
                )
                .unwrap();
        }
        assert_eq!(
            grants.authorize_child_issue(
                remote_host,
                NodeId::new(200),
                RoleSet::single(Role::CellWorker),
                NOW
            ),
            Err(HostEnrollError::RateLimited(remote_host))
        );
        // After 1 second, 8 more tokens refill.
        let later = NOW.saturating_add(Duration::from_secs(1));
        grants
            .authorize_child_issue(
                remote_host,
                NodeId::new(200),
                RoleSet::single(Role::CellWorker),
                later,
            )
            .unwrap();

        // Revoking the host returns agent + all 65 live children, and refuses future grants permanently.
        let denied = grants.revoke_host(remote_host).unwrap();
        assert_eq!(denied.len(), 66);
        assert!(denied.contains(&NodeId::new(2)));
        assert!(denied.contains(&NodeId::new(200)));
        assert_eq!(
            grants.authorize_child_issue(
                remote_host,
                NodeId::new(300),
                RoleSet::single(Role::CellWorker),
                later
            ),
            Err(HostEnrollError::HostRevoked(remote_host))
        );
    }
}
