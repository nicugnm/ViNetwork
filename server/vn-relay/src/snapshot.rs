// SPDX-License-Identifier: MIT OR Apache-2.0
//! Signed snapshots a relay accepts over its link (contracts B11: "Relays have no control-plane RPCs; they receive
//! only signed snapshots (membership, allow-maps) over their link"; ADR-0002 rev 4 §D2.2, §D10.3, §D10.4; threat
//! model FZ-5: "unsigned or stale snapshots refused").
//!
//! ```text
//! snapshot = magic "VNSS" ‖ ver u8 (1) ‖ kind u8 ‖ world u64 ‖ version u64 ‖ issued_ms u64 ‖ expires_ms u64 ‖
//!            body_len varint ‖ body ‖ Ed25519 signature (64 B) over every preceding byte
//! ```
//! `[INVENTED]` layout pending `spec/net.md`. Membership is signed by the cell-manager key, the allow-map by `auth`
//! (ADR-0002 §D2.2). A relay keeps the highest version per kind and refuses anything not strictly newer, expired,
//! for another world or under the wrong key.
//!
//! Also here: the attack-mode allow-map (prefixes /24 and /48 that completed `/join` or `/resume` in the last 60 s,
//! §D10.3) and the T10 deny list.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use thiserror::Error;
use vn_types::{NodeId, Reader, WorldId, Writer};

const MAGIC: &[u8; 4] = b"VNSS";
const FORMAT: u8 = 1;
const SIG_LEN: usize = 64;
/// Largest encoded snapshot accepted (≈ 262k IPv6 prefixes) `[INVENTED]`.
pub const MAX_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;
/// Largest gateway group in a membership snapshot `[INVENTED]`.
pub const MAX_MEMBERS: usize = 256;
/// Largest allow-map `[INVENTED]`.
pub const MAX_PREFIXES: usize = 262_144;

/// What a snapshot carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SnapshotKind {
    /// The gateway group's live members (cell-manager key).
    Membership = 1,
    /// The attack-mode allow-map (`auth` key).
    AllowMap = 2,
}

impl SnapshotKind {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Membership),
            2 => Some(Self::AllowMap),
            _ => None,
        }
    }
}

/// Why a snapshot was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SnapshotError {
    /// Malformed bytes.
    #[error("malformed snapshot: {0}")]
    Malformed(&'static str),
    /// Signature invalid under the expected key.
    #[error("snapshot signature invalid")]
    BadSignature,
    /// Not strictly newer than the current version.
    #[error("stale snapshot version {got} (have {have})")]
    Stale {
        /// Version received.
        got: u64,
        /// Version held.
        have: u64,
    },
    /// Past its expiry.
    #[error("snapshot expired")]
    Expired,
    /// For another world.
    #[error("snapshot for another world")]
    WrongWorld,
    /// No key configured for this kind.
    #[error("no trusted key for this snapshot kind")]
    NoKey,
}

/// A decoded, **not yet verified** snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSnapshot {
    /// Kind.
    pub kind: SnapshotKind,
    /// World.
    pub world: WorldId,
    /// Monotonic version per kind.
    pub version: u64,
    /// Issue time (Unix ms).
    pub issued_ms: u64,
    /// Expiry (Unix ms).
    pub expires_ms: u64,
    /// Kind-specific body.
    pub body: Vec<u8>,
    signed_len: usize,
    signature: [u8; SIG_LEN],
    raw: Vec<u8>,
}

impl SignedSnapshot {
    /// Builds and signs a snapshot (used by the cell manager and `auth`, and by tests).
    pub fn sign(
        key: &SigningKey,
        kind: SnapshotKind,
        world: WorldId,
        version: u64,
        issued_ms: u64,
        expires_ms: u64,
        body: &[u8],
    ) -> Result<Vec<u8>, SnapshotError> {
        let mut w = Writer::new(MAX_SNAPSHOT_BYTES);
        let res = (|| -> Result<(), vn_types::EncodeError> {
            w.write_raw(MAGIC)?;
            w.write_u8(FORMAT)?;
            w.write_u8(kind as u8)?;
            w.write_u64(world.get())?;
            w.write_u64(version)?;
            w.write_u64(issued_ms)?;
            w.write_u64(expires_ms)?;
            w.write_bytes(body, MAX_SNAPSHOT_BYTES)?;
            Ok(())
        })();
        res.map_err(|_| SnapshotError::Malformed("too large"))?;
        let sig = key.sign(w.as_slice());
        let mut out = w.into_vec();
        out.extend_from_slice(&sig.to_bytes());
        Ok(out)
    }

    /// Decodes without verifying. Bounded by [`MAX_SNAPSHOT_BYTES`].
    pub fn decode(bytes: &[u8]) -> Result<Self, SnapshotError> {
        if bytes.len() > MAX_SNAPSHOT_BYTES.saturating_add(SIG_LEN) {
            return Err(SnapshotError::Malformed("too large"));
        }
        let signed_len = bytes
            .len()
            .checked_sub(SIG_LEN)
            .ok_or(SnapshotError::Malformed("short"))?;
        let (signed, sig) = bytes.split_at(signed_len);
        let mut r = Reader::new(signed);
        let m = |_| SnapshotError::Malformed("header");
        let magic: [u8; 4] = r.read_array().map_err(m)?;
        if &magic != MAGIC {
            return Err(SnapshotError::Malformed("magic"));
        }
        if r.read_u8().map_err(m)? != FORMAT {
            return Err(SnapshotError::Malformed("format"));
        }
        let kind = SnapshotKind::from_u8(r.read_u8().map_err(m)?)
            .ok_or(SnapshotError::Malformed("kind"))?;
        let world = WorldId::new(r.read_u64().map_err(m)?);
        let version = r.read_u64().map_err(m)?;
        let issued_ms = r.read_u64().map_err(m)?;
        let expires_ms = r.read_u64().map_err(m)?;
        let body = r.read_bytes(MAX_SNAPSHOT_BYTES).map_err(m)?.to_vec();
        r.finish()
            .map_err(|_| SnapshotError::Malformed("trailing"))?;
        let signature: [u8; SIG_LEN] = sig
            .try_into()
            .map_err(|_| SnapshotError::Malformed("signature"))?;
        Ok(Self {
            kind,
            world,
            version,
            issued_ms,
            expires_ms,
            body,
            signed_len,
            signature,
            raw: bytes.to_vec(),
        })
    }

    /// Verifies signature, world and expiry (`verify_strict`: no malleable signatures).
    pub fn verify(
        &self,
        key: &VerifyingKey,
        world: WorldId,
        now_ms: u64,
    ) -> Result<(), SnapshotError> {
        let signed = self
            .raw
            .get(..self.signed_len)
            .ok_or(SnapshotError::Malformed("length"))?;
        let sig = Signature::from_bytes(&self.signature);
        key.verify_strict(signed, &sig)
            .map_err(|_| SnapshotError::BadSignature)?;
        if self.world != world {
            return Err(SnapshotError::WrongWorld);
        }
        if self.expires_ms <= now_ms {
            return Err(SnapshotError::Expired);
        }
        Ok(())
    }
}

/// Membership body: `count varint ≤ 256 ‖ gateway NodeId u32 …`.
pub fn encode_membership(gateways: &[NodeId]) -> Vec<u8> {
    let mut w = Writer::new(MAX_SNAPSHOT_BYTES);
    let _ = w.write_seq_len(gateways.len().min(MAX_MEMBERS), MAX_MEMBERS);
    for g in gateways.iter().take(MAX_MEMBERS) {
        let _ = w.write_u32(g.get());
    }
    w.into_vec()
}

/// Decodes a membership body (sorted, deduplicated).
pub fn decode_membership(body: &[u8]) -> Result<Vec<NodeId>, SnapshotError> {
    let mut r = Reader::new(body);
    let m = |_| SnapshotError::Malformed("membership");
    let n = r.read_seq_len(MAX_MEMBERS).map_err(m)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(NodeId::new(r.read_u32().map_err(m)?));
    }
    r.finish().map_err(m)?;
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// An allow-map prefix: IPv4 /24 or IPv6 /48 (ADR-0002 §D10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Prefix {
    /// The top 24 bits of an IPv4 address.
    V4([u8; 3]),
    /// The top 48 bits of an IPv6 address.
    V6([u8; 6]),
}

impl Prefix {
    /// The prefix containing `ip` (an IPv4-mapped IPv6 address counts as IPv4).
    pub fn of(ip: IpAddr) -> Self {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        };
        match ip {
            IpAddr::V4(v4) => {
                let [a, b, c, _] = v4.octets();
                Prefix::V4([a, b, c])
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                let mut p = [0u8; 6];
                for (dst, src) in p.iter_mut().zip(o.iter()) {
                    *dst = *src;
                }
                Prefix::V6(p)
            }
        }
    }
}

/// Allow-map body: `count varint ≤ 262,144 ‖ (fam u8 (4|6) ‖ 3 or 6 prefix bytes) …`.
pub fn encode_allow_map(prefixes: &[Prefix]) -> Vec<u8> {
    let mut w = Writer::new(MAX_SNAPSHOT_BYTES);
    let n = prefixes.len().min(MAX_PREFIXES);
    let _ = w.write_seq_len(n, MAX_PREFIXES);
    for p in prefixes.iter().take(n) {
        let _ = match p {
            Prefix::V4(b) => w.write_u8(4).and_then(|()| w.write_raw(b)),
            Prefix::V6(b) => w.write_u8(6).and_then(|()| w.write_raw(b)),
        };
    }
    w.into_vec()
}

/// Decodes an allow-map body.
pub fn decode_allow_map(body: &[u8]) -> Result<HashSet<Prefix>, SnapshotError> {
    let mut r = Reader::new(body);
    let m = |_| SnapshotError::Malformed("allow-map");
    let n = r.read_seq_len(MAX_PREFIXES).map_err(m)?;
    let mut out = HashSet::with_capacity(n.min(body.len()));
    for _ in 0..n {
        let p = match r.read_u8().map_err(m)? {
            4 => Prefix::V4(r.read_array().map_err(m)?),
            6 => Prefix::V6(r.read_array().map_err(m)?),
            _ => return Err(SnapshotError::Malformed("prefix family")),
        };
        out.insert(p);
    }
    r.finish().map_err(m)?;
    Ok(out)
}

/// The relay's trusted keys and current snapshot state.
#[derive(Debug)]
pub struct SnapshotState {
    world: WorldId,
    membership_key: Option<VerifyingKey>,
    allow_key: Option<VerifyingKey>,
    membership_version: Option<u64>,
    allow_version: Option<u64>,
    allow_expires_ms: u64,
    allow: HashSet<Prefix>,
}

/// What an accepted snapshot changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotUpdate {
    /// New gateway membership.
    Membership(Vec<NodeId>),
    /// New allow-map with this many prefixes.
    AllowMap(usize),
}

impl SnapshotState {
    /// No snapshots yet; `membership_key` is the cell manager's, `allow_key` is `auth`'s.
    pub fn new(
        world: WorldId,
        membership_key: Option<VerifyingKey>,
        allow_key: Option<VerifyingKey>,
    ) -> Self {
        Self {
            world,
            membership_key,
            allow_key,
            membership_version: None,
            allow_version: None,
            allow_expires_ms: 0,
            allow: HashSet::new(),
        }
    }

    /// Decodes, verifies and applies one snapshot.
    pub fn apply(&mut self, bytes: &[u8], now_ms: u64) -> Result<SnapshotUpdate, SnapshotError> {
        let snap = SignedSnapshot::decode(bytes)?;
        let (key, have) = match snap.kind {
            SnapshotKind::Membership => (self.membership_key.as_ref(), self.membership_version),
            SnapshotKind::AllowMap => (self.allow_key.as_ref(), self.allow_version),
        };
        let key = key.ok_or(SnapshotError::NoKey)?;
        snap.verify(key, self.world, now_ms)?;
        if let Some(have) = have
            && snap.version <= have
        {
            return Err(SnapshotError::Stale {
                got: snap.version,
                have,
            });
        }
        match snap.kind {
            SnapshotKind::Membership => {
                let members = decode_membership(&snap.body)?;
                self.membership_version = Some(snap.version);
                Ok(SnapshotUpdate::Membership(members))
            }
            SnapshotKind::AllowMap => {
                let set = decode_allow_map(&snap.body)?;
                let n = set.len();
                self.allow = set;
                self.allow_version = Some(snap.version);
                self.allow_expires_ms = snap.expires_ms;
                Ok(SnapshotUpdate::AllowMap(n))
            }
        }
    }

    /// True if `ip`'s prefix is in an unexpired allow-map.
    pub fn allowed(&self, ip: IpAddr, now_ms: u64) -> bool {
        now_ms < self.allow_expires_ms && self.allow.contains(&Prefix::of(ip))
    }

    /// Prefixes in the current allow-map.
    pub fn allow_len(&self) -> usize {
        self.allow.len()
    }
}

/// T10 deny list: post-validation failures only, keyed by `(IP, port)` (never a bare IP, so a CGNAT neighbour's
/// kick blocks nobody else), blocking only **new requests**, never live flows or ticketed REBINDs. 60 s entries.
#[derive(Debug)]
pub struct DenyList {
    entries: HashMap<SocketAddr, Instant>,
    capacity: usize,
}

impl DenyList {
    /// An empty list holding at most `capacity` entries.
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
        }
    }

    /// Denies new requests from `addr` for `ttl`. Returns false when full (entries are never evicted early).
    pub fn deny(&mut self, addr: SocketAddr, ttl: Duration, now: Instant) -> bool {
        if !self.entries.contains_key(&addr) && self.entries.len() >= self.capacity {
            self.sweep(now);
            if self.entries.len() >= self.capacity {
                return false;
            }
        }
        let until = now.checked_add(ttl).unwrap_or(now);
        self.entries.insert(addr, until);
        true
    }

    /// True while `addr` is denied.
    pub fn is_denied(&self, addr: &SocketAddr, now: Instant) -> bool {
        self.entries.get(addr).is_some_and(|until| now < *until)
    }

    /// Drops expired entries.
    pub fn sweep(&mut self, now: Instant) {
        self.entries.retain(|_, until| now < *until);
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const W: WorldId = WorldId::new(99);

    fn keys() -> (SigningKey, SigningKey) {
        (
            SigningKey::from_bytes(&[1u8; 32]),
            SigningKey::from_bytes(&[2u8; 32]),
        )
    }

    #[test]
    fn membership_and_allow_map_lifecycle() {
        let (cm, auth) = keys();
        let mut st = SnapshotState::new(W, Some(cm.verifying_key()), Some(auth.verifying_key()));
        let body = encode_membership(&[NodeId::new(3), NodeId::new(1), NodeId::new(3)]);
        let s1 =
            SignedSnapshot::sign(&cm, SnapshotKind::Membership, W, 1, 0, 10_000, &body).unwrap();
        assert_eq!(
            st.apply(&s1, 5_000),
            Ok(SnapshotUpdate::Membership(vec![
                NodeId::new(1),
                NodeId::new(3)
            ]))
        );
        // Replayed (stale) snapshot refused.
        assert_eq!(
            st.apply(&s1, 5_000),
            Err(SnapshotError::Stale { got: 1, have: 1 })
        );
        // Membership signed by auth's key refused.
        let forged =
            SignedSnapshot::sign(&auth, SnapshotKind::Membership, W, 2, 0, 10_000, &body).unwrap();
        assert_eq!(st.apply(&forged, 5_000), Err(SnapshotError::BadSignature));
        // Expired.
        let s2 =
            SignedSnapshot::sign(&cm, SnapshotKind::Membership, W, 2, 0, 4_000, &body).unwrap();
        assert_eq!(st.apply(&s2, 5_000), Err(SnapshotError::Expired));
        // Another world.
        let s3 = SignedSnapshot::sign(
            &cm,
            SnapshotKind::Membership,
            WorldId::new(1),
            3,
            0,
            10_000,
            &body,
        )
        .unwrap();
        assert_eq!(st.apply(&s3, 5_000), Err(SnapshotError::WrongWorld));
        // Allow-map.
        let prefixes = [
            Prefix::of("203.0.113.7".parse().unwrap()),
            Prefix::of("2001:db8:1234::1".parse().unwrap()),
        ];
        let a = SignedSnapshot::sign(
            &auth,
            SnapshotKind::AllowMap,
            W,
            1,
            0,
            60_000,
            &encode_allow_map(&prefixes),
        )
        .unwrap();
        assert_eq!(st.apply(&a, 5_000), Ok(SnapshotUpdate::AllowMap(2)));
        assert!(st.allowed("203.0.113.200".parse().unwrap(), 5_000));
        assert!(st.allowed("::ffff:203.0.113.9".parse().unwrap(), 5_000));
        assert!(st.allowed("2001:db8:1234:ffff::9".parse().unwrap(), 5_000));
        assert!(!st.allowed("203.0.114.1".parse().unwrap(), 5_000));
        assert!(
            !st.allowed("203.0.113.7".parse().unwrap(), 60_000),
            "expired allow-map admits nobody"
        );
        // Tampering with any byte breaks the signature or the decoding.
        for i in 0..a.len() {
            let mut bad = a.clone();
            bad[i] ^= 0x01;
            let mut st2 =
                SnapshotState::new(W, Some(cm.verifying_key()), Some(auth.verifying_key()));
            assert!(st2.apply(&bad, 5_000).is_err(), "byte {i}");
        }
    }

    #[test]
    fn deny_list_by_addr_and_port() {
        let t = Instant::now();
        let mut d = DenyList::new(2);
        let a: SocketAddr = "198.51.100.1:5000".parse().unwrap();
        let b: SocketAddr = "198.51.100.1:5001".parse().unwrap();
        assert!(d.deny(a, Duration::from_secs(60), t));
        assert!(d.is_denied(&a, t));
        assert!(
            !d.is_denied(&b, t),
            "same IP, other port: not denied (CGNAT)"
        );
        assert!(d.deny(b, Duration::from_secs(1), t));
        assert!(!d.deny("198.51.100.2:1".parse().unwrap(), Duration::from_secs(1), t));
        assert!(!d.is_denied(&a, t + Duration::from_secs(60)));
    }

    proptest! {
        #[test]
        fn decoders_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = SignedSnapshot::decode(&bytes);
            let _ = decode_membership(&bytes);
            let _ = decode_allow_map(&bytes);
        }
    }
}
