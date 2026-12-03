// SPDX-License-Identifier: MIT OR Apache-2.0
//! Key separation and rotation for `auth` (contracts rev 3 §5.7 T3, T5-T7 and the key table; ADR-0002 §D3 key
//! table).
//!
//! ## The key-separation table
//!
//! Every secret `auth` holds has exactly one purpose. Keys of different purposes are generated independently from
//! the OS CSPRNG, except `k_gw` and `k_sel`, which the contract derives from `k_epoch` with HKDF-SHA-256 under
//! distinct labels. Purposes are **types** ([`Key<P>`]), so a key of one purpose cannot be passed where another is
//! expected:
//!
//! ```compile_fail,E0308
//! use vn_auth::keys::{Key, RouteTicket};
//! use vn_auth::netcode::seal_private_token;
//! let k: Key<RouteTicket> = Key::generate(vn_auth::keys::KeyGeneration(1)).unwrap();
//! let mut buf = [0u8; 1024];
//! // error: expected `&Key<ConnectToken>`, found `&Key<RouteTicket>`
//! seal_private_token(&mut buf, &k, &[0u8; 24], 1, 2);
//! ```
//!
//! | Purpose | Holders | Rotation | Storage |
//! |---|---|---|---|
//! | [`ConnectToken`] | `auth` + one gateway group | 24 h, overlap, destroyed | per boot, memory only |
//! | [`ResumeTicket`] | `auth` | 24 h (24 h overlap) and on `front` suspicion | per boot, memory only (sessions are in memory too; TODO(M3): with the session table in the store) |
//! | [`RouteTicket`] | `auth`, gateways, game relays | per `auth` boot, then 24 h | per boot, memory only |
//! | [`RelayEpoch`] (`k_epoch`) | `auth` | per relay epoch | per boot, memory only |
//! | [`GatewayRank`] (`k_gw = HKDF(k_epoch, "gw")`) | relays, gateways | with `k_epoch` | derived |
//! | [`RelaySelect`] (`k_sel = HKDF(k_epoch, "sel")`) | `auth` only | with `k_epoch` | derived |
//! | [`PlayerIdKey`] (`k_pid`, ADR-0008 §D3) | `auth` | never (world lifetime) | `secrets/auth/k_pid` |
//!
//! Receipt keys (one per gateway), the attestation root and the session-signed resource list are Ed25519 and M2
//! (TODO(M2): P6 receipt key-set signing under the per-world attestation root, contracts §5.3 P6, §5.7).
//!
//! ## Rotation (T3)
//!
//! netcode tokens carry no key id (ADR-0002 §D3), so gateways trial-open with every key of the accept set. A
//! [`KeyRing`] rotates in three stages so no token is ever sealed under a key a gateway does not yet hold:
//! `prepared` (distributed, accepted, not yet used for sealing) → `current` (sealing) → `previous` (accepted for the
//! overlap, then dropped and zeroized: "destroyed").

use core::fmt;
use core::marker::PhantomData;
use std::time::Duration;

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use vn_types::{PlayerId, UnixMillis};
use zeroize::Zeroizing;

/// Key length (all `auth` symmetric keys are 256-bit).
pub const KEY_BYTES: usize = 32;

/// The OS CSPRNG failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("operating-system random number generator failed")]
pub struct RngError;

/// Fills `buf` from the OS CSPRNG (no user-space state, errors propagate).
pub fn os_random(buf: &mut [u8]) -> Result<(), RngError> {
    use rand::TryRng;
    rand::rngs::SysRng.try_fill_bytes(buf).map_err(|_| RngError)
}

/// The purpose of a key (row of the key-separation table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeyPurpose {
    /// Seals netcode private connect tokens.
    ConnectToken,
    /// Seals resume tickets (T5, [`crate::resume`]).
    ResumeTicket,
    /// Seals route tickets (REBIND steering).
    RouteTicket,
    /// `k_epoch`, the relay-epoch root.
    RelayEpoch,
    /// `k_gw`, the gateway-rank HMAC key held by relays.
    GatewayRank,
    /// `k_sel`, the relay-subset HMAC key (auth only).
    RelaySelect,
    /// `k_pid`, the PlayerId derivation key.
    PlayerId,
}

/// One row of the key-separation table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySpec {
    /// Purpose.
    pub purpose: KeyPurpose,
    /// Short label (logs, file names).
    pub label: &'static str,
    /// Holders (roles).
    pub holders: &'static [&'static str],
    /// Rotation period (`None`: never rotated).
    pub rotation: Option<Duration>,
    /// True if persisted in `secrets/auth/`.
    pub persisted: bool,
}

const DAY: Duration = Duration::from_secs(24 * 3600);

/// The key-separation table as data (contracts §5.7).
pub const KEY_TABLE: [KeySpec; 7] = [
    KeySpec {
        purpose: KeyPurpose::ConnectToken,
        label: "connect-token",
        holders: &["auth", "gateway"],
        rotation: Some(DAY),
        persisted: false,
    },
    KeySpec {
        purpose: KeyPurpose::ResumeTicket,
        label: "resume-ticket",
        holders: &["auth"],
        rotation: Some(DAY),
        // Per boot: a restarted `auth` has no session table to resume against (TODO(M3): persist both together).
        persisted: false,
    },
    KeySpec {
        purpose: KeyPurpose::RouteTicket,
        label: "route-ticket",
        holders: &["auth", "gateway", "relay"],
        rotation: Some(DAY),
        persisted: false,
    },
    KeySpec {
        purpose: KeyPurpose::RelayEpoch,
        label: "k_epoch",
        holders: &["auth"],
        rotation: None,
        persisted: false,
    },
    KeySpec {
        purpose: KeyPurpose::GatewayRank,
        label: "k_gw",
        holders: &["relay", "gateway"],
        rotation: None,
        persisted: false,
    },
    KeySpec {
        purpose: KeyPurpose::RelaySelect,
        label: "k_sel",
        holders: &["auth"],
        rotation: None,
        persisted: false,
    },
    KeySpec {
        purpose: KeyPurpose::PlayerId,
        label: "k_pid",
        holders: &["auth"],
        rotation: None,
        persisted: true,
    },
];

/// Looks up a purpose's row.
pub fn spec(purpose: KeyPurpose) -> &'static KeySpec {
    match purpose {
        KeyPurpose::ConnectToken => &KEY_TABLE[0],
        KeyPurpose::ResumeTicket => &KEY_TABLE[1],
        KeyPurpose::RouteTicket => &KEY_TABLE[2],
        KeyPurpose::RelayEpoch => &KEY_TABLE[3],
        KeyPurpose::GatewayRank => &KEY_TABLE[4],
        KeyPurpose::RelaySelect => &KEY_TABLE[5],
        KeyPurpose::PlayerId => &KEY_TABLE[6],
    }
}

mod sealed {
    pub trait Sealed {}
}

/// A key purpose as a type.
pub trait Purpose: sealed::Sealed + Send + Sync + 'static {
    /// The table row.
    const PURPOSE: KeyPurpose;
}

macro_rules! purpose {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name {}
        impl sealed::Sealed for $name {}
        impl Purpose for $name {
            const PURPOSE: KeyPurpose = KeyPurpose::$name;
        }
    };
}

purpose!(
    /// Marker: connect-token key.
    ConnectToken
);
purpose!(
    /// Marker: resume-ticket key (T5).
    ResumeTicket
);
purpose!(
    /// Marker: route-ticket key.
    RouteTicket
);
purpose!(
    /// Marker: `k_epoch`.
    RelayEpoch
);
purpose!(
    /// Marker: `k_gw`.
    GatewayRank
);
purpose!(
    /// Marker: `k_sel`.
    RelaySelect
);

/// Marker: `k_pid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlayerIdKey {}
impl sealed::Sealed for PlayerIdKey {}
impl Purpose for PlayerIdKey {
    const PURPOSE: KeyPurpose = KeyPurpose::PlayerId;
}

/// Monotonic generation number of a rotating key (logs and gateway key-set sync; never on the wire in tokens).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyGeneration(pub u64);

/// A 256-bit key of purpose `P`. Zeroized on drop; `Debug` never shows the bytes; not `Clone` (copies are explicit).
pub struct Key<P: Purpose> {
    bytes: Zeroizing<[u8; KEY_BYTES]>,
    generation: KeyGeneration,
    _purpose: PhantomData<P>,
}

impl<P: Purpose> fmt::Debug for Key<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key<{:?}>(gen {})", P::PURPOSE, self.generation.0)
    }
}

impl<P: Purpose> Key<P> {
    /// A fresh key from the OS CSPRNG.
    pub fn generate(generation: KeyGeneration) -> Result<Self, RngError> {
        let mut bytes = Zeroizing::new([0u8; KEY_BYTES]);
        os_random(&mut bytes[..])?;
        Ok(Self {
            bytes,
            generation,
            _purpose: PhantomData,
        })
    }

    /// Wraps existing key material (loaded from `secrets/auth/`, or received over an authenticated bus link).
    pub fn from_bytes(bytes: [u8; KEY_BYTES], generation: KeyGeneration) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
            generation,
            _purpose: PhantomData,
        }
    }

    /// The generation.
    pub const fn generation(&self) -> KeyGeneration {
        self.generation
    }

    /// The raw bytes. Crate-internal plus explicit export paths only.
    pub(crate) fn expose(&self) -> &[u8; KEY_BYTES] {
        &self.bytes
    }

    /// An explicit copy for distribution to the purpose's other holders (gateways for [`ConnectToken`], relays for
    /// [`GatewayRank`]); the copy is zeroized on drop too.
    pub fn export(&self) -> Zeroizing<[u8; KEY_BYTES]> {
        Zeroizing::new(*self.bytes)
    }

    fn duplicate(&self) -> Self {
        Self::from_bytes(*self.bytes, self.generation)
    }
}

/// `k_epoch` with its derived `k_gw` and `k_sel` (T6, T7).
#[derive(Debug)]
pub struct RelayEpochKeys {
    epoch: u32,
    k_epoch: Key<RelayEpoch>,
}

fn hkdf_label<P: Purpose>(ikm: &[u8; KEY_BYTES], info: &[u8], generation: KeyGeneration) -> Key<P> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut okm = Zeroizing::new([0u8; KEY_BYTES]);
    // 32 bytes is far below HKDF-SHA-256's 255 × 32 limit, so expand cannot fail; fall back to zeros never used.
    if hk.expand(info, &mut okm[..]).is_err() {
        tracing::error!("HKDF expand failed for a 32-byte output");
    }
    Key::from_bytes(*okm, generation)
}

impl RelayEpochKeys {
    /// A fresh relay epoch.
    pub fn generate(epoch: u32) -> Result<Self, RngError> {
        Ok(Self {
            epoch,
            k_epoch: Key::generate(KeyGeneration(u64::from(epoch)))?,
        })
    }
    /// The epoch number.
    pub const fn epoch(&self) -> u32 {
        self.epoch
    }
    /// `k_gw = HKDF-SHA-256(k_epoch, info = "gw")` (T7): the only key relays get.
    pub fn k_gw(&self) -> Key<GatewayRank> {
        hkdf_label(self.k_epoch.expose(), b"gw", self.k_epoch.generation())
    }
    /// `k_sel = HKDF-SHA-256(k_epoch, info = "sel")` (T6, T7): stays in `auth`.
    pub fn k_sel(&self) -> Key<RelaySelect> {
        hkdf_label(self.k_epoch.expose(), b"sel", self.k_epoch.generation())
    }
}

fn hmac_sha256(key: &[u8; KEY_BYTES], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC accepts keys of any length, so construction cannot fail for 32 bytes.
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(key) else {
        return [0; 32];
    };
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// Gateway rank digest for token address selection (T7): `HMAC-SHA-256(k_gw, nonce ‖ gateway_id LE)`. The request
/// on token address *j* goes to the gateway of rank *j* mod *n*, where rank 0 is the **smallest** digest
/// (ascending, `[INVENTED]` order). The one definition is `vn_net::select` (ADR-0002 §D2.3), which relays use; this
/// delegates to it so `auth` and relays cannot disagree.
pub fn gateway_rank_score(k_gw: &Key<GatewayRank>, nonce: &[u8; 24], gateway_id: u32) -> [u8; 32] {
    vn_net::select::gateway_rank_digest(
        &vn_net::crypto::Key::from_bytes(*k_gw.expose()),
        nonce,
        gateway_id,
    )
}

/// The gateway that token address `slot` reaches among `live` gateways (T7), by `vn_net::select`'s ranking.
pub fn gateway_for_slot(
    k_gw: &Key<GatewayRank>,
    nonce: &[u8; 24],
    slot: u8,
    live: impl IntoIterator<Item = u32>,
) -> Option<u32> {
    vn_net::select::select_gateway(
        &vn_net::crypto::Key::from_bytes(*k_gw.expose()),
        nonce,
        slot,
        live,
    )
}

/// The account's relay subset (T6): the top `n` of `pool` by `HMAC(k_sel, PlayerId ‖ relay_id)`, stable within an
/// epoch. Duplicates in `pool` are ignored. TODO(M3): probation pools, attack-time replacement groups (ADR-0002
/// §D2.4).
pub fn relay_subset(
    k_sel: &Key<RelaySelect>,
    player: PlayerId,
    pool: &[u32],
    n: usize,
) -> Vec<u32> {
    let mut scored: Vec<([u8; 32], u32)> = pool
        .iter()
        .map(|&relay| {
            (
                hmac_sha256(
                    k_sel.expose(),
                    &[&player.get().to_le_bytes(), &relay.to_le_bytes()],
                ),
                relay,
            )
        })
        .collect();
    scored.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.dedup_by_key(|s| s.1);
    let mut out: Vec<u32> = Vec::with_capacity(n.min(scored.len()));
    for (_, relay) in scored {
        if out.len() >= n {
            break;
        }
        if !out.contains(&relay) {
            out.push(relay);
        }
    }
    out
}

/// Rotation timing for a [`KeyRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationPolicy {
    /// How long a key seals (T3: 24 h).
    pub period: Duration,
    /// How long before activation the next key is prepared and distributed `[INVENTED]` 60 s.
    pub lead: Duration,
    /// How long the previous key keeps opening after rotation; must cover the longest-lived sealed object (connect
    /// tokens: 30 s) plus distribution lag `[INVENTED]` 5 min.
    pub overlap: Duration,
}

impl RotationPolicy {
    /// Connect-token keys: daily, 60 s lead, 5 min overlap.
    pub const CONNECT_TOKEN: RotationPolicy = RotationPolicy {
        period: DAY,
        lead: Duration::from_secs(60),
        overlap: Duration::from_secs(300),
    };
}

/// What a rotation step did; the integrator publishes a new gateway key set on every event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationEvent {
    /// A next key was generated and must be distributed (accepted, not yet sealing).
    Prepared(KeyGeneration),
    /// The prepared key now seals; the old one is accepted for the overlap.
    Activated(KeyGeneration),
    /// The previous key was dropped and zeroized.
    Destroyed(KeyGeneration),
}

/// A rotating key of purpose `P` (T3).
#[derive(Debug)]
pub struct KeyRing<P: Purpose> {
    policy: RotationPolicy,
    current: Key<P>,
    current_since: UnixMillis,
    prepared: Option<Key<P>>,
    previous: Option<(Key<P>, UnixMillis)>,
}

/// One key of a [`RingState`]: its generation, its bytes (zeroized on drop; `Debug` never shows them) and a time
/// (the current key: active since; the previous key: accepted until; the prepared key: unused, 0).
pub struct RingKey {
    /// Generation.
    pub generation: KeyGeneration,
    /// The key.
    pub key: Zeroizing<[u8; KEY_BYTES]>,
    /// See the type docs.
    pub at: UnixMillis,
}

impl fmt::Debug for RingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RingKey(gen {}, at {})",
            self.generation.0,
            self.at.get()
        )
    }
}

/// A [`KeyRing`]'s complete state, so its holder carries the ring across its own restart within one world boot
/// (W6code-7, W6code-9: a restarted `auth` keeps sealing with the key its gateways accept, opens what it sealed
/// before, and rotation continues on schedule instead of restarting at the boot key). The holder stores it like any
/// persisted key (`secrets/auth/`, 0600) and drops it with the boot.
#[derive(Debug)]
pub struct RingState {
    /// The sealing key, `at` = active since.
    pub current: RingKey,
    /// The distributed, not yet sealing key.
    pub prepared: Option<RingKey>,
    /// The overlapping previous key, `at` = accepted until.
    pub previous: Option<RingKey>,
}

impl<P: Purpose> KeyRing<P> {
    /// The ring's state (key copies are zeroized on drop).
    pub fn export_state(&self) -> RingState {
        RingState {
            current: RingKey {
                generation: self.current.generation(),
                key: self.current.export(),
                at: self.current_since,
            },
            prepared: self.prepared.as_ref().map(|k| RingKey {
                generation: k.generation(),
                key: k.export(),
                at: UnixMillis::new(0),
            }),
            previous: self.previous.as_ref().map(|(k, until)| RingKey {
                generation: k.generation(),
                key: k.export(),
                at: *until,
            }),
        }
    }

    /// The ring [`KeyRing::export_state`] described, under `policy`. Rotation continues from the restored times
    /// ([`KeyRing::rotate_if_due`] catches up on anything that fell due meanwhile).
    pub fn from_state(policy: RotationPolicy, s: &RingState) -> Self {
        Self {
            policy,
            current: Key::from_bytes(*s.current.key, s.current.generation),
            current_since: s.current.at,
            prepared: s
                .prepared
                .as_ref()
                .map(|k| Key::from_bytes(*k.key, k.generation)),
            previous: s
                .previous
                .as_ref()
                .map(|k| (Key::from_bytes(*k.key, k.generation), k.at)),
        }
    }

    /// The generations of the ring now (current, prepared, previous): changes on every rotation step, so a holder
    /// that persists the ring knows when to write it again.
    pub fn generations(&self) -> (KeyGeneration, Option<KeyGeneration>, Option<KeyGeneration>) {
        (
            self.current.generation(),
            self.prepared.as_ref().map(Key::generation),
            self.previous.as_ref().map(|(k, _)| k.generation()),
        )
    }
}

impl<P: Purpose> KeyRing<P> {
    /// A ring with a fresh generation-1 key, active from `now`.
    pub fn new(policy: RotationPolicy, now: UnixMillis) -> Result<Self, RngError> {
        Ok(Self {
            policy,
            current: Key::generate(KeyGeneration(1))?,
            current_since: now,
            prepared: None,
            previous: None,
        })
    }

    /// A ring whose current key is `key` (a key restored for this world boot, e.g. after an `auth` child restart),
    /// active from `now`; rotation continues from there.
    pub fn with_current(policy: RotationPolicy, key: Key<P>, now: UnixMillis) -> Self {
        Self {
            policy,
            current: key,
            current_since: now,
            prepared: None,
            previous: None,
        }
    }

    /// The key that seals now.
    pub fn current(&self) -> &Key<P> {
        &self.current
    }

    /// Every key that opens now: current, prepared (already distributed) and previous within the overlap.
    pub fn accepting(&self) -> impl Iterator<Item = &Key<P>> {
        core::iter::once(&self.current)
            .chain(self.prepared.iter())
            .chain(self.previous.iter().map(|(k, _)| k))
    }

    /// The accept set as exported copies, for the gateway group.
    pub fn export_accept_set(&self) -> Vec<(KeyGeneration, Zeroizing<[u8; KEY_BYTES]>)> {
        self.accepting()
            .map(|k| (k.generation(), k.export()))
            .collect()
    }

    /// Advances rotation to `now`; returns what happened (possibly several steps after a long pause).
    pub fn rotate_if_due(&mut self, now: UnixMillis) -> Result<Vec<RotationEvent>, RngError> {
        let mut events = Vec::new();
        if let Some((old, until)) = &self.previous
            && now >= *until
        {
            events.push(RotationEvent::Destroyed(old.generation()));
            self.previous = None; // Key's Zeroizing drop wipes the bytes.
        }
        let activate_at = self.current_since.saturating_add(self.policy.period);
        let prepare_at = UnixMillis::new(
            activate_at
                .get()
                .saturating_sub(u64::try_from(self.policy.lead.as_millis()).unwrap_or(u64::MAX)),
        );
        if self.prepared.is_none() && now >= prepare_at {
            let gen_ = KeyGeneration(self.current.generation().0.saturating_add(1));
            self.prepared = Some(Key::generate(gen_)?);
            events.push(RotationEvent::Prepared(gen_));
        }
        if now >= activate_at
            && let Some(next) = self.prepared.take()
        {
            let old = core::mem::replace(&mut self.current, next);
            if let Some((dropped, _)) = self.previous.take() {
                events.push(RotationEvent::Destroyed(dropped.generation()));
            }
            self.previous = Some((old, now.saturating_add(self.policy.overlap)));
            self.current_since = now;
            events.push(RotationEvent::Activated(self.current.generation()));
        }
        Ok(events)
    }

    /// Emergency rotation (runbook "key compromise"): the current and previous keys stop opening immediately; a
    /// fresh key seals from now. Outstanding tokens are void.
    pub fn rotate_now_and_revoke(&mut self, now: UnixMillis) -> Result<KeyGeneration, RngError> {
        let next_gen = self
            .accepting()
            .map(|k| k.generation().0)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        self.current = Key::generate(KeyGeneration(next_gen))?;
        self.current_since = now;
        self.prepared = None;
        self.previous = None;
        Ok(KeyGeneration(next_gen))
    }
}

impl<P: Purpose> Key<P> {
    /// An explicit duplicate with the same generation (used by `auth` itself, e.g. to hand an opener to the
    /// in-process gateway in the dev profile).
    pub fn duplicate_for_holder(&self) -> Self {
        self.duplicate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: UnixMillis = UnixMillis::new(1_764_400_000_000);

    #[test]
    fn table_is_consistent() {
        for (i, row) in KEY_TABLE.iter().enumerate() {
            assert_eq!(spec(row.purpose), row);
            for other in KEY_TABLE.iter().skip(i + 1) {
                assert_ne!(row.purpose, other.purpose);
                assert_ne!(row.label, other.label);
            }
        }
        assert_eq!(
            spec(KeyPurpose::RelaySelect).holders,
            &["auth"],
            "k_sel stays in auth (T7)"
        );
        assert!(
            !spec(KeyPurpose::GatewayRank).holders.contains(&"auth"),
            "auth derives k_gw but relays hold it"
        );
        assert!(spec(KeyPurpose::PlayerId).persisted);
        assert!(
            !spec(KeyPurpose::ConnectToken).persisted,
            "token keys per boot (§5.7)"
        );
    }

    #[test]
    fn independent_generation() {
        let a = Key::<ConnectToken>::generate(KeyGeneration(1)).unwrap();
        let b = Key::<RouteTicket>::generate(KeyGeneration(1)).unwrap();
        assert_ne!(a.expose(), b.expose());
        assert!(!format!("{a:?}").contains(&format!("{:?}", &a.expose()[..4])));
    }

    #[test]
    fn hkdf_derivation_separates_gw_and_sel() {
        let e = RelayEpochKeys::generate(3).unwrap();
        let gw = e.k_gw();
        let sel = e.k_sel();
        assert_ne!(gw.expose(), sel.expose());
        assert_ne!(gw.expose(), e.k_epoch.expose());
        // Deterministic per epoch key.
        assert_eq!(e.k_gw().expose(), gw.expose());
        // Known-answer: HKDF-SHA-256 with an all-zero IKM, no salt, info "gw" (RFC 5869 construction).
        let z = RelayEpochKeys {
            epoch: 0,
            k_epoch: Key::from_bytes([0; 32], KeyGeneration(0)),
        };
        let hk = Hkdf::<Sha256>::new(None, &[0u8; 32]);
        let mut okm = [0u8; 32];
        hk.expand(b"gw", &mut okm).unwrap();
        assert_eq!(z.k_gw().expose(), &okm);
    }

    #[test]
    fn relay_subset_is_stable_and_bounded() {
        let e = RelayEpochKeys::generate(1).unwrap();
        let sel = e.k_sel();
        let pool: Vec<u32> = (1..=8).collect();
        let p = PlayerId::new(42).unwrap();
        let a = relay_subset(&sel, p, &pool, 3);
        assert_eq!(a.len(), 3);
        assert_eq!(relay_subset(&sel, p, &pool, 3), a);
        // Adding a relay moves the account only if the new relay ranks in its top three.
        let mut bigger = pool.clone();
        bigger.push(9);
        let b = relay_subset(&sel, p, &bigger, 3);
        if !b.contains(&9) {
            assert_eq!(a, b);
        }
        assert_eq!(relay_subset(&sel, p, &[5, 5, 5], 3), vec![5]);
        assert!(relay_subset(&sel, p, &[], 3).is_empty());
    }

    #[test]
    fn gateway_rank_depends_on_key() {
        let a = RelayEpochKeys::generate(1).unwrap().k_gw();
        let b = RelayEpochKeys::generate(2).unwrap().k_gw();
        let n = [7u8; 24];
        assert_ne!(gateway_rank_score(&a, &n, 1), gateway_rank_score(&b, &n, 1));
        assert_ne!(gateway_rank_score(&a, &n, 1), gateway_rank_score(&a, &n, 2));
    }

    #[test]
    fn slot_zero_is_the_smallest_digest() {
        let k = RelayEpochKeys::generate(1).unwrap().k_gw();
        let n = [9u8; 24];
        let live = [10u32, 20, 30, 40];
        let mut by_digest: Vec<([u8; 32], u32)> = live
            .iter()
            .map(|g| (gateway_rank_score(&k, &n, *g), *g))
            .collect();
        by_digest.sort_unstable();
        for (slot, (_, g)) in by_digest.iter().enumerate() {
            assert_eq!(
                gateway_for_slot(&k, &n, u8::try_from(slot).unwrap(), live),
                Some(*g),
                "rank {slot} is the {slot}-th smallest digest (ascending)"
            );
        }
        assert_eq!(gateway_for_slot(&k, &n, 0, []), None);
    }

    #[test]
    fn staged_rotation() {
        let p = RotationPolicy {
            period: Duration::from_secs(100),
            lead: Duration::from_secs(10),
            overlap: Duration::from_secs(30),
        };
        let mut r = KeyRing::<ConnectToken>::new(p, T0).unwrap();
        let g1 = r.current().generation();
        assert!(
            r.rotate_if_due(T0.saturating_add(Duration::from_secs(89)))
                .unwrap()
                .is_empty()
        );
        let ev = r
            .rotate_if_due(T0.saturating_add(Duration::from_secs(90)))
            .unwrap();
        assert_eq!(ev, vec![RotationEvent::Prepared(KeyGeneration(2))]);
        assert_eq!(
            r.current().generation(),
            g1,
            "prepared keys do not seal yet"
        );
        assert_eq!(r.accepting().count(), 2);
        let ev = r
            .rotate_if_due(T0.saturating_add(Duration::from_secs(100)))
            .unwrap();
        assert_eq!(ev, vec![RotationEvent::Activated(KeyGeneration(2))]);
        assert_eq!(
            r.accepting().count(),
            2,
            "previous accepted during the overlap"
        );
        let ev = r
            .rotate_if_due(T0.saturating_add(Duration::from_secs(130)))
            .unwrap();
        assert_eq!(ev, vec![RotationEvent::Destroyed(g1)]);
        assert_eq!(r.accepting().count(), 1);
        assert_eq!(r.export_accept_set().len(), 1);
    }

    #[test]
    fn emergency_rotation_revokes_everything() {
        let mut r = KeyRing::<ConnectToken>::new(RotationPolicy::CONNECT_TOKEN, T0).unwrap();
        let old = r.current().export();
        let g = r.rotate_now_and_revoke(T0).unwrap();
        assert_eq!(r.accepting().count(), 1);
        assert_eq!(r.current().generation(), g);
        assert_ne!(&*r.current().export(), &*old);
    }
}
