// SPDX-License-Identifier: MIT OR Apache-2.0
//! Proof-of-possession resume (contracts rev 3 §5.7 T5; ADR-0002 §D3 "Resume"; threat model F-2 adopted, T-34,
//! TMR-6).
//!
//! - `/join` registers a per-session Ed25519 **resume public key** `rk`, covered by the identity proof (J1), and
//!   returns a **resume ticket** `{ticket_id 128-bit, session_id, rk, expiry ≤24 h}` sealed under the resume-ticket
//!   key. The private half of `rk` never leaves the client.
//! - `/resume` fetches a fresh single-use `auth` nonce ([`crate::nonce::NoncePurpose::Resume`]), then sends
//!   `{ticket, rk', Sig_rk(resume_message(ticket_id, WorldId, nonce, rk'))}`. `auth` opens the ticket, checks its
//!   expiry, that it is the session's *current* ticket (single use) for the session's current key, that the
//!   session is ACTIVE or LINGER, verifies the signature strictly, then binds `rk'`, issues a fresh connect token
//!   and a new ticket.
//! - **What a compromised `front` gets (TMR-6):** it sees tickets, nonces, signatures and public keys only. It
//!   cannot sign for `rk` (no private key), cannot swap `rk'` (the signature covers it), cannot replay (the nonce
//!   and the ticket are single use), and after cleanup it resumes no session. It can still hijack the one
//!   connection whose fresh connect token passes through it, as the residual says.
//! - **Ticket-key rotation:** the resume-ticket key rotates daily with a 24 h overlap (tickets live ≤24 h), and the
//!   runbook's "`front` is suspect" step calls [`ResumeTicketKeys::revoke_all`]: every outstanding ticket is void at
//!   once and clients `/join` again.
//!
//! Ticket wire layout `[INVENTED]` (121 bytes): `version u8 = 1 ‖ key generation u64 LE ‖ XChaCha20 nonce (24) ‖
//! ciphertext(ticket_id 16 ‖ session u64 LE ‖ rk 32 ‖ issued u64 LE ms ‖ expires u64 LE ms) ‖ Poly1305 tag (16)`,
//! with associated data `"vinetwork/v1/resume-ticket" ‖ version ‖ generation ‖ WorldId u64 LE`. The generation is in
//! the clear so `auth` opens with exactly one key (no trial decryption).
//!
//! TODO(M3): persist the ticket key with the session table once sessions live in the store (a restarted `auth`
//! has no sessions to resume today, so a per-boot key loses nothing).

use std::time::Duration;

use vn_types::{SessionId, UnixMillis, WorldId};

use crate::keys::{
    KeyGeneration, KeyRing, ResumeTicket, RngError, RotationEvent, RotationPolicy, os_random,
};
use crate::nonce::AuthNonce;

/// Longest ticket lifetime (ADR-0002 §D3: expiry ≤24 h).
pub const MAX_TICKET_LIFETIME: Duration = Duration::from_secs(24 * 3600);
/// Ticket id length (128-bit).
pub const TICKET_ID_BYTES: usize = 16;
/// Ticket format version.
pub const TICKET_VERSION: u8 = 1;
const PLAIN_BYTES: usize = TICKET_ID_BYTES + 8 + 32 + 8 + 8;
const HEADER_BYTES: usize = 1 + 8 + 24;
/// Sealed ticket length.
pub const TICKET_BYTES: usize = HEADER_BYTES + PLAIN_BYTES + 16;
/// Associated-data domain of tickets `[INVENTED]`.
pub const TICKET_AD_DOMAIN: &[u8; 26] = b"vinetwork/v1/resume-ticket";
/// Domain tag of the resume proof-of-possession message `[INVENTED]`.
pub const RESUME_DOMAIN: &[u8; 20] = b"vinetwork/v1/resume\0";
/// Length of [`resume_message`].
pub const RESUME_MESSAGE_LEN: usize = 20 + TICKET_ID_BYTES + 8 + 32 + 32;

/// Resume-ticket key rotation: daily, 24 h overlap so every ticket sealed before a rotation stays valid until its
/// own expiry (contracts §5.7 key table: "daily and on `front` suspicion").
pub const RESUME_KEY_POLICY: RotationPolicy = RotationPolicy {
    period: Duration::from_secs(24 * 3600),
    lead: Duration::from_secs(60),
    overlap: MAX_TICKET_LIFETIME,
};

/// The proof-of-possession message (T5: "`/resume` signs (ticket_id ‖ WorldId ‖ a single-use `auth` nonce ‖ the
/// next key)"): [`RESUME_DOMAIN`] ‖ ticket_id ‖ WorldId u64 LE ‖ nonce ‖ next key.
pub fn resume_message(
    ticket_id: &[u8; TICKET_ID_BYTES],
    world: WorldId,
    nonce: &AuthNonce,
    next_key: &[u8; 32],
) -> [u8; RESUME_MESSAGE_LEN] {
    let mut m = [0u8; RESUME_MESSAGE_LEN];
    let (d, rest) = m.split_at_mut(RESUME_DOMAIN.len());
    d.copy_from_slice(RESUME_DOMAIN);
    let (t, rest) = rest.split_at_mut(TICKET_ID_BYTES);
    t.copy_from_slice(ticket_id);
    let (w, rest) = rest.split_at_mut(8);
    w.copy_from_slice(&world.get().to_le_bytes());
    let (n, k) = rest.split_at_mut(32);
    n.copy_from_slice(&nonce.0);
    k.copy_from_slice(next_key);
    m
}

/// The sealed contents of a ticket.
#[derive(Clone, PartialEq, Eq)]
pub struct TicketContents {
    /// Single-use id.
    pub ticket_id: [u8; TICKET_ID_BYTES],
    /// The session.
    pub session: SessionId,
    /// The resume public key that must sign the next `/resume`.
    pub resume_key: [u8; 32],
    /// Issued (UTC).
    pub issued: UnixMillis,
    /// Expiry (UTC).
    pub expires: UnixMillis,
}

impl core::fmt::Debug for TicketContents {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TicketContents")
            .field("session", &self.session)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

/// Why a ticket does not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TicketError {
    /// Wrong length or version.
    #[error("malformed resume ticket")]
    Malformed,
    /// Sealed under a key generation that is no longer (or never was) accepted: rotated out or revoked.
    #[error("resume ticket key unknown or revoked")]
    UnknownKey,
    /// Authentication failed (forged, tampered, or sealed for another world).
    #[error("resume ticket forged or for another world")]
    Forged,
    /// Expired.
    #[error("resume ticket expired")]
    Expired,
}

/// Sealing a ticket failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SealError {
    /// The OS RNG failed.
    #[error(transparent)]
    Rng(#[from] RngError),
    /// The AEAD refused (never for a 72-byte plaintext).
    #[error("resume ticket sealing failed")]
    Aead,
}

/// The resume-ticket key ring and sealing (`auth` only).
#[derive(Debug)]
pub struct ResumeTicketKeys {
    world: WorldId,
    ring: KeyRing<ResumeTicket>,
    lifetime: Duration,
}

fn ad(world: WorldId, generation: u64) -> [u8; 26 + 1 + 8 + 8] {
    let mut a = [0u8; 26 + 1 + 8 + 8];
    let (d, rest) = a.split_at_mut(26);
    d.copy_from_slice(TICKET_AD_DOMAIN);
    let (v, rest) = rest.split_at_mut(1);
    v.copy_from_slice(&[TICKET_VERSION]);
    let (g, w) = rest.split_at_mut(8);
    g.copy_from_slice(&generation.to_le_bytes());
    w.copy_from_slice(&world.get().to_le_bytes());
    a
}

fn read_u64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    if let Some(src) = b.get(..8) {
        a.copy_from_slice(src);
    }
    u64::from_le_bytes(a)
}

impl ResumeTicketKeys {
    /// A fresh ring for `world` (tickets live `lifetime`, capped at 24 h).
    pub fn new(
        world: WorldId,
        policy: RotationPolicy,
        lifetime: Duration,
        now: UnixMillis,
    ) -> Result<Self, RngError> {
        Ok(Self {
            world,
            ring: KeyRing::new(policy, now)?,
            lifetime: lifetime.min(MAX_TICKET_LIFETIME),
        })
    }

    /// A ring restored from `state` (an `auth` restart within one world boot, W6code-7: tickets issued before the
    /// restart still open).
    pub fn with_ring_state(
        world: WorldId,
        policy: RotationPolicy,
        lifetime: Duration,
        state: &crate::keys::RingState,
    ) -> Self {
        Self {
            world,
            ring: KeyRing::from_state(policy, state),
            lifetime: lifetime.min(MAX_TICKET_LIFETIME),
        }
    }

    /// The ring's state (see [`KeyRing::export_state`]).
    pub fn export_state(&self) -> crate::keys::RingState {
        self.ring.export_state()
    }

    /// The ring's generations (changes on every rotation step).
    pub fn generations(&self) -> (KeyGeneration, Option<KeyGeneration>, Option<KeyGeneration>) {
        self.ring.generations()
    }

    /// Ticket lifetime.
    pub const fn lifetime(&self) -> Duration {
        self.lifetime
    }

    /// The generation that seals now.
    pub fn current_generation(&self) -> KeyGeneration {
        self.ring.current().generation()
    }

    /// Generations that open now.
    pub fn accepted_generations(&self) -> Vec<KeyGeneration> {
        self.ring.accepting().map(|k| k.generation()).collect()
    }

    /// A fresh random ticket id.
    pub fn fresh_ticket_id() -> Result<[u8; TICKET_ID_BYTES], RngError> {
        let mut id = [0u8; TICKET_ID_BYTES];
        os_random(&mut id)?;
        Ok(id)
    }

    /// Seals a ticket for `session` and `resume_key`, valid from `now` for the ring's lifetime.
    pub fn seal(
        &self,
        ticket_id: [u8; TICKET_ID_BYTES],
        session: SessionId,
        resume_key: [u8; 32],
        now: UnixMillis,
    ) -> Result<([u8; TICKET_BYTES], TicketContents), SealError> {
        let contents = TicketContents {
            ticket_id,
            session,
            resume_key,
            issued: now,
            expires: now.saturating_add(self.lifetime),
        };
        let key = self.ring.current();
        let generation = key.generation().0;
        let mut nonce = [0u8; 24];
        os_random(&mut nonce)?;
        let mut out = [0u8; TICKET_BYTES];
        let (header, rest) = out.split_at_mut(HEADER_BYTES);
        let (plain, tag_out) = rest.split_at_mut(PLAIN_BYTES);
        let (v, h) = header.split_at_mut(1);
        v.copy_from_slice(&[TICKET_VERSION]);
        let (g, n) = h.split_at_mut(8);
        g.copy_from_slice(&generation.to_le_bytes());
        n.copy_from_slice(&nonce);
        let (id, p) = plain.split_at_mut(TICKET_ID_BYTES);
        id.copy_from_slice(&contents.ticket_id);
        let (s, p) = p.split_at_mut(8);
        s.copy_from_slice(&session.get().to_le_bytes());
        let (k, p) = p.split_at_mut(32);
        k.copy_from_slice(&resume_key);
        let (i, e) = p.split_at_mut(8);
        i.copy_from_slice(&contents.issued.get().to_le_bytes());
        e.copy_from_slice(&contents.expires.get().to_le_bytes());
        let aead_key = vn_net::crypto::Key::from_bytes(*key.expose());
        let tag = vn_net::crypto::seal_x(&aead_key, &nonce, &ad(self.world, generation), plain)
            .map_err(|_| SealError::Aead)?;
        tag_out.copy_from_slice(&tag);
        Ok((out, contents))
    }

    /// Opens and checks a ticket at `now`.
    pub fn open(&self, bytes: &[u8], now: UnixMillis) -> Result<TicketContents, TicketError> {
        if bytes.len() != TICKET_BYTES || bytes.first() != Some(&TICKET_VERSION) {
            return Err(TicketError::Malformed);
        }
        let generation = read_u64(bytes.get(1..9).ok_or(TicketError::Malformed)?);
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(bytes.get(9..HEADER_BYTES).ok_or(TicketError::Malformed)?);
        let key = self
            .ring
            .accepting()
            .find(|k| k.generation().0 == generation)
            .ok_or(TicketError::UnknownKey)?;
        let mut plain = [0u8; PLAIN_BYTES];
        plain.copy_from_slice(
            bytes
                .get(HEADER_BYTES..HEADER_BYTES.saturating_add(PLAIN_BYTES))
                .ok_or(TicketError::Malformed)?,
        );
        let mut tag = [0u8; 16];
        tag.copy_from_slice(
            bytes
                .get(HEADER_BYTES.saturating_add(PLAIN_BYTES)..)
                .ok_or(TicketError::Malformed)?,
        );
        let aead_key = vn_net::crypto::Key::from_bytes(*key.expose());
        vn_net::crypto::open_x(
            &aead_key,
            &nonce,
            &ad(self.world, generation),
            &mut plain,
            &tag,
        )
        .map_err(|_| TicketError::Forged)?;
        let mut ticket_id = [0u8; TICKET_ID_BYTES];
        ticket_id.copy_from_slice(plain.get(..16).ok_or(TicketError::Malformed)?);
        let session = SessionId::new(read_u64(plain.get(16..24).ok_or(TicketError::Malformed)?))
            .map_err(|_| TicketError::Malformed)?;
        let mut resume_key = [0u8; 32];
        resume_key.copy_from_slice(plain.get(24..56).ok_or(TicketError::Malformed)?);
        let issued = UnixMillis::new(read_u64(plain.get(56..64).ok_or(TicketError::Malformed)?));
        let expires = UnixMillis::new(read_u64(plain.get(64..72).ok_or(TicketError::Malformed)?));
        if now >= expires || expires.saturating_since(issued) > MAX_TICKET_LIFETIME {
            return Err(TicketError::Expired);
        }
        Ok(TicketContents {
            ticket_id,
            session,
            resume_key,
            issued,
            expires,
        })
    }

    /// Daily rotation (overlap keeps outstanding tickets valid until they expire).
    pub fn rotate_if_due(&mut self, now: UnixMillis) -> Result<Vec<RotationEvent>, RngError> {
        self.ring.rotate_if_due(now)
    }

    /// Runbook "`front` is suspect" (TMR-6): every outstanding ticket is void at once; a fresh key seals from now.
    pub fn revoke_all(&mut self, now: UnixMillis) -> Result<KeyGeneration, RngError> {
        self.ring.rotate_now_and_revoke(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: UnixMillis = UnixMillis::new(1_800_000_000_000);
    const W: WorldId = WorldId::new(7);

    fn keys() -> ResumeTicketKeys {
        ResumeTicketKeys::new(W, RESUME_KEY_POLICY, MAX_TICKET_LIFETIME, T0).unwrap()
    }

    #[test]
    fn seal_open_round_trip_and_expiry() {
        let k = keys();
        let s = SessionId::new(99).unwrap();
        let (t, c) = k.seal([1; 16], s, [2; 32], T0).unwrap();
        assert_eq!(t.len(), TICKET_BYTES);
        assert_eq!(TICKET_BYTES, 121);
        let o = k.open(&t, T0).unwrap();
        assert_eq!(o, c);
        assert_eq!(o.session, s);
        assert_eq!(o.expires, T0.saturating_add(MAX_TICKET_LIFETIME));
        assert_eq!(
            k.open(&t, T0.saturating_add(MAX_TICKET_LIFETIME)),
            Err(TicketError::Expired)
        );
    }

    #[test]
    fn tampering_other_worlds_and_shapes_are_refused() {
        let k = keys();
        let (t, _) = k
            .seal([1; 16], SessionId::new(5).unwrap(), [2; 32], T0)
            .unwrap();
        for i in [0usize, 1, 9, 40, 100, TICKET_BYTES - 1] {
            let mut bad = t;
            bad[i] ^= 1;
            assert!(k.open(&bad, T0).is_err(), "byte {i}");
        }
        assert_eq!(k.open(&t[..120], T0), Err(TicketError::Malformed));
        assert_eq!(k.open(&[], T0), Err(TicketError::Malformed));
        // Same key bytes in another world: the associated data differs, so it does not open.
        let other = ResumeTicketKeys {
            world: WorldId::new(8),
            ring: KeyRing::new(RESUME_KEY_POLICY, T0).unwrap(),
            lifetime: MAX_TICKET_LIFETIME,
        };
        assert_eq!(other.open(&t, T0), Err(TicketError::Forged));
    }

    #[test]
    fn rotation_overlaps_and_revocation_voids_everything() {
        let mut k = keys();
        let (old, _) = k
            .seal([1; 16], SessionId::new(5).unwrap(), [2; 32], T0)
            .unwrap();
        let day = Duration::from_secs(24 * 3600);
        k.rotate_if_due(T0.saturating_add(day)).unwrap();
        assert_eq!(k.accepted_generations().len(), 2);
        assert_ne!(k.current_generation(), KeyGeneration(1));
        // Sealed before the rotation, still inside its lifetime: opens.
        let t1 = T0.saturating_add(day - Duration::from_secs(1));
        assert!(k.open(&old, t1).is_ok());
        let (newer, _) = k
            .seal([3; 16], SessionId::new(6).unwrap(), [2; 32], t1)
            .unwrap();
        k.revoke_all(t1).unwrap();
        assert_eq!(k.open(&old, t1), Err(TicketError::UnknownKey));
        assert_eq!(k.open(&newer, t1), Err(TicketError::UnknownKey));
        assert_eq!(k.accepted_generations().len(), 1);
    }

    #[test]
    fn message_layout_is_fixed() {
        let m = resume_message(
            &[1; 16],
            WorldId::new(0x0102),
            &AuthNonce([3; 32]),
            &[4; 32],
        );
        assert_eq!(&m[..20], RESUME_DOMAIN);
        assert_eq!(&m[20..36], &[1; 16]);
        assert_eq!(&m[36..44], &[2, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&m[44..76], &[3; 32]);
        assert_eq!(&m[76..], &[4; 32]);
    }
}
