// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cheapest-first classification of client datagrams (ADR-0002 rev 4 §D10.2, §D2.5 step 1, §D5; threat model FZ-4:
//! "only classified sizes forwarded").
//!
//! The relay holds no session keys, so it only checks what is readable in clear, in increasing cost order: the
//! first byte and the exact size, then fixed byte fields. Everything here is constant-time per byte and allocation
//! free.
//!
//! Wire facts used (netcode 1.03 [CONFIRMED](https://github.com/mas-bandwidth/netcode/blob/main/STANDARD.md,
//! fetched 2026-11-29)):
//! - connection request (type 0): exactly 1,086 B = prefix `0` ‖ version `"NETCODE 1.03\0"` (13 B) ‖ protocol id
//!   u64 ‖ expire timestamp u64 ‖ token nonce (24 B) ‖ encrypted private token (1,024 B) ‖ client salt (8 B);
//! - every other type: prefix `(sequence_bytes << 4) | type`, sequence bytes in 1..=8, little-endian sequence,
//!   then the per-type data and a 16 B Poly1305 tag; types ≥ 7 are invalid; denied (1) and challenge (2) are
//!   server → client only; per-type plaintext sizes: response 8 + 300, keep-alive 8, payload 1..=1,200,
//!   disconnect 0.
//!
//! ViNetwork extension (ADR-0002 §D2.5, VN-E2): VNR control `0x0F`, sub-type `0x01` REBIND, exactly 160 B:
//! `0x0F ‖ 0x01 ‖ route_ticket (74 B) ‖ rebind_id u64 ‖ netcode keep-alive (next seq) ‖ zero pad`.

use thiserror::Error;

/// netcode version string, including the terminating NUL.
pub const NETCODE_VERSION: &[u8; 13] = b"NETCODE 1.03\0";
/// ViNetwork protocol id, major 1 (ADR-0002 §D8): `0x564E4554_0001_0000` ("VNET").
pub const PROTOCOL_ID: u64 = 0x564E_4554_0001_0000;
/// Exact size of a connection request.
pub const REQUEST_LEN: usize = 1086;
/// Exact size of a REBIND.
pub const REBIND_LEN: usize = 160;
/// Largest datagram a client may send: prefix + 8 B sequence + 1,200 B ciphertext + 16 B tag (ADR-0002 §D5).
pub const MAX_CLIENT_DATAGRAM: usize = 1225;
/// First byte of a VNR control datagram.
pub const VNR_PREFIX: u8 = 0x0F;
/// VNR sub-type of a REBIND.
pub const VNR_REBIND: u8 = 0x01;
/// Length of a route ticket inside a REBIND.
pub const ROUTE_TICKET_LEN: usize = 74;

const TAG_LEN: usize = 16;
const OFF_VERSION: usize = 1;
const OFF_PROTOCOL: usize = 14;
const OFF_EXPIRY: usize = 22;
const OFF_NONCE: usize = 30;
const NONCE_LEN: usize = 24;
const OFF_TICKET: usize = 2;
const OFF_REBIND_ID: usize = OFF_TICKET + ROUTE_TICKET_LEN; // 76
const OFF_KEEPALIVE: usize = OFF_REBIND_ID + 8; // 84

/// netcode packet types (low nibble of the prefix byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NetcodeType {
    /// Connection request (clear).
    Request = 0,
    /// Connection denied (server → client).
    Denied = 1,
    /// Connection challenge (server → client).
    Challenge = 2,
    /// Connection response (client → server).
    Response = 3,
    /// Keep-alive.
    KeepAlive = 4,
    /// Payload.
    Payload = 5,
    /// Disconnect.
    Disconnect = 6,
}

/// The clear fields of a connection request that the relay uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestView<'a> {
    /// Connect-token expire timestamp (Unix seconds).
    pub expire_unix_s: u64,
    /// Connect-token nonce: the input of the gateway rank `HMAC(k_gw, nonce ‖ gateway_id)` (T7).
    pub nonce: &'a [u8; NONCE_LEN],
}

/// The clear fields of a REBIND.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebindView<'a> {
    /// The sealed route ticket.
    pub ticket: &'a [u8; ROUTE_TICKET_LEN],
    /// The client's rebind id (echoed in PATH challenges).
    pub rebind_id: u64,
    /// The keep-alive's clear netcode sequence ("next seq"); supersede order (T9).
    pub keepalive_seq: u64,
}

/// A datagram that passed classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketClass<'a> {
    /// A connection request with a plausible expiry.
    Request(RequestView<'a>),
    /// A well-formed REBIND (ticket not yet opened).
    Rebind(RebindView<'a>),
    /// An encrypted session packet a client may send (response, keep-alive, payload, disconnect).
    Session(NetcodeType),
}

/// Why a datagram was dropped by classification. Every variant is an expected outcome for hostile input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum ClassifyError {
    /// Empty datagram.
    #[error("empty datagram")]
    Empty,
    /// Larger than any client datagram.
    #[error("datagram too large")]
    TooLarge,
    /// A request that is not exactly 1,086 B.
    #[error("request size")]
    RequestSize,
    /// Wrong netcode version string.
    #[error("netcode version")]
    Version,
    /// Wrong protocol id.
    #[error("protocol id")]
    ProtocolId,
    /// Expire timestamp not in `(now, now + max]`.
    #[error("token expiry outside (now, now + max]")]
    Expiry,
    /// Unknown VNR sub-type or a REBIND that is not exactly 160 B.
    #[error("malformed VNR control datagram")]
    Vnr,
    /// The REBIND's embedded keep-alive is malformed.
    #[error("malformed REBIND keep-alive")]
    RebindKeepAlive,
    /// Packet type ≥ 7 (netcode: invalid).
    #[error("invalid netcode packet type")]
    InvalidType,
    /// A server → client packet type arrived from a client.
    #[error("server-only packet type from a client")]
    ServerOnlyType,
    /// Sequence byte count outside 1..=8.
    #[error("sequence byte count")]
    SequenceBytes,
    /// Size does not match the packet type.
    #[error("size does not match the packet type")]
    TypeSize,
}

fn u64_le(b: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let s: [u8; 8] = b.get(off..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(s))
}

/// Reads a netcode sequence of `n` (1..=8) little-endian bytes at `off`.
fn seq_le(b: &[u8], off: usize, n: usize) -> Option<u64> {
    let end = off.checked_add(n)?;
    let bytes = b.get(off..end)?;
    let mut v = 0u64;
    for (i, byte) in bytes.iter().enumerate() {
        let shift = u32::try_from(i.checked_mul(8)?).ok()?;
        v |= u64::from(*byte).checked_shl(shift)?;
    }
    Some(v)
}

/// Classifies one datagram. `unix_now_s` is the relay's wall clock; `max_expiry_s` the largest token lifetime the
/// deployment issues plus allowed skew (requests must expire in `(now, now + max]`, §D10.2).
pub fn classify(
    datagram: &[u8],
    unix_now_s: u64,
    max_expiry_s: u64,
) -> Result<PacketClass<'_>, ClassifyError> {
    let first = *datagram.first().ok_or(ClassifyError::Empty)?;
    if datagram.len() > MAX_CLIENT_DATAGRAM {
        return Err(ClassifyError::TooLarge);
    }
    match first {
        0 => classify_request(datagram, unix_now_s, max_expiry_s),
        VNR_PREFIX => classify_vnr(datagram),
        prefix => classify_session(datagram, prefix),
    }
}

fn classify_request(d: &[u8], now: u64, max: u64) -> Result<PacketClass<'_>, ClassifyError> {
    if d.len() != REQUEST_LEN {
        return Err(ClassifyError::RequestSize);
    }
    let version = d
        .get(OFF_VERSION..OFF_PROTOCOL)
        .ok_or(ClassifyError::RequestSize)?;
    if version != NETCODE_VERSION {
        return Err(ClassifyError::Version);
    }
    if u64_le(d, OFF_PROTOCOL) != Some(PROTOCOL_ID) {
        return Err(ClassifyError::ProtocolId);
    }
    let expire = u64_le(d, OFF_EXPIRY).ok_or(ClassifyError::RequestSize)?;
    if expire <= now || expire > now.saturating_add(max) {
        return Err(ClassifyError::Expiry);
    }
    let nonce: &[u8; NONCE_LEN] = d
        .get(OFF_NONCE..OFF_NONCE.saturating_add(NONCE_LEN))
        .and_then(|s| s.try_into().ok())
        .ok_or(ClassifyError::RequestSize)?;
    Ok(PacketClass::Request(RequestView {
        expire_unix_s: expire,
        nonce,
    }))
}

fn classify_vnr(d: &[u8]) -> Result<PacketClass<'_>, ClassifyError> {
    if d.len() != REBIND_LEN || d.get(1) != Some(&VNR_REBIND) {
        return Err(ClassifyError::Vnr);
    }
    let ticket: &[u8; ROUTE_TICKET_LEN] = d
        .get(OFF_TICKET..OFF_REBIND_ID)
        .and_then(|s| s.try_into().ok())
        .ok_or(ClassifyError::Vnr)?;
    let rebind_id = u64_le(d, OFF_REBIND_ID).ok_or(ClassifyError::Vnr)?;
    // Embedded netcode keep-alive: prefix (n << 4) | 4, n sequence bytes, 8 B ciphertext, 16 B tag.
    let prefix = *d.get(OFF_KEEPALIVE).ok_or(ClassifyError::RebindKeepAlive)?;
    if prefix & 0x0F != NetcodeType::KeepAlive as u8 {
        return Err(ClassifyError::RebindKeepAlive);
    }
    let n = usize::from(prefix >> 4);
    if !(1..=8).contains(&n) {
        return Err(ClassifyError::RebindKeepAlive);
    }
    let seq =
        seq_le(d, OFF_KEEPALIVE.saturating_add(1), n).ok_or(ClassifyError::RebindKeepAlive)?;
    // The keep-alive must fit before the end (always true for n ≤ 8: 84 + 1 + 8 + 24 = 117 ≤ 160).
    let ka_end = OFF_KEEPALIVE
        .saturating_add(1)
        .saturating_add(n)
        .saturating_add(8)
        .saturating_add(TAG_LEN);
    if ka_end > d.len() || seq == u64::MAX {
        return Err(ClassifyError::RebindKeepAlive);
    }
    Ok(PacketClass::Rebind(RebindView {
        ticket,
        rebind_id,
        keepalive_seq: seq,
    }))
}

fn classify_session(d: &[u8], prefix: u8) -> Result<PacketClass<'_>, ClassifyError> {
    let ty = prefix & 0x0F;
    let n = usize::from(prefix >> 4);
    let kind = match ty {
        1 | 2 => return Err(ClassifyError::ServerOnlyType),
        3 => NetcodeType::Response,
        4 => NetcodeType::KeepAlive,
        5 => NetcodeType::Payload,
        6 => NetcodeType::Disconnect,
        // 0 with a non-zero high nibble is not a request either.
        0 => return Err(ClassifyError::RequestSize),
        _ => return Err(ClassifyError::InvalidType),
    };
    if !(1..=8).contains(&n) {
        return Err(ClassifyError::SequenceBytes);
    }
    let overhead = 1usize.saturating_add(n).saturating_add(TAG_LEN);
    let body = d
        .len()
        .checked_sub(overhead)
        .ok_or(ClassifyError::TypeSize)?;
    let ok = match kind {
        NetcodeType::Response => body == 8 + 300,
        NetcodeType::KeepAlive => body == 8,
        NetcodeType::Payload => (1..=1200).contains(&body),
        NetcodeType::Disconnect => body == 0,
        _ => false,
    };
    if ok {
        Ok(PacketClass::Session(kind))
    } else {
        Err(ClassifyError::TypeSize)
    }
}

/// Test and tooling helpers that build well-formed datagrams (used by the relay's tests, benches and bots).
pub mod build {
    use super::*;

    /// A connection request with the given expiry, nonce and filler (the private part is opaque to relays).
    pub fn request(expire_unix_s: u64, nonce: [u8; NONCE_LEN]) -> Vec<u8> {
        let mut v = Vec::with_capacity(REQUEST_LEN);
        v.push(0);
        v.extend_from_slice(NETCODE_VERSION);
        v.extend_from_slice(&PROTOCOL_ID.to_le_bytes());
        v.extend_from_slice(&expire_unix_s.to_le_bytes());
        v.extend_from_slice(&nonce);
        v.resize(REQUEST_LEN, 0xA5);
        v
    }

    /// The minimal number of bytes for a netcode sequence (1..=8).
    pub fn sequence_bytes(seq: u64) -> usize {
        let bits = 64u32.saturating_sub(seq.leading_zeros()).max(1);
        usize::try_from(bits.div_ceil(8)).unwrap_or(8)
    }

    /// An encrypted-looking session packet of type `ty` with sequence `seq` and `body` plaintext bytes.
    pub fn session(ty: NetcodeType, seq: u64, body: usize) -> Vec<u8> {
        let n = sequence_bytes(seq);
        let mut v = Vec::new();
        let n_u8 = u8::try_from(n).unwrap_or(8);
        v.push((n_u8 << 4) | ty as u8);
        v.extend_from_slice(seq.to_le_bytes().get(..n).unwrap_or(&[]));
        v.resize(v.len().saturating_add(body).saturating_add(TAG_LEN), 0x5A);
        v
    }

    /// A REBIND carrying `ticket`, `rebind_id` and a keep-alive with sequence `seq`.
    pub fn rebind(ticket: &[u8; ROUTE_TICKET_LEN], rebind_id: u64, seq: u64) -> Vec<u8> {
        let mut v = Vec::with_capacity(REBIND_LEN);
        v.push(VNR_PREFIX);
        v.push(VNR_REBIND);
        v.extend_from_slice(ticket);
        v.extend_from_slice(&rebind_id.to_le_bytes());
        v.extend_from_slice(&session(NetcodeType::KeepAlive, seq, 8));
        v.resize(REBIND_LEN, 0);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn request_layout_and_checks() {
        let nonce = [7u8; 24];
        let r = build::request(NOW + 30, nonce);
        assert_eq!(r.len(), 1086);
        match classify(&r, NOW, 60) {
            Ok(PacketClass::Request(v)) => {
                assert_eq!(v.expire_unix_s, NOW + 30);
                assert_eq!(v.nonce, &nonce);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            classify(&r[..1085], NOW, 60),
            Err(ClassifyError::RequestSize)
        );
        assert_eq!(
            classify(&build::request(NOW, nonce), NOW, 60),
            Err(ClassifyError::Expiry)
        );
        assert_eq!(
            classify(&build::request(NOW + 61, nonce), NOW, 60),
            Err(ClassifyError::Expiry)
        );
        let mut bad = r.clone();
        bad[5] ^= 1;
        assert_eq!(classify(&bad, NOW, 60), Err(ClassifyError::Version));
        let mut bad = r.clone();
        bad[14] ^= 1;
        assert_eq!(classify(&bad, NOW, 60), Err(ClassifyError::ProtocolId));
    }

    #[test]
    fn session_types_and_sizes() {
        for (ty, body) in [
            (NetcodeType::Response, 308),
            (NetcodeType::KeepAlive, 8),
            (NetcodeType::Payload, 1),
            (NetcodeType::Payload, 1200),
            (NetcodeType::Disconnect, 0),
        ] {
            for seq in [0u64, 1, 255, 256, 1 << 40, u64::MAX - 1] {
                let p = build::session(ty, seq, body);
                assert_eq!(
                    classify(&p, NOW, 60),
                    Ok(PacketClass::Session(ty)),
                    "{ty:?} {seq} {body}"
                );
            }
        }
        assert_eq!(
            classify(&build::session(NetcodeType::KeepAlive, 1, 9), NOW, 60),
            Err(ClassifyError::TypeSize)
        );
        assert_eq!(
            classify(&build::session(NetcodeType::Challenge, 1, 308), NOW, 60),
            Err(ClassifyError::ServerOnlyType)
        );
        assert_eq!(
            classify(&[0x17, 0, 0], NOW, 60),
            Err(ClassifyError::InvalidType)
        );
        assert_eq!(
            classify(&[0x95; 40], NOW, 60),
            Err(ClassifyError::SequenceBytes)
        );
        assert_eq!(
            classify(&[0x05; 40], NOW, 60),
            Err(ClassifyError::SequenceBytes)
        );
        assert_eq!(classify(&[], NOW, 60), Err(ClassifyError::Empty));
        assert_eq!(
            classify(&[5u8; 1300], NOW, 60),
            Err(ClassifyError::TooLarge)
        );
    }

    #[test]
    fn rebind_layout() {
        let ticket = [3u8; ROUTE_TICKET_LEN];
        let r = build::rebind(&ticket, 99, 1000);
        assert_eq!(r.len(), 160);
        match classify(&r, NOW, 60) {
            Ok(PacketClass::Rebind(v)) => {
                assert_eq!(v.ticket, &ticket);
                assert_eq!(v.rebind_id, 99);
                assert_eq!(v.keepalive_seq, 1000);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(classify(&r[..159], NOW, 60), Err(ClassifyError::Vnr));
        let mut bad = r.clone();
        bad[1] = 2;
        assert_eq!(classify(&bad, NOW, 60), Err(ClassifyError::Vnr));
        let mut bad = r.clone();
        bad[84] = 0x25; // payload type instead of keep-alive
        assert_eq!(classify(&bad, NOW, 60), Err(ClassifyError::RebindKeepAlive));
        let mut bad = r;
        bad[84] = 0x94; // 9 sequence bytes
        assert_eq!(classify(&bad, NOW, 60), Err(ClassifyError::RebindKeepAlive));
    }

    proptest! {
        // FZ-4 oracle: classification never panics, and anything it accepts has one of the classified sizes.
        #[test]
        fn only_classified_sizes_pass(bytes in proptest::collection::vec(any::<u8>(), 0..1400)) {
            if let Ok(class) = classify(&bytes, NOW, 60) {
                match class {
                    PacketClass::Request(_) => prop_assert_eq!(bytes.len(), REQUEST_LEN),
                    PacketClass::Rebind(_) => prop_assert_eq!(bytes.len(), REBIND_LEN),
                    PacketClass::Session(ty) => {
                        let n = usize::from(bytes[0] >> 4);
                        let body = bytes.len() - 1 - n - 16;
                        match ty {
                            NetcodeType::Response => prop_assert_eq!(body, 308),
                            NetcodeType::KeepAlive => prop_assert_eq!(body, 8),
                            NetcodeType::Disconnect => prop_assert_eq!(body, 0),
                            NetcodeType::Payload => prop_assert!((1..=1200).contains(&body)),
                            _ => prop_assert!(false, "unexpected type"),
                        }
                    }
                }
            }
        }

        #[test]
        fn sequence_roundtrip(seq in 0u64..u64::MAX) {
            let p = build::session(NetcodeType::KeepAlive, seq, 8);
            let n = usize::from(p[0] >> 4);
            prop_assert_eq!(seq_le(&p, 1, n), Some(seq));
        }
    }
}
