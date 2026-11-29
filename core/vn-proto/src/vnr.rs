// SPDX-License-Identifier: MIT OR Apache-2.0
//! VNR, the public control prefix (ADR-0002 rev 4 §D5 "public VNR control: first byte 0x0F, only REBIND") and the
//! VN-E2 REBIND / route-ticket layouts (§D2.5).
//!
//! ```text
//! REBIND        C→relay | 0x0F | 0x01 | route_ticket 74 B | rebind_id u64 | netcode keep-alive (next seq) | pad to 160 B |
//! route_ticket  XChaCha20-Poly1305(route key){ world_id u64, gateway_id u32, session_id u64, conn_tag u64, gen u16, expiry u32 }
//! ```
//!
//! `0x0F` has packet-type nibble 15 (invalid in netcode, types ≥ 7) and sequence-length nibble 0 (also invalid),
//! so a REBIND can never be mistaken for a netcode packet. The route ticket is sealed as
//! `nonce 24 B | ciphertext 34 B | tag 16 B` = 74 B; sealing lives in `vn-net`.

use crate::error::ProtoError;
use crate::netcode::{
    self, CONNECTION_REQUEST_BYTES, KEEP_ALIVE_BODY_BYTES, MAC_BYTES, MAX_DATAGRAM_BYTES,
    PacketType,
};

/// First byte of every VNR datagram.
pub const VNR_PREFIX: u8 = 0x0F;
/// VNR kind: REBIND.
pub const VNR_KIND_REBIND: u8 = 0x01;
/// Exact size of a REBIND datagram.
pub const REBIND_BYTES: usize = 160;
/// Sealed route ticket size.
pub const ROUTE_TICKET_BYTES: usize = 74;
/// Route ticket plaintext size.
pub const ROUTE_TICKET_PLAINTEXT_BYTES: usize = 34;
/// Route ticket nonce size (XChaCha20).
pub const ROUTE_TICKET_NONCE_BYTES: usize = 24;

/// What the first byte (and size) of a datagram says it is; the cheapest admission step (§D10 item 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramClass {
    /// A netcode connection request (prefix 0, exactly 1,086 B).
    ConnectionRequest,
    /// An encrypted netcode packet of this type (header still to be validated).
    Netcode(PacketType),
    /// A VNR REBIND (exactly 160 B).
    Rebind,
    /// Anything else: drop without further work.
    Invalid,
}

/// Classifies a datagram by its first byte and size only.
pub fn classify(datagram: &[u8]) -> DatagramClass {
    let Some(&first) = datagram.first() else {
        return DatagramClass::Invalid;
    };
    if datagram.len() > MAX_DATAGRAM_BYTES {
        return DatagramClass::Invalid;
    }
    if first == 0 {
        return if datagram.len() == CONNECTION_REQUEST_BYTES {
            DatagramClass::ConnectionRequest
        } else {
            DatagramClass::Invalid
        };
    }
    if first == VNR_PREFIX {
        return if datagram.len() == REBIND_BYTES
            && datagram.get(1).copied() == Some(VNR_KIND_REBIND)
        {
            DatagramClass::Rebind
        } else {
            DatagramClass::Invalid
        };
    }
    match PacketType::from_nibble(first & 0x0F) {
        Ok(PacketType::ConnectionRequest) | Err(_) => DatagramClass::Invalid,
        Ok(t) => DatagramClass::Netcode(t),
    }
}

/// Route ticket plaintext (§D2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouteTicket {
    /// World.
    pub world_id: u64,
    /// Gateway that holds the session.
    pub gateway_id: u32,
    /// Session (netcode client id).
    pub session_id: u64,
    /// Per-connection tag (relay flow tables; the gateway compares it to the session's).
    pub conn_tag: u64,
    /// Path generation; incremented on each promotion.
    pub generation: u16,
    /// Expiry, unix seconds.
    pub expiry: u32,
}

impl RouteTicket {
    /// Encodes the 34-byte plaintext.
    pub fn encode(&self) -> [u8; ROUTE_TICKET_PLAINTEXT_BYTES] {
        let mut out = [0u8; ROUTE_TICKET_PLAINTEXT_BYTES];
        let (a, rest) = out.split_at_mut(8);
        a.copy_from_slice(&self.world_id.to_le_bytes());
        let (b, rest) = rest.split_at_mut(4);
        b.copy_from_slice(&self.gateway_id.to_le_bytes());
        let (c, rest) = rest.split_at_mut(8);
        c.copy_from_slice(&self.session_id.to_le_bytes());
        let (d, rest) = rest.split_at_mut(8);
        d.copy_from_slice(&self.conn_tag.to_le_bytes());
        let (e, f) = rest.split_at_mut(2);
        e.copy_from_slice(&self.generation.to_le_bytes());
        f.copy_from_slice(&self.expiry.to_le_bytes());
        out
    }

    /// Decodes the 34-byte plaintext.
    pub fn decode(b: &[u8; ROUTE_TICKET_PLAINTEXT_BYTES]) -> Self {
        let mut r = vn_types::Reader::new(b);
        // The buffer has exactly the right size, so every read succeeds; defaults keep this total.
        Self {
            world_id: r.read_u64().unwrap_or(0),
            gateway_id: r.read_u32().unwrap_or(0),
            session_id: r.read_u64().unwrap_or(0),
            conn_tag: r.read_u64().unwrap_or(0),
            generation: r.read_u16().unwrap_or(0),
            expiry: r.read_u32().unwrap_or(0),
        }
    }
}

/// A borrowed REBIND datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rebind<'a> {
    /// The sealed route ticket.
    pub ticket: &'a [u8; ROUTE_TICKET_BYTES],
    /// Client-chosen id echoed in the PATH challenge and response.
    pub rebind_id: u64,
    /// The embedded netcode keep-alive packet (encrypted under the session's client→server key).
    pub keep_alive: &'a [u8],
}

impl Rebind<'_> {
    /// The keep-alive's clear sequence number (read before any AEAD work, §D2.5 step 2).
    pub fn keep_alive_sequence(&self) -> Result<u64, ProtoError> {
        Ok(netcode::parse_encrypted(self.keep_alive, netcode::Receiver::Server)?.sequence)
    }
}

/// Size of a netcode keep-alive packet for a given prefix byte.
fn keep_alive_len(prefix: u8) -> Option<usize> {
    let seq = usize::from(prefix >> 4);
    if prefix & 0x0F != PacketType::KeepAlive as u8 || !(1..=8).contains(&seq) {
        return None;
    }
    Some(
        1usize
            .saturating_add(seq)
            .saturating_add(KEEP_ALIVE_BODY_BYTES)
            .saturating_add(MAC_BYTES),
    )
}

/// Parses a REBIND: exact size, prefix, kind, a well-formed keep-alive and zero padding.
pub fn parse_rebind(buf: &[u8]) -> Result<Rebind<'_>, ProtoError> {
    let buf: &[u8; REBIND_BYTES] = buf.try_into().map_err(|_| ProtoError::BadSize {
        what: "REBIND",
        len: buf.len(),
    })?;
    let (head, rest) = buf.split_first_chunk::<2>().ok_or(ProtoError::BadSize {
        what: "REBIND",
        len: 0,
    })?;
    if head != &[VNR_PREFIX, VNR_KIND_REBIND] {
        return Err(ProtoError::Invalid("VNR kind"));
    }
    let (ticket, rest) =
        rest.split_first_chunk::<ROUTE_TICKET_BYTES>()
            .ok_or(ProtoError::BadSize {
                what: "route ticket",
                len: rest.len(),
            })?;
    let (rebind_id, rest) = rest.split_first_chunk::<8>().ok_or(ProtoError::BadSize {
        what: "rebind id",
        len: rest.len(),
    })?;
    let ka_len = rest
        .first()
        .and_then(|p| keep_alive_len(*p))
        .ok_or(ProtoError::Invalid("REBIND keep-alive"))?;
    let (keep_alive, pad) = rest.split_at_checked(ka_len).ok_or(ProtoError::BadSize {
        what: "REBIND keep-alive",
        len: rest.len(),
    })?;
    if pad.iter().any(|&b| b != 0) {
        return Err(ProtoError::NonZeroPadding("REBIND"));
    }
    Ok(Rebind {
        ticket,
        rebind_id: u64::from_le_bytes(*rebind_id),
        keep_alive,
    })
}

/// Writes a REBIND datagram.
pub fn write_rebind(
    ticket: &[u8; ROUTE_TICKET_BYTES],
    rebind_id: u64,
    keep_alive: &[u8],
) -> Result<[u8; REBIND_BYTES], ProtoError> {
    let expected = keep_alive
        .first()
        .and_then(|p| keep_alive_len(*p))
        .ok_or(ProtoError::Invalid("REBIND keep-alive"))?;
    if expected != keep_alive.len() {
        return Err(ProtoError::BadSize {
            what: "REBIND keep-alive",
            len: keep_alive.len(),
        });
    }
    let mut out = [0u8; REBIND_BYTES];
    let (head, rest) = out.split_at_mut(2);
    head.copy_from_slice(&[VNR_PREFIX, VNR_KIND_REBIND]);
    let (t, rest) = rest.split_at_mut(ROUTE_TICKET_BYTES);
    t.copy_from_slice(ticket);
    let (id, rest) = rest.split_at_mut(8);
    id.copy_from_slice(&rebind_id.to_le_bytes());
    let (ka, _) = rest
        .split_at_mut_checked(keep_alive.len())
        .ok_or(ProtoError::Invalid("REBIND keep-alive"))?;
    ka.copy_from_slice(keep_alive);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netcode::write_encrypted_header;
    use proptest::prelude::*;

    fn keep_alive(seq: u64) -> Vec<u8> {
        let mut k = Vec::new();
        write_encrypted_header(&mut k, PacketType::KeepAlive, seq, None);
        k.extend_from_slice(&[0xAA; 8 + 16]);
        k
    }

    #[test]
    fn classification() {
        assert_eq!(classify(&[]), DatagramClass::Invalid);
        assert_eq!(classify(&[0u8; 1086]), DatagramClass::ConnectionRequest);
        assert_eq!(classify(&[0u8; 1085]), DatagramClass::Invalid);
        let mut r = [0u8; 160];
        r[0] = 0x0F;
        r[1] = 0x01;
        assert_eq!(classify(&r), DatagramClass::Rebind);
        assert_eq!(classify(&r[..159]), DatagramClass::Invalid);
        assert_eq!(
            classify(&[0x15, 0, 0]),
            DatagramClass::Netcode(PacketType::Payload)
        );
        assert_eq!(classify(&[0x17]), DatagramClass::Invalid);
        assert_eq!(classify(&[0x10]), DatagramClass::Invalid);
        assert_eq!(classify(&vec![0x15; 1300]), DatagramClass::Invalid);
    }

    #[test]
    fn rebind_round_trip() {
        let ka = keep_alive(300);
        let d = write_rebind(&[7; 74], 99, &ka).unwrap();
        assert_eq!(d.len(), 160);
        let r = parse_rebind(&d).unwrap();
        assert_eq!(r.rebind_id, 99);
        assert_eq!(r.ticket, &[7; 74]);
        assert_eq!(r.keep_alive, &ka[..]);
        assert_eq!(r.keep_alive_sequence().unwrap(), 300);
        let mut bad = d;
        bad[159] = 1;
        assert!(parse_rebind(&bad).is_err());
        // Largest keep-alive (8 sequence bytes) still fits.
        let big = keep_alive(u64::MAX - 1);
        assert_eq!(big.len(), 33);
        assert!(write_rebind(&[0; 74], 1, &big).is_ok());
        assert!(write_rebind(&[0; 74], 1, &big[..32]).is_err());
    }

    #[test]
    fn route_ticket_layout() {
        let t = RouteTicket {
            world_id: 1,
            gateway_id: 2,
            session_id: 3,
            conn_tag: 4,
            generation: 5,
            expiry: 6,
        };
        let b = t.encode();
        assert_eq!(b.len(), 34);
        assert_eq!(RouteTicket::decode(&b), t);
        assert_eq!(
            ROUTE_TICKET_NONCE_BYTES + ROUTE_TICKET_PLAINTEXT_BYTES + MAC_BYTES,
            ROUTE_TICKET_BYTES
        );
    }

    proptest! {
        #[test]
        fn parse_rebind_never_panics(mut data in proptest::collection::vec(any::<u8>(), 160..=160), seqb in 0u8..16) {
            data[0] = VNR_PREFIX;
            data[1] = VNR_KIND_REBIND;
            data[84] = (seqb << 4) | 4;
            let _ = parse_rebind(&data);
        }

        #[test]
        fn classify_never_panics(data in proptest::collection::vec(any::<u8>(), 0..1400)) {
            let _ = classify(&data);
        }
    }
}
