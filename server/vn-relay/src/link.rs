// SPDX-License-Identifier: MIT OR Apache-2.0
//! The authenticated relay ↔ gateway data link (ADR-0002 rev 4 §D2.2; contracts B6, B11, §5.7 key table
//! "Relay-link keys: one mTLS session (TLS exporter), per session").
//!
//! ```text
//! | ver u8 | kind u8 | relay_id u16 | listener u8 | flags u8 | fam u8 | port u16 | addr 16 B | ctr u64 | inner | tag 16 B |
//! 33 B header + 16 B tag; authenticate-only ChaCha20-Poly1305 under the pair key (AD = header ‖ inner, empty
//! plaintext); replay window 1,024; kinds data up/down, keep-alive, rebind; flag `validated` on promotion.
//! ```
//!
//! Choices this module makes where the ADR is silent (`[INVENTED]`, for `spec/net.md`):
//! - little-endian integers (as VNP, §D5); `fam` 0 = no address, 4 = IPv4 in the first 4 address bytes (rest
//!   zero), 6 = IPv6;
//! - the 96-bit nonce is `direction u8 ‖ 0 0 0 ‖ ctr u64`, direction 0 = relay → gateway, 1 = gateway → relay, so
//!   the two directions of one pair key never share a nonce; counters start at 1 and never repeat within a key;
//! - flag bit 1 `close`: the gateway closed the session on this address, the relay drops the flow;
//! - the rebind inner is the opened ticket fields, the keep-alive sequence and the rebind id, followed by the full
//!   160 B client REBIND (the gateway decrypts ticket and keep-alive itself, §D2.5 step 2);
//! - the link key is `TLS-Exporter("EXPORTER-vinetwork-relay-link-v1", relay_id u16 ‖ gateway NodeId u32, 32)` of
//!   the mTLS control session (`control` module), so it is fresh per session and never stored.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use thiserror::Error;
use vn_proto::vnr::{self, ROUTE_TICKET_PLAINTEXT_BYTES};
use vn_types::NodeId;

use crate::classify::{REBIND_LEN, ROUTE_TICKET_LEN};
use crate::flow::ListenerSlot;
use crate::ticket::RouteTicket;

/// Link frame format version.
pub const LINK_VERSION: u8 = 1;
/// Header length.
pub const HEADER_LEN: usize = 33;
/// Tag length.
pub const TAG_LEN: usize = 16;
/// Largest link datagram (§D2.2: 1,274 B).
pub const MAX_LINK_DATAGRAM: usize = 1274;
/// Largest inner payload.
pub const MAX_INNER: usize = MAX_LINK_DATAGRAM - HEADER_LEN - TAG_LEN;
/// Replay window in counters.
pub const REPLAY_WINDOW: u64 = 1024;
/// TLS exporter label for link keys.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-vinetwork-relay-link-v1";

/// Flag: the gateway vouches for the address (CONNECTED session or promoted path).
pub const FLAG_VALIDATED: u8 = 0x01;
/// Flag: the session on this address closed; drop the flow after this datagram.
pub const FLAG_CLOSE: u8 = 0x02;
const KNOWN_FLAGS: u8 = FLAG_VALIDATED | FLAG_CLOSE;

/// A relay id (u16 in link frames).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelayId(pub u16);

/// Frame kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum LinkKind {
    /// Client datagram, relay → gateway.
    DataUp = 0,
    /// Datagram for a client, gateway → relay.
    DataDown = 1,
    /// Keep-alive (either direction); moves the return address.
    KeepAlive = 2,
    /// A REBIND with its opened ticket, relay → gateway.
    Rebind = 3,
}

impl LinkKind {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::DataUp),
            1 => Some(Self::DataDown),
            2 => Some(Self::KeepAlive),
            3 => Some(Self::Rebind),
            _ => None,
        }
    }
}

/// Direction of a frame (part of the nonce).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Direction {
    /// Relay → gateway.
    RelayToGateway = 0,
    /// Gateway → relay.
    GatewayToRelay = 1,
}

impl Direction {
    /// The opposite direction.
    pub fn reverse(self) -> Self {
        match self {
            Direction::RelayToGateway => Direction::GatewayToRelay,
            Direction::GatewayToRelay => Direction::RelayToGateway,
        }
    }
}

/// A decoded frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkHeader {
    /// Kind.
    pub kind: LinkKind,
    /// The relay end of the link.
    pub relay: RelayId,
    /// Listener slot of the client datagram.
    pub listener: ListenerSlot,
    /// Flags ([`FLAG_VALIDATED`], [`FLAG_CLOSE`]).
    pub flags: u8,
    /// Client address (none for keep-alives).
    pub addr: Option<SocketAddr>,
    /// Frame counter.
    pub ctr: u64,
}

/// Why a frame was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum LinkError {
    /// Shorter than header + tag, longer than the maximum, or a malformed field.
    #[error("malformed link frame")]
    Malformed,
    /// Unknown version.
    #[error("unknown link frame version")]
    Version,
    /// The tag does not verify under the pair key.
    #[error("link frame does not authenticate")]
    Forged,
    /// Counter already seen or older than the replay window.
    #[error("replayed link frame")]
    Replay,
    /// The frame came from the wrong direction or relay.
    #[error("link frame from the wrong peer or direction")]
    WrongPeer,
    /// Inner payload too large.
    #[error("inner payload too large")]
    TooLarge,
    /// The sending counter is exhausted; re-key (new control session).
    #[error("link counter exhausted")]
    CounterExhausted,
}

/// The 32 B pair key of one link session. Debug output never shows it.
#[derive(Clone)]
pub struct LinkKey([u8; 32]);

impl core::fmt::Debug for LinkKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LinkKey(..)")
    }
}

impl PartialEq for LinkKey {
    fn eq(&self, other: &Self) -> bool {
        // Not secret-dependent timing in practice (keys are compared only in tests), but keep it constant time.
        self.0
            .iter()
            .zip(other.0.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}
impl Eq for LinkKey {}

impl LinkKey {
    /// Wraps raw key bytes (tests, or an already-exported key).
    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self(key)
    }

    /// The exporter context binding the key to the pair.
    pub fn exporter_context(relay: RelayId, gateway: NodeId) -> [u8; 6] {
        let mut c = [0u8; 6];
        let (r, g) = c.split_at_mut(2);
        r.copy_from_slice(&relay.0.to_le_bytes());
        g.copy_from_slice(&gateway.get().to_le_bytes());
        c
    }

    /// Derives the key from an established TLS 1.3 connection (either side).
    pub fn from_tls<Data>(
        conn: &rustls::ConnectionCommon<Data>,
        relay: RelayId,
        gateway: NodeId,
    ) -> Result<Self, rustls::Error> {
        let ctx = Self::exporter_context(relay, gateway);
        let key = conn.export_keying_material([0u8; 32], EXPORTER_LABEL, Some(&ctx))?;
        Ok(Self(key))
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(&self.0.into())
    }
}

fn nonce(dir: Direction, ctr: u64) -> Nonce {
    let mut n = [0u8; 12];
    let (d, rest) = n.split_at_mut(4);
    if let Some(first) = d.first_mut() {
        *first = dir as u8;
    }
    if let Some(c) = rest.get_mut(..8) {
        c.copy_from_slice(&ctr.to_le_bytes());
    }
    Nonce::from(n)
}

fn encode_addr(addr: Option<SocketAddr>) -> (u8, u16, [u8; 16]) {
    let mut out = [0u8; 16];
    match addr {
        None => (0, 0, out),
        Some(SocketAddr::V4(a)) => {
            if let Some(dst) = out.get_mut(..4) {
                dst.copy_from_slice(&a.ip().octets());
            }
            (4, a.port(), out)
        }
        Some(SocketAddr::V6(a)) => {
            out.copy_from_slice(&a.ip().octets());
            (6, a.port(), out)
        }
    }
}

fn decode_addr(fam: u8, port: u16, bytes: &[u8; 16]) -> Result<Option<SocketAddr>, LinkError> {
    match fam {
        0 => {
            if port != 0 || bytes.iter().any(|b| *b != 0) {
                return Err(LinkError::Malformed);
            }
            Ok(None)
        }
        4 => {
            let (v4, rest) = bytes.split_at(4);
            if rest.iter().any(|b| *b != 0) {
                return Err(LinkError::Malformed);
            }
            let o: [u8; 4] = v4.try_into().map_err(|_| LinkError::Malformed)?;
            Ok(Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(o)), port)))
        }
        6 => Ok(Some(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(*bytes)),
            port,
        ))),
        _ => Err(LinkError::Malformed),
    }
}

/// Sealing end of one direction of a link.
pub struct LinkSealer {
    cipher: ChaCha20Poly1305,
    dir: Direction,
    relay: RelayId,
    next_ctr: u64,
}

impl core::fmt::Debug for LinkSealer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinkSealer")
            .field("dir", &self.dir)
            .field("relay", &self.relay)
            .field("next_ctr", &self.next_ctr)
            .finish()
    }
}

impl LinkSealer {
    /// A sealer for frames in direction `dir` of the link with `relay`.
    pub fn new(key: &LinkKey, dir: Direction, relay: RelayId) -> Self {
        Self {
            cipher: key.cipher(),
            dir,
            relay,
            next_ctr: 1,
        }
    }

    /// Appends one sealed frame to `out` (cleared first) and returns its counter.
    pub fn seal(
        &mut self,
        kind: LinkKind,
        listener: ListenerSlot,
        flags: u8,
        addr: Option<SocketAddr>,
        inner: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<u64, LinkError> {
        if inner.len() > MAX_INNER {
            return Err(LinkError::TooLarge);
        }
        let ctr = self.next_ctr;
        self.next_ctr = ctr.checked_add(1).ok_or(LinkError::CounterExhausted)?;
        let (fam, port, abytes) = encode_addr(addr);
        out.clear();
        out.reserve(
            HEADER_LEN
                .saturating_add(inner.len())
                .saturating_add(TAG_LEN),
        );
        out.push(LINK_VERSION);
        out.push(kind as u8);
        out.extend_from_slice(&self.relay.0.to_le_bytes());
        out.push(listener.0);
        out.push(flags & KNOWN_FLAGS);
        out.push(fam);
        out.extend_from_slice(&port.to_le_bytes());
        out.extend_from_slice(&abytes);
        out.extend_from_slice(&ctr.to_le_bytes());
        out.extend_from_slice(inner);
        let mut empty: [u8; 0] = [];
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce(self.dir, ctr), out, (&mut empty[..]).into())
            .map_err(|_| LinkError::TooLarge)?;
        out.extend_from_slice(tag.as_slice());
        Ok(ctr)
    }
}

/// A 1,024-counter sliding replay window.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    highest: u64,
    bits: [u64; 16],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    /// Nothing seen yet.
    pub fn new() -> Self {
        Self {
            highest: 0,
            bits: [0; 16],
        }
    }

    fn bit(ctr: u64) -> (usize, u64) {
        let pos = ctr % REPLAY_WINDOW;
        let word = usize::try_from(pos / 64).unwrap_or(0);
        (word, 1u64 << (pos % 64))
    }

    /// True if `ctr` would be accepted (not yet seen, inside the window). Counter 0 is never valid.
    pub fn check(&self, ctr: u64) -> bool {
        if ctr == 0 {
            return false;
        }
        if ctr > self.highest {
            return true;
        }
        if self.highest.saturating_sub(ctr) >= REPLAY_WINDOW {
            return false;
        }
        let (w, m) = Self::bit(ctr);
        self.bits.get(w).is_some_and(|b| b & m == 0)
    }

    /// Records `ctr` (call only after [`ReplayWindow::check`] and authentication succeeded).
    pub fn accept(&mut self, ctr: u64) {
        if ctr > self.highest {
            let advance = ctr.saturating_sub(self.highest);
            if advance >= REPLAY_WINDOW {
                self.bits = [0; 16];
            } else {
                let mut c = self.highest.saturating_add(1);
                while c <= ctr {
                    let (w, m) = Self::bit(c);
                    if let Some(b) = self.bits.get_mut(w) {
                        *b &= !m;
                    }
                    c = c.saturating_add(1);
                }
            }
            self.highest = ctr;
        }
        let (w, m) = Self::bit(ctr);
        if let Some(b) = self.bits.get_mut(w) {
            *b |= m;
        }
    }

    /// The highest accepted counter.
    pub fn highest(&self) -> u64 {
        self.highest
    }
}

/// Opening end of one direction of a link, with its replay window and the peer's return address.
pub struct LinkOpener {
    cipher: ChaCha20Poly1305,
    dir: Direction,
    relay: RelayId,
    window: ReplayWindow,
    peer: Option<SocketAddr>,
}

impl core::fmt::Debug for LinkOpener {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinkOpener")
            .field("dir", &self.dir)
            .field("relay", &self.relay)
            .field("highest", &self.window.highest())
            .field("peer", &self.peer)
            .finish()
    }
}

/// An authenticated frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenedFrame<'a> {
    /// Header.
    pub header: LinkHeader,
    /// Inner payload.
    pub inner: &'a [u8],
}

impl LinkOpener {
    /// An opener for frames in direction `dir` of the link with `relay`.
    pub fn new(key: &LinkKey, dir: Direction, relay: RelayId) -> Self {
        Self {
            cipher: key.cipher(),
            dir,
            relay,
            window: ReplayWindow::new(),
            peer: None,
        }
    }

    /// The peer's current return address (moved only by authenticated frames with a higher counter).
    pub fn peer(&self) -> Option<SocketAddr> {
        self.peer
    }

    /// Authenticates `frame` received from `src`. The peer address moves to `src` only if the frame authenticates
    /// and carries a counter higher than any seen before.
    pub fn open<'a>(
        &mut self,
        frame: &'a [u8],
        src: SocketAddr,
    ) -> Result<OpenedFrame<'a>, LinkError> {
        if frame.len() < HEADER_LEN.saturating_add(TAG_LEN) || frame.len() > MAX_LINK_DATAGRAM {
            return Err(LinkError::Malformed);
        }
        let tag_at = frame.len().saturating_sub(TAG_LEN);
        let (authed, tag) = frame.split_at(tag_at);
        let (header, inner) = authed.split_at(HEADER_LEN);
        let mut r = vn_types::Reader::new(header);
        let m = |_| LinkError::Malformed;
        let ver = r.read_u8().map_err(m)?;
        if ver != LINK_VERSION {
            return Err(LinkError::Version);
        }
        let kind = LinkKind::from_u8(r.read_u8().map_err(m)?).ok_or(LinkError::Malformed)?;
        let relay = RelayId(r.read_u16().map_err(m)?);
        let listener = ListenerSlot(r.read_u8().map_err(m)?);
        let flags = r.read_u8().map_err(m)?;
        let fam = r.read_u8().map_err(m)?;
        let port = r.read_u16().map_err(m)?;
        let abytes: [u8; 16] = r.read_array().map_err(m)?;
        let ctr = r.read_u64().map_err(m)?;
        if relay != self.relay {
            return Err(LinkError::WrongPeer);
        }
        if flags & !KNOWN_FLAGS != 0 {
            return Err(LinkError::Malformed);
        }
        // Cheap replay check before the MAC.
        if !self.window.check(ctr) {
            return Err(LinkError::Replay);
        }
        let tag = Tag::try_from(tag).map_err(|_| LinkError::Malformed)?;
        let mut empty: [u8; 0] = [];
        self.cipher
            .decrypt_inout_detached(&nonce(self.dir, ctr), authed, (&mut empty[..]).into(), &tag)
            .map_err(|_| LinkError::Forged)?;
        let addr = decode_addr(fam, port, &abytes)?;
        let direction_ok = match self.dir {
            Direction::RelayToGateway => matches!(
                kind,
                LinkKind::DataUp | LinkKind::Rebind | LinkKind::KeepAlive
            ),
            Direction::GatewayToRelay => matches!(kind, LinkKind::DataDown | LinkKind::KeepAlive),
        };
        if !direction_ok {
            return Err(LinkError::WrongPeer);
        }
        if matches!(
            kind,
            LinkKind::DataUp | LinkKind::DataDown | LinkKind::Rebind
        ) && addr.is_none()
        {
            return Err(LinkError::Malformed);
        }
        let higher = ctr > self.window.highest();
        self.window.accept(ctr);
        if higher {
            self.peer = Some(src);
        }
        Ok(OpenedFrame {
            header: LinkHeader {
                kind,
                relay,
                listener,
                flags,
                addr,
                ctr,
            },
            inner,
        })
    }
}

/// The inner payload of a `Rebind` frame: what the relay learned from the ticket plus the full client REBIND.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebindInner<'a> {
    /// The opened route ticket.
    pub ticket: RouteTicket,
    /// The keep-alive's clear sequence.
    pub keepalive_seq: u64,
    /// The client's rebind id.
    pub rebind_id: u64,
    /// The client's 160 B REBIND datagram.
    pub datagram: &'a [u8],
}

/// Length of the fixed part of a rebind inner payload.
pub const REBIND_INNER_FIXED: usize = ROUTE_TICKET_PLAINTEXT_BYTES + 8 + 8;

impl<'a> RebindInner<'a> {
    /// Encodes into `out` (cleared first).
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.clear();
        // The route-ticket plaintext layout is `vn-proto`'s (`vnr::RouteTicket`, 34 B).
        out.extend_from_slice(&self.ticket.to_wire().encode());
        out.extend_from_slice(&self.keepalive_seq.to_le_bytes());
        out.extend_from_slice(&self.rebind_id.to_le_bytes());
        out.extend_from_slice(self.datagram);
    }

    /// Decodes; the datagram must be exactly one REBIND.
    pub fn decode(inner: &'a [u8]) -> Result<Self, LinkError> {
        let mut r = vn_types::Reader::new(inner);
        let m = |_| LinkError::Malformed;
        let plain: &[u8; ROUTE_TICKET_PLAINTEXT_BYTES] = r
            .read_slice(ROUTE_TICKET_PLAINTEXT_BYTES)
            .map_err(m)?
            .try_into()
            .map_err(|_| LinkError::Malformed)?;
        // A zero SessionId is refused here exactly as when the relay opens the ticket.
        let ticket = RouteTicket::from_wire(&vnr::RouteTicket::decode(plain))
            .map_err(|_| LinkError::Malformed)?;
        let keepalive_seq = r.read_u64().map_err(m)?;
        let rebind_id = r.read_u64().map_err(m)?;
        let datagram = r.read_slice(REBIND_LEN).map_err(m)?;
        r.finish().map_err(m)?;
        Ok(Self {
            ticket,
            keepalive_seq,
            rebind_id,
            datagram,
        })
    }
}

const _: () = assert!(REBIND_INNER_FIXED + REBIND_LEN + HEADER_LEN + TAG_LEN <= MAX_LINK_DATAGRAM);
const _: () = assert!(ROUTE_TICKET_LEN == 74);

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use vn_types::{SessionId, WorldId};

    fn pair() -> (LinkSealer, LinkOpener) {
        let key = LinkKey::from_bytes([3u8; 32]);
        (
            LinkSealer::new(&key, Direction::RelayToGateway, RelayId(5)),
            LinkOpener::new(&key, Direction::RelayToGateway, RelayId(5)),
        )
    }

    fn src() -> SocketAddr {
        "192.0.2.10:7000".parse().unwrap()
    }

    #[test]
    fn seal_open_roundtrip_v4_v6() {
        let (mut s, mut o) = pair();
        let mut buf = Vec::new();
        for addr in ["203.0.113.5:4000", "[2001:db8::7]:4001"] {
            let addr: SocketAddr = addr.parse().unwrap();
            s.seal(
                LinkKind::DataUp,
                ListenerSlot(2),
                0,
                Some(addr),
                b"hello",
                &mut buf,
            )
            .unwrap();
            assert_eq!(buf.len(), HEADER_LEN + 5 + TAG_LEN);
            let f = o.open(&buf, src()).unwrap();
            assert_eq!(f.inner, b"hello");
            assert_eq!(f.header.addr, Some(addr));
            assert_eq!(f.header.listener, ListenerSlot(2));
            assert_eq!(f.header.kind, LinkKind::DataUp);
        }
        assert_eq!(o.peer(), Some(src()));
    }

    #[test]
    fn tamper_replay_direction_and_peer() {
        let key = LinkKey::from_bytes([3u8; 32]);
        let (mut s, mut o) = pair();
        let mut buf = Vec::new();
        let client: SocketAddr = "203.0.113.5:4000".parse().unwrap();
        s.seal(
            LinkKind::DataUp,
            ListenerSlot(0),
            0,
            Some(client),
            b"x",
            &mut buf,
        )
        .unwrap();
        for i in 0..buf.len() {
            let mut bad = buf.clone();
            bad[i] ^= 0x10;
            let mut fresh = LinkOpener::new(&key, Direction::RelayToGateway, RelayId(5));
            assert!(fresh.open(&bad, src()).is_err(), "byte {i}");
        }
        assert!(o.open(&buf, src()).is_ok());
        assert_eq!(o.open(&buf, src()), Err(LinkError::Replay));
        // Same key, other direction: the nonce differs, so it does not verify.
        let mut down = LinkOpener::new(&key, Direction::GatewayToRelay, RelayId(5));
        assert_eq!(down.open(&buf, src()), Err(LinkError::Forged));
        // Other relay id.
        let mut other = LinkOpener::new(&key, Direction::RelayToGateway, RelayId(6));
        assert_eq!(other.open(&buf, src()), Err(LinkError::WrongPeer));
        // A gateway may not send DataUp in its own direction.
        let mut gs = LinkSealer::new(&key, Direction::GatewayToRelay, RelayId(5));
        gs.seal(
            LinkKind::DataUp,
            ListenerSlot(0),
            0,
            Some(client),
            b"x",
            &mut buf,
        )
        .unwrap();
        assert_eq!(down.open(&buf, src()), Err(LinkError::WrongPeer));
    }

    #[test]
    fn return_address_moves_only_on_higher_counter() {
        let (mut s, mut o) = pair();
        let a: SocketAddr = "192.0.2.1:1".parse().unwrap();
        let b: SocketAddr = "192.0.2.2:2".parse().unwrap();
        let mut f1 = Vec::new();
        let mut f2 = Vec::new();
        s.seal(LinkKind::KeepAlive, ListenerSlot(0), 0, None, &[], &mut f1)
            .unwrap();
        s.seal(LinkKind::KeepAlive, ListenerSlot(0), 0, None, &[], &mut f2)
            .unwrap();
        o.open(&f2, a).unwrap();
        assert_eq!(o.peer(), Some(a));
        // An older (but unseen, inside the window) counter is accepted but does not move the address.
        o.open(&f1, b).unwrap();
        assert_eq!(o.peer(), Some(a));
    }

    #[test]
    fn replay_window_edges() {
        let mut w = ReplayWindow::new();
        assert!(!w.check(0));
        w.accept(1);
        w.accept(2000);
        assert!(!w.check(2000));
        assert!(!w.check(976), "outside the window");
        assert!(w.check(977));
        w.accept(977);
        assert!(!w.check(977));
        w.accept(5000);
        assert!(w.check(4999));
        assert!(!w.check(2000));
    }

    #[test]
    fn rebind_inner_roundtrip() {
        let t = RouteTicket {
            world_id: WorldId::new(1),
            gateway_id: NodeId::new(2),
            session_id: SessionId::new(3).unwrap(),
            conn_tag: 4,
            generation: 5,
            expiry_unix_s: 6,
        };
        let dg = [9u8; REBIND_LEN];
        let inner = RebindInner {
            ticket: t,
            keepalive_seq: 7,
            rebind_id: 8,
            datagram: &dg,
        };
        let mut buf = Vec::new();
        inner.encode(&mut buf);
        assert_eq!(buf.len(), REBIND_INNER_FIXED + REBIND_LEN);
        assert_eq!(RebindInner::decode(&buf), Ok(inner));
        assert_eq!(
            RebindInner::decode(&buf[..buf.len() - 1]),
            Err(LinkError::Malformed)
        );
        // The ticket part is byte-identical to the `vn-proto` plaintext the gateway's `vn-net` seals.
        assert_eq!(
            buf.get(..ROUTE_TICKET_PLAINTEXT_BYTES),
            Some(&t.to_wire().encode()[..])
        );
        // A zero SessionId never decodes, even inside an authenticated link frame.
        let mut zero = buf.clone();
        zero[12..20].fill(0);
        assert_eq!(RebindInner::decode(&zero), Err(LinkError::Malformed));
    }

    proptest! {
        #[test]
        fn open_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..1400)) {
            let key = LinkKey::from_bytes([3u8; 32]);
            let mut o = LinkOpener::new(&key, Direction::RelayToGateway, RelayId(5));
            let _ = o.open(&bytes, "192.0.2.1:1".parse().unwrap());
            let _ = RebindInner::decode(&bytes);
        }

        #[test]
        fn window_never_accepts_twice(ctrs in proptest::collection::vec(1u64..5000, 1..400)) {
            let mut w = ReplayWindow::new();
            let mut seen = std::collections::HashSet::new();
            for c in ctrs {
                if w.check(c) {
                    prop_assert!(seen.insert(c), "accepted {} twice", c);
                    w.accept(c);
                }
            }
        }
    }
}
