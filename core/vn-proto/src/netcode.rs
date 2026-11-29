// SPDX-License-Identifier: MIT OR Apache-2.0
//! netcode 1.03 byte layouts (ADR-0002 rev 4 §D1 "netcode 1.03 exactly", F1).
//!
//! Source of every layout below: netcode `STANDARD.md` 1.03 [CONFIRMED](
//! https://github.com/mas-bandwidth/netcode/blob/main/STANDARD.md, 2026-11-29). All integers are little-endian.
//! This module is pure layout: sealing and opening (XChaCha20-Poly1305, ChaCha20-Poly1305, HChaCha20) live in
//! `vn-net`, so this crate carries no crypto dependency.
//!
//! | Item | Bytes |
//! |---|---|
//! | connect token (public + private) | 2,048 |
//! | encrypted private connect token (1,008 sealed + 16 tag) | 1,024 |
//! | connection request (unencrypted) | 1,086 |
//! | challenge token (284 sealed + 16 tag) | 300 |
//! | encrypted packet | prefix 1 + sequence 1-8 + server nonce 0/8 + data + tag 16 |

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use vn_types::{Reader, Writer};

use crate::error::ProtoError;
use crate::version::NETCODE_VERSION_INFO;

/// Length of the version info string.
pub const VERSION_INFO_BYTES: usize = 13;
/// Size of a whole connect token.
pub const CONNECT_TOKEN_BYTES: usize = 2048;
/// Size of the encrypted private connect token, including its tag.
pub const CONNECT_TOKEN_PRIVATE_BYTES: usize = 1024;
/// Size of the sealed region of the private connect token (`1024 − 16`).
pub const CONNECT_TOKEN_PRIVATE_PLAINTEXT_BYTES: usize = CONNECT_TOKEN_PRIVATE_BYTES - MAC_BYTES;
/// XChaCha20 nonce size of the connect token.
pub const CONNECT_TOKEN_NONCE_BYTES: usize = 24;
/// Symmetric key size.
pub const KEY_BYTES: usize = 32;
/// Poly1305 tag size.
pub const MAC_BYTES: usize = 16;
/// User data carried in the private connect token and the challenge token.
pub const USER_DATA_BYTES: usize = 256;
/// Size of an encrypted challenge token, including its tag.
pub const CHALLENGE_TOKEN_BYTES: usize = 300;
/// Size of the sealed region of a challenge token (`300 − 16`).
pub const CHALLENGE_TOKEN_PLAINTEXT_BYTES: usize = CHALLENGE_TOKEN_BYTES - MAC_BYTES;
/// Size of a connection request packet.
pub const CONNECTION_REQUEST_BYTES: usize = 1086;
/// Size of the client salt (netcode 1.03).
pub const CLIENT_SALT_BYTES: usize = 8;
/// Size of the server nonce (netcode 1.03).
pub const SERVER_NONCE_BYTES: usize = 8;
/// Maximum payload of a connection payload packet.
pub const MAX_PAYLOAD_BYTES: usize = 1200;
/// Maximum number of server addresses in a connect token.
pub const MAX_SERVER_ADDRESSES: usize = 32;
/// Smallest encrypted packet that can possibly be valid.
pub const MIN_ENCRYPTED_PACKET_BYTES: usize = 18;
/// Largest datagram of the protocol: a full payload packet (`1 + 8 + 1200 + 16`), ≤ 1,280 with IPv6/UDP (§D5).
pub const MAX_DATAGRAM_BYTES: usize = 1 + 8 + MAX_PAYLOAD_BYTES + MAC_BYTES;
/// Size of the challenge and response packet bodies (`challenge token sequence u64` + encrypted token).
pub const CHALLENGE_BODY_BYTES: usize = 8 + CHALLENGE_TOKEN_BYTES;
/// Size of the keep-alive body.
pub const KEEP_ALIVE_BODY_BYTES: usize = 8;
/// Maximum associated data length (packet types 1 and 2).
pub const MAX_ASSOCIATED_DATA_BYTES: usize = VERSION_INFO_BYTES + 8 + 1 + SERVER_NONCE_BYTES;

/// A netcode packet type: the low nibble of the prefix byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketType {
    /// 0: connection request (unencrypted, 1,086 B).
    ConnectionRequest = 0,
    /// 1: connection denied.
    ConnectionDenied = 1,
    /// 2: connection challenge.
    ConnectionChallenge = 2,
    /// 3: connection response.
    ConnectionResponse = 3,
    /// 4: keep-alive.
    KeepAlive = 4,
    /// 5: payload.
    Payload = 5,
    /// 6: disconnect.
    Disconnect = 6,
}

impl PacketType {
    /// Parses a packet type nibble; values ≥ 7 are invalid.
    pub const fn from_nibble(n: u8) -> Result<Self, ProtoError> {
        Ok(match n {
            0 => PacketType::ConnectionRequest,
            1 => PacketType::ConnectionDenied,
            2 => PacketType::ConnectionChallenge,
            3 => PacketType::ConnectionResponse,
            4 => PacketType::KeepAlive,
            5 => PacketType::Payload,
            6 => PacketType::Disconnect,
            other => return Err(ProtoError::BadPacketType(other)),
        })
    }

    /// True for the types whose header carries the 8-byte server nonce (1 and 2).
    pub const fn has_server_nonce(self) -> bool {
        matches!(
            self,
            PacketType::ConnectionDenied | PacketType::ConnectionChallenge
        )
    }

    /// True for the types covered by replay protection (keep-alive, payload, disconnect).
    pub const fn is_replay_protected(self) -> bool {
        matches!(
            self,
            PacketType::KeepAlive | PacketType::Payload | PacketType::Disconnect
        )
    }

    /// Allowed decrypted body size `(min, max)` for the type.
    pub const fn body_len_range(self) -> (usize, usize) {
        match self {
            PacketType::ConnectionRequest => (0, 0),
            PacketType::ConnectionDenied | PacketType::Disconnect => (0, 0),
            PacketType::ConnectionChallenge | PacketType::ConnectionResponse => {
                (CHALLENGE_BODY_BYTES, CHALLENGE_BODY_BYTES)
            }
            PacketType::KeepAlive => (KEEP_ALIVE_BODY_BYTES, KEEP_ALIVE_BODY_BYTES),
            PacketType::Payload => (1, MAX_PAYLOAD_BYTES),
        }
    }
}

/// Which side reads the packet; each side ignores some types (netcode 1.03 "Reading Encrypted Packets").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Receiver {
    /// A dedicated server (our gateway): accepts request, response, keep-alive, payload, disconnect.
    Server,
    /// A client: accepts denied, challenge, keep-alive, payload, disconnect.
    Client,
}

impl Receiver {
    /// True when this receiver processes packets of type `t` at all.
    pub const fn accepts(self, t: PacketType) -> bool {
        match self {
            Receiver::Server => !matches!(
                t,
                PacketType::ConnectionDenied | PacketType::ConnectionChallenge
            ),
            Receiver::Client => !matches!(
                t,
                PacketType::ConnectionRequest | PacketType::ConnectionResponse
            ),
        }
    }
}

/// Number of bytes the sequence number takes on the wire: high zero bytes omitted, at least one.
pub const fn sequence_bytes(sequence: u64) -> u8 {
    let zero_bytes = (sequence.leading_zeros() >> 3) as u8;
    let n = 8u8.saturating_sub(zero_bytes);
    if n == 0 { 1 } else { n }
}

/// The prefix byte `(num_sequence_bytes << 4) | packet_type`.
pub const fn prefix_byte(t: PacketType, sequence: u64) -> u8 {
    (sequence_bytes(sequence) << 4) | (t as u8)
}

/// The 96-bit AEAD nonce of a packet or challenge token: four zero bytes, then the sequence little-endian.
pub fn sequence_nonce(sequence: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    let (_, tail) = n.split_at_mut(4);
    tail.copy_from_slice(&sequence.to_le_bytes());
    n
}

/// Associated data of an encrypted packet: version info, protocol id, prefix byte and, for types 1 and 2, the
/// server nonce (22 or 30 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssociatedData {
    buf: [u8; MAX_ASSOCIATED_DATA_BYTES],
    len: usize,
}

impl AssociatedData {
    /// Builds the associated data for a packet.
    pub fn new(
        protocol_id: u64,
        prefix: u8,
        server_nonce: Option<&[u8; SERVER_NONCE_BYTES]>,
    ) -> Self {
        let mut buf = [0u8; MAX_ASSOCIATED_DATA_BYTES];
        let (version, rest) = buf.split_at_mut(VERSION_INFO_BYTES);
        version.copy_from_slice(&NETCODE_VERSION_INFO);
        let (pid, rest) = rest.split_at_mut(8);
        pid.copy_from_slice(&protocol_id.to_le_bytes());
        let (pfx, nonce) = rest.split_at_mut(1);
        pfx.copy_from_slice(&[prefix]);
        let len = match server_nonce {
            Some(sn) => {
                nonce.copy_from_slice(sn);
                MAX_ASSOCIATED_DATA_BYTES
            }
            None => VERSION_INFO_BYTES + 8 + 1,
        };
        Self { buf, len }
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&self.buf)
    }
}

/// Associated data of the private connect token: version info, protocol id, expire timestamp (29 bytes).
pub fn private_token_associated_data(protocol_id: u64, expire_timestamp: u64) -> [u8; 29] {
    let mut ad = [0u8; 29];
    let (version, rest) = ad.split_at_mut(VERSION_INFO_BYTES);
    version.copy_from_slice(&NETCODE_VERSION_INFO);
    let (pid, exp) = rest.split_at_mut(8);
    pid.copy_from_slice(&protocol_id.to_le_bytes());
    exp.copy_from_slice(&expire_timestamp.to_le_bytes());
    ad
}

/// The parsed, still-encrypted form of a packet of type ≥ 1. Produced only after every check that precedes the
/// replay test and the decrypt in netcode 1.03 "Reading Encrypted Packets".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptedPacket<'a> {
    /// The prefix byte (part of the associated data).
    pub prefix: u8,
    /// Packet type.
    pub packet_type: PacketType,
    /// Sequence number (never `u64::MAX`).
    pub sequence: u64,
    /// Server nonce of types 1 and 2.
    pub server_nonce: Option<[u8; SERVER_NONCE_BYTES]>,
    /// Encrypted per-packet data.
    pub ciphertext: &'a [u8],
    /// Poly1305 tag.
    pub tag: [u8; MAC_BYTES],
}

impl EncryptedPacket<'_> {
    /// The associated data for this packet.
    pub fn associated_data(&self, protocol_id: u64) -> AssociatedData {
        AssociatedData::new(protocol_id, self.prefix, self.server_nonce.as_ref())
    }
}

/// Parses the clear header of an encrypted packet, in the netcode 1.03 order: size ≥ 18, type < 7, receiver
/// filter, sequence bytes in `[1, 8]`, minimum size for the type, sequence ≠ `2^64 − 1`. Also refuses datagrams
/// above [`MAX_DATAGRAM_BYTES`] and bodies whose size cannot match the type (an early form of the post-decrypt
/// size check; AEAD preserves length, so the outcome is identical and cheaper).
pub fn parse_encrypted(buf: &[u8], receiver: Receiver) -> Result<EncryptedPacket<'_>, ProtoError> {
    if buf.len() < MIN_ENCRYPTED_PACKET_BYTES || buf.len() > MAX_DATAGRAM_BYTES {
        return Err(ProtoError::BadSize {
            what: "encrypted packet",
            len: buf.len(),
        });
    }
    let (&prefix, rest) = buf.split_first().ok_or(ProtoError::BadSize {
        what: "encrypted packet",
        len: 0,
    })?;
    let packet_type = PacketType::from_nibble(prefix & 0x0F)?;
    if packet_type == PacketType::ConnectionRequest {
        // The request is recognised only by a whole zero prefix byte; type 0 with sequence bits is garbage.
        return Err(ProtoError::BadPacketType(0));
    }
    if !receiver.accepts(packet_type) {
        return Err(ProtoError::WrongReceiver(packet_type as u8));
    }
    let seq_bytes = prefix >> 4;
    if !(1..=8).contains(&seq_bytes) {
        return Err(ProtoError::BadSequenceBytes(seq_bytes));
    }
    let seq_len = usize::from(seq_bytes);
    let nonce_len = if packet_type.has_server_nonce() {
        SERVER_NONCE_BYTES
    } else {
        0
    };
    let header = seq_len.saturating_add(nonce_len);
    if rest.len() < header.saturating_add(MAC_BYTES) {
        return Err(ProtoError::BadSize {
            what: "encrypted packet",
            len: buf.len(),
        });
    }
    let (seq_raw, rest) = rest.split_at_checked(seq_len).ok_or(ProtoError::BadSize {
        what: "sequence",
        len: buf.len(),
    })?;
    let mut seq_le = [0u8; 8];
    for (dst, src) in seq_le.iter_mut().zip(seq_raw) {
        *dst = *src;
    }
    let sequence = u64::from_le_bytes(seq_le);
    if sequence == u64::MAX {
        return Err(ProtoError::ReservedSequence);
    }
    let (server_nonce, rest) = if packet_type.has_server_nonce() {
        let (sn, rest) =
            rest.split_first_chunk::<SERVER_NONCE_BYTES>()
                .ok_or(ProtoError::BadSize {
                    what: "server nonce",
                    len: buf.len(),
                })?;
        (Some(*sn), rest)
    } else {
        (None, rest)
    };
    let (ciphertext, tag) = rest
        .split_last_chunk::<MAC_BYTES>()
        .ok_or(ProtoError::BadSize {
            what: "tag",
            len: buf.len(),
        })?;
    let (min, max) = packet_type.body_len_range();
    if ciphertext.len() < min || ciphertext.len() > max {
        return Err(ProtoError::BadSize {
            what: "packet body",
            len: ciphertext.len(),
        });
    }
    Ok(EncryptedPacket {
        prefix,
        packet_type,
        sequence,
        server_nonce,
        ciphertext,
        tag: *tag,
    })
}

/// Writes the clear header of an encrypted packet (prefix, sequence, optional server nonce) and returns the
/// prefix byte. The caller appends the sealed body and the tag.
pub fn write_encrypted_header(
    out: &mut Vec<u8>,
    packet_type: PacketType,
    sequence: u64,
    server_nonce: Option<&[u8; SERVER_NONCE_BYTES]>,
) -> u8 {
    let prefix = prefix_byte(packet_type, sequence);
    out.push(prefix);
    let le = sequence.to_le_bytes();
    out.extend_from_slice(
        le.get(..usize::from(sequence_bytes(sequence)))
            .unwrap_or(&le),
    );
    if let Some(sn) = server_nonce {
        out.extend_from_slice(sn);
    }
    prefix
}

// ---------------------------------------------------------------------------------------------------------------
// Connection request (packet type 0)
// ---------------------------------------------------------------------------------------------------------------

/// A borrowed connection request (1,086 bytes, prefix 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionRequest<'a> {
    /// Version info as found on the wire (checked equal to `"NETCODE 1.03\0"` by [`parse_connection_request`]).
    pub version_info: &'a [u8; VERSION_INFO_BYTES],
    /// Protocol id in clear (bound by the private token's associated data).
    pub protocol_id: u64,
    /// Connect token expire timestamp (unix seconds).
    pub expire_timestamp: u64,
    /// The connect token's XChaCha20 nonce.
    pub token_nonce: &'a [u8; CONNECT_TOKEN_NONCE_BYTES],
    /// The encrypted private connect token (1,008 sealed bytes and the tag).
    pub encrypted_private: &'a [u8; CONNECT_TOKEN_PRIVATE_BYTES],
    /// The client salt of this attempt.
    pub client_salt: [u8; CLIENT_SALT_BYTES],
}

/// Parses a connection request: exact size, prefix byte 0, version info and protocol id. Expiry checks need a
/// clock and belong to the server.
pub fn parse_connection_request(
    buf: &[u8],
    protocol_id: u64,
) -> Result<ConnectionRequest<'_>, ProtoError> {
    let buf: &[u8; CONNECTION_REQUEST_BYTES] = buf.try_into().map_err(|_| ProtoError::BadSize {
        what: "connection request",
        len: buf.len(),
    })?;
    let (&prefix, rest) = buf.split_first().ok_or(ProtoError::BadSize {
        what: "connection request",
        len: 0,
    })?;
    if prefix != 0 {
        return Err(ProtoError::BadPacketType(prefix & 0x0F));
    }
    let (version_info, rest) = split_array::<VERSION_INFO_BYTES>(rest, "version info")?;
    if version_info != &NETCODE_VERSION_INFO {
        return Err(ProtoError::VersionMismatch);
    }
    let (pid, rest) = split_array::<8>(rest, "protocol id")?;
    let wire_pid = u64::from_le_bytes(*pid);
    if wire_pid != protocol_id {
        return Err(ProtoError::ProtocolMismatch);
    }
    let (exp, rest) = split_array::<8>(rest, "expire timestamp")?;
    let (token_nonce, rest) = split_array::<CONNECT_TOKEN_NONCE_BYTES>(rest, "token nonce")?;
    let (encrypted_private, rest) =
        split_array::<CONNECT_TOKEN_PRIVATE_BYTES>(rest, "private token")?;
    let salt: &[u8; CLIENT_SALT_BYTES] = rest.try_into().map_err(|_| ProtoError::BadSize {
        what: "client salt",
        len: rest.len(),
    })?;
    Ok(ConnectionRequest {
        version_info,
        protocol_id: wire_pid,
        expire_timestamp: u64::from_le_bytes(*exp),
        token_nonce,
        encrypted_private,
        client_salt: *salt,
    })
}

/// Writes a connection request.
pub fn write_connection_request(
    protocol_id: u64,
    expire_timestamp: u64,
    token_nonce: &[u8; CONNECT_TOKEN_NONCE_BYTES],
    encrypted_private: &[u8; CONNECT_TOKEN_PRIVATE_BYTES],
    client_salt: &[u8; CLIENT_SALT_BYTES],
) -> [u8; CONNECTION_REQUEST_BYTES] {
    let mut out = [0u8; CONNECTION_REQUEST_BYTES];
    let rest = out.as_mut_slice();
    let (_prefix, rest) = rest.split_at_mut(1);
    let (v, rest) = rest.split_at_mut(VERSION_INFO_BYTES);
    v.copy_from_slice(&NETCODE_VERSION_INFO);
    let (p, rest) = rest.split_at_mut(8);
    p.copy_from_slice(&protocol_id.to_le_bytes());
    let (e, rest) = rest.split_at_mut(8);
    e.copy_from_slice(&expire_timestamp.to_le_bytes());
    let (n, rest) = rest.split_at_mut(CONNECT_TOKEN_NONCE_BYTES);
    n.copy_from_slice(token_nonce);
    let (t, rest) = rest.split_at_mut(CONNECT_TOKEN_PRIVATE_BYTES);
    t.copy_from_slice(encrypted_private);
    rest.copy_from_slice(client_salt);
    out
}

fn split_array<'a, const N: usize>(
    buf: &'a [u8],
    what: &'static str,
) -> Result<(&'a [u8; N], &'a [u8]), ProtoError> {
    buf.split_first_chunk::<N>().ok_or(ProtoError::BadSize {
        what,
        len: buf.len(),
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Server addresses
// ---------------------------------------------------------------------------------------------------------------

/// The server address list of a connect token: 1 to 32 IPv4 or IPv6 socket addresses.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AddressList(Vec<SocketAddr>);

impl AddressList {
    /// Validates the count (1..=32).
    pub fn new(addrs: Vec<SocketAddr>) -> Result<Self, ProtoError> {
        if addrs.is_empty() || addrs.len() > MAX_SERVER_ADDRESSES {
            return Err(ProtoError::Invalid("server address count"));
        }
        Ok(Self(addrs))
    }

    /// The addresses in token order (index *j* is token address *j*, ADR-0002 §D2.3).
    pub fn as_slice(&self) -> &[SocketAddr] {
        &self.0
    }

    /// Index of `addr` in the list.
    pub fn position(&self, addr: &SocketAddr) -> Option<usize> {
        self.0.iter().position(|a| a == addr)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), ProtoError> {
        w.write_u32(
            u32::try_from(self.0.len()).map_err(|_| ProtoError::Invalid("address count"))?,
        )?;
        for addr in &self.0 {
            match addr.ip() {
                IpAddr::V4(ip) => {
                    w.write_u8(1)?;
                    w.write_raw(&ip.octets())?;
                }
                IpAddr::V6(ip) => {
                    w.write_u8(2)?;
                    for seg in ip.segments() {
                        w.write_u16(seg)?;
                    }
                }
            }
            w.write_u16(addr.port())?;
        }
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        let n = r.read_u32()?;
        let n = usize::try_from(n).map_err(|_| ProtoError::Invalid("server address count"))?;
        if n == 0 || n > MAX_SERVER_ADDRESSES {
            return Err(ProtoError::Invalid("server address count"));
        }
        let mut addrs = Vec::with_capacity(n);
        for _ in 0..n {
            let ip = match r.read_u8()? {
                1 => IpAddr::V4(Ipv4Addr::from(r.read_array::<4>()?)),
                2 => {
                    let mut segs = [0u16; 8];
                    for s in &mut segs {
                        *s = r.read_u16()?;
                    }
                    IpAddr::V6(Ipv6Addr::from(segs))
                }
                _ => return Err(ProtoError::Invalid("server address type")),
            };
            let port = r.read_u16()?;
            addrs.push(SocketAddr::new(ip, port));
        }
        Ok(Self(addrs))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Private connect token
// ---------------------------------------------------------------------------------------------------------------

/// The private connect token before sealing (netcode 1.03 "Connect Token").
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateConnectToken {
    /// Globally unique client id; ViNetwork puts the SessionId here (ADR-0002 §D3).
    pub client_id: u64,
    /// Timeout in seconds; negative disables the timeout (dev only; servers refuse it by default).
    pub timeout_seconds: i32,
    /// Server addresses (for ViNetwork: the account's relay subset, T6).
    pub server_addresses: AddressList,
    /// Root key client → server (never encrypts packets directly in 1.03).
    pub client_to_server_key: [u8; KEY_BYTES],
    /// Root key server → client.
    pub server_to_client_key: [u8; KEY_BYTES],
    /// Application user data (ViNetwork layout: [`crate::netcode::VnUserData`]).
    pub user_data: [u8; USER_DATA_BYTES],
}

/// Keys and user data are secret: print only the client id and addresses.
impl core::fmt::Debug for PrivateConnectToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateConnectToken")
            .field("client_id", &self.client_id)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("server_addresses", &self.server_addresses)
            .finish_non_exhaustive()
    }
}

impl PrivateConnectToken {
    /// Encodes into the 1,024-byte buffer: the plaintext in the first 1,008 bytes (zero padded) and 16 zero bytes
    /// where the tag goes after sealing.
    pub fn encode(&self) -> Result<[u8; CONNECT_TOKEN_PRIVATE_BYTES], ProtoError> {
        let mut w = Writer::new(CONNECT_TOKEN_PRIVATE_PLAINTEXT_BYTES);
        w.write_u64(self.client_id)?;
        w.write_i32(self.timeout_seconds)?;
        self.server_addresses.encode(&mut w)?;
        w.write_raw(&self.client_to_server_key)?;
        w.write_raw(&self.server_to_client_key)?;
        w.write_raw(&self.user_data)?;
        let mut out = [0u8; CONNECT_TOKEN_PRIVATE_BYTES];
        copy_prefix(&mut out, w.as_slice());
        Ok(out)
    }

    /// Decodes the 1,008 opened bytes. Padding must be zero.
    pub fn decode(plain: &[u8; CONNECT_TOKEN_PRIVATE_PLAINTEXT_BYTES]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(plain);
        let client_id = r.read_u64()?;
        let timeout_seconds = r.read_i32()?;
        let server_addresses = AddressList::decode(&mut r)?;
        let client_to_server_key = r.read_array::<KEY_BYTES>()?;
        let server_to_client_key = r.read_array::<KEY_BYTES>()?;
        let user_data = r.read_array::<USER_DATA_BYTES>()?;
        let pad = r.read_slice(r.remaining())?;
        if pad.iter().any(|&b| b != 0) {
            return Err(ProtoError::NonZeroPadding("private connect token"));
        }
        Ok(Self {
            client_id,
            timeout_seconds,
            server_addresses,
            client_to_server_key,
            server_to_client_key,
            user_data,
        })
    }
}

fn copy_prefix(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d = *s;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Public connect token (2,048 bytes, handed to the client over HTTPS)
// ---------------------------------------------------------------------------------------------------------------

/// A whole connect token (public and encrypted private part).
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectToken {
    /// Protocol id.
    pub protocol_id: u64,
    /// Creation time (unix seconds).
    pub create_timestamp: u64,
    /// Expiry (unix seconds).
    pub expire_timestamp: u64,
    /// XChaCha20 nonce of the private part.
    pub nonce: [u8; CONNECT_TOKEN_NONCE_BYTES],
    /// The encrypted private part.
    pub encrypted_private: [u8; CONNECT_TOKEN_PRIVATE_BYTES],
    /// Timeout in seconds.
    pub timeout_seconds: i32,
    /// Server addresses in clear (the client tries them in order).
    pub server_addresses: AddressList,
    /// Root key client → server.
    pub client_to_server_key: [u8; KEY_BYTES],
    /// Root key server → client.
    pub server_to_client_key: [u8; KEY_BYTES],
}

/// Keys are secret: print only the public fields.
impl core::fmt::Debug for ConnectToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnectToken")
            .field("protocol_id", &format_args!("{:#018x}", self.protocol_id))
            .field("create_timestamp", &self.create_timestamp)
            .field("expire_timestamp", &self.expire_timestamp)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("server_addresses", &self.server_addresses)
            .finish_non_exhaustive()
    }
}

impl ConnectToken {
    /// Encodes into the fixed 2,048-byte form.
    pub fn encode(&self) -> Result<[u8; CONNECT_TOKEN_BYTES], ProtoError> {
        let mut w = Writer::new(CONNECT_TOKEN_BYTES);
        w.write_raw(&NETCODE_VERSION_INFO)?;
        w.write_u64(self.protocol_id)?;
        w.write_u64(self.create_timestamp)?;
        w.write_u64(self.expire_timestamp)?;
        w.write_raw(&self.nonce)?;
        w.write_raw(&self.encrypted_private)?;
        w.write_i32(self.timeout_seconds)?;
        self.server_addresses.encode(&mut w)?;
        w.write_raw(&self.client_to_server_key)?;
        w.write_raw(&self.server_to_client_key)?;
        let mut out = [0u8; CONNECT_TOKEN_BYTES];
        copy_prefix(&mut out, w.as_slice());
        Ok(out)
    }

    /// Decodes and validates a connect token (netcode client checks: version, 1..=32 addresses of type 1 or 2,
    /// create ≤ expire, zero padding).
    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        if buf.len() != CONNECT_TOKEN_BYTES {
            return Err(ProtoError::BadSize {
                what: "connect token",
                len: buf.len(),
            });
        }
        let mut r = Reader::new(buf);
        if r.read_array::<VERSION_INFO_BYTES>()? != NETCODE_VERSION_INFO {
            return Err(ProtoError::VersionMismatch);
        }
        let protocol_id = r.read_u64()?;
        let create_timestamp = r.read_u64()?;
        let expire_timestamp = r.read_u64()?;
        if create_timestamp > expire_timestamp {
            return Err(ProtoError::Invalid("connect token timestamps"));
        }
        let nonce = r.read_array::<CONNECT_TOKEN_NONCE_BYTES>()?;
        let encrypted_private = r.read_array::<CONNECT_TOKEN_PRIVATE_BYTES>()?;
        let timeout_seconds = r.read_i32()?;
        let server_addresses = AddressList::decode(&mut r)?;
        let client_to_server_key = r.read_array::<KEY_BYTES>()?;
        let server_to_client_key = r.read_array::<KEY_BYTES>()?;
        let pad = r.read_slice(r.remaining())?;
        if pad.iter().any(|&b| b != 0) {
            return Err(ProtoError::NonZeroPadding("connect token"));
        }
        Ok(Self {
            protocol_id,
            create_timestamp,
            expire_timestamp,
            nonce,
            encrypted_private,
            timeout_seconds,
            server_addresses,
            client_to_server_key,
            server_to_client_key,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Challenge token, challenge/response body, keep-alive body
// ---------------------------------------------------------------------------------------------------------------

/// The challenge token before sealing: client id and user data, zero padded to 300 bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ChallengeToken {
    /// Client id from the private connect token.
    pub client_id: u64,
    /// User data from the private connect token.
    pub user_data: [u8; USER_DATA_BYTES],
}

impl core::fmt::Debug for ChallengeToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChallengeToken")
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl ChallengeToken {
    /// Encodes into the 300-byte buffer (284 plaintext bytes, 16 zero bytes for the tag).
    pub fn encode(&self) -> [u8; CHALLENGE_TOKEN_BYTES] {
        let mut out = [0u8; CHALLENGE_TOKEN_BYTES];
        let (id, rest) = out.split_at_mut(8);
        id.copy_from_slice(&self.client_id.to_le_bytes());
        copy_prefix(rest, &self.user_data);
        out
    }

    /// Decodes the 284 opened bytes. Padding must be zero.
    pub fn decode(plain: &[u8; CHALLENGE_TOKEN_PLAINTEXT_BYTES]) -> Result<Self, ProtoError> {
        let (id, rest) = split_array::<8>(plain, "challenge token")?;
        let (ud, pad) = split_array::<USER_DATA_BYTES>(rest, "challenge token")?;
        if pad.iter().any(|&b| b != 0) {
            return Err(ProtoError::NonZeroPadding("challenge token"));
        }
        Ok(Self {
            client_id: u64::from_le_bytes(*id),
            user_data: *ud,
        })
    }
}

/// Body of the challenge (2) and response (3) packets: `challenge token sequence u64` + encrypted token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeBody {
    /// Sequence used as the challenge token's nonce.
    pub token_sequence: u64,
    /// The sealed challenge token.
    pub encrypted_token: [u8; CHALLENGE_TOKEN_BYTES],
}

impl ChallengeBody {
    /// Encodes the 308-byte body.
    pub fn encode(&self) -> [u8; CHALLENGE_BODY_BYTES] {
        let mut out = [0u8; CHALLENGE_BODY_BYTES];
        let (seq, tok) = out.split_at_mut(8);
        seq.copy_from_slice(&self.token_sequence.to_le_bytes());
        tok.copy_from_slice(&self.encrypted_token);
        out
    }

    /// Decodes a 308-byte body.
    pub fn decode(body: &[u8]) -> Result<Self, ProtoError> {
        let body: &[u8; CHALLENGE_BODY_BYTES] =
            body.try_into().map_err(|_| ProtoError::BadSize {
                what: "challenge body",
                len: body.len(),
            })?;
        let (seq, tok) = split_array::<8>(body, "challenge body")?;
        let tok: &[u8; CHALLENGE_TOKEN_BYTES] =
            tok.try_into().map_err(|_| ProtoError::BadSize {
                what: "challenge body",
                len: tok.len(),
            })?;
        Ok(Self {
            token_sequence: u64::from_le_bytes(*seq),
            encrypted_token: *tok,
        })
    }
}

/// Body of the keep-alive packet (4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepAliveBody {
    /// The client's slot index.
    pub client_index: u32,
    /// Number of slots of the server.
    pub max_clients: u32,
}

impl KeepAliveBody {
    /// Encodes the 8-byte body.
    pub fn encode(&self) -> [u8; KEEP_ALIVE_BODY_BYTES] {
        let mut out = [0u8; KEEP_ALIVE_BODY_BYTES];
        let (a, b) = out.split_at_mut(4);
        a.copy_from_slice(&self.client_index.to_le_bytes());
        b.copy_from_slice(&self.max_clients.to_le_bytes());
        out
    }

    /// Decodes an 8-byte body; `max_clients ≥ 1` and `client_index < max_clients`.
    pub fn decode(body: &[u8]) -> Result<Self, ProtoError> {
        let body: &[u8; KEEP_ALIVE_BODY_BYTES] =
            body.try_into().map_err(|_| ProtoError::BadSize {
                what: "keep-alive body",
                len: body.len(),
            })?;
        let (a, b) = split_array::<4>(body, "keep-alive body")?;
        let client_index = u32::from_le_bytes(*a);
        let max_clients = u32::from_le_bytes(b.first_chunk::<4>().copied().unwrap_or([0; 4]));
        if max_clients == 0 || client_index >= max_clients {
            return Err(ProtoError::Invalid("keep-alive client index"));
        }
        Ok(Self {
            client_index,
            max_clients,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// ViNetwork user data layout (ADR-0002 §D3: world_id, session_id, proto_minor, group; no privileges, T4)
// ---------------------------------------------------------------------------------------------------------------

/// Magic and layout version of [`VnUserData`] (first four bytes of the 256-byte user data) [INVENTED]. Same
/// layout as the issuer's `vn-auth` `TokenUserData` (`server/vn-auth/src/token.rs`), so gateways decode what
/// `auth` seals.
pub const VN_USER_DATA_MAGIC: [u8; 4] = *b"VNU1";

/// The user data `auth` puts into every connect token. **No privileges, entitlements or account ids** (T4); the
/// gateway checks `Hello` against the `/join` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VnUserData {
    /// World the token is for.
    pub world_id: vn_types::WorldId,
    /// Session id (also the netcode client id).
    pub session_id: vn_types::SessionId,
    /// Protocol minor version the token was issued for.
    pub proto_minor: u16,
    /// Gateway group the token's key belongs to (T3) [INVENTED width u32].
    pub group: u32,
}

impl VnUserData {
    /// Encodes into the 256-byte user data: `"VNU1" | world_id u64 | session_id u64 | proto_minor u16 |
    /// group u32 | zero pad` [INVENTED layout, logged for `spec/net.md`].
    pub fn encode(&self) -> [u8; USER_DATA_BYTES] {
        let mut out = [0u8; USER_DATA_BYTES];
        let mut fields = [0u8; 26];
        let (v, rest) = fields.split_at_mut(4);
        v.copy_from_slice(&VN_USER_DATA_MAGIC);
        let (w, rest) = rest.split_at_mut(8);
        w.copy_from_slice(&self.world_id.get().to_le_bytes());
        let (s, rest) = rest.split_at_mut(8);
        s.copy_from_slice(&self.session_id.get().to_le_bytes());
        let (m, g) = rest.split_at_mut(2);
        m.copy_from_slice(&self.proto_minor.to_le_bytes());
        g.copy_from_slice(&self.group.to_le_bytes());
        copy_prefix(&mut out, &fields);
        out
    }

    /// Decodes and validates (magic, SessionId range, zero padding).
    pub fn decode(ud: &[u8; USER_DATA_BYTES]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(ud);
        if r.read_array::<4>()? != VN_USER_DATA_MAGIC {
            return Err(ProtoError::Invalid("user data magic"));
        }
        let world_id = vn_types::WorldId::new(r.read_u64()?);
        let session_id = vn_types::SessionId::new(r.read_u64()?)
            .map_err(|e| ProtoError::Decode(vn_types::DecodeError::InvalidId(e)))?;
        let proto_minor = r.read_u16()?;
        let group = r.read_u32()?;
        let pad = r.read_slice(r.remaining())?;
        if pad.iter().any(|&b| b != 0) {
            return Err(ProtoError::NonZeroPadding("user data"));
        }
        Ok(Self {
            world_id,
            session_id,
            proto_minor,
            group,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::PROTOCOL_ID;
    use proptest::prelude::*;

    fn addrs() -> AddressList {
        AddressList::new(vec![
            "127.0.0.1:40000".parse().unwrap(),
            "[2001:db8::1]:40001".parse().unwrap(),
        ])
        .unwrap()
    }

    #[test]
    fn sequence_bytes_matches_standard_example() {
        assert_eq!(sequence_bytes(0), 1);
        assert_eq!(sequence_bytes(1000), 2);
        assert_eq!(sequence_bytes(u64::MAX - 1), 8);
        assert_eq!(sequence_bytes(1 << 63), 8);
        let mut out = Vec::new();
        let prefix = write_encrypted_header(&mut out, PacketType::Payload, 1000, None);
        assert_eq!(prefix, 0x25);
        assert_eq!(out, vec![0x25, 0xE8, 0x03]);
    }

    #[test]
    fn nonce_layout() {
        let n = sequence_nonce(0x0102_0304_0506_0708);
        assert_eq!(n, [0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1]);
    }

    #[test]
    fn associated_data_lengths() {
        assert_eq!(
            AssociatedData::new(PROTOCOL_ID, 0x15, None)
                .as_bytes()
                .len(),
            22
        );
        let ad = AssociatedData::new(PROTOCOL_ID, 0x82, Some(&[9; 8]));
        assert_eq!(ad.as_bytes().len(), 30);
        assert_eq!(&ad.as_bytes()[..13], &NETCODE_VERSION_INFO);
        assert_eq!(ad.as_bytes()[21], 0x82);
        assert_eq!(&ad.as_bytes()[22..], &[9; 8]);
    }

    #[test]
    fn connection_request_round_trip_and_size() {
        let req = write_connection_request(PROTOCOL_ID, 77, &[1; 24], &[2; 1024], &[3; 8]);
        assert_eq!(req.len(), 1086);
        let v = parse_connection_request(&req, PROTOCOL_ID).unwrap();
        assert_eq!(v.expire_timestamp, 77);
        assert_eq!(v.client_salt, [3; 8]);
        assert_eq!(v.token_nonce, &[1; 24]);
        assert!(parse_connection_request(&req[..1085], PROTOCOL_ID).is_err());
        assert_eq!(
            parse_connection_request(&req, PROTOCOL_ID ^ 1),
            Err(ProtoError::ProtocolMismatch)
        );
        let mut bad = req;
        bad[5] ^= 1;
        assert_eq!(
            parse_connection_request(&bad, PROTOCOL_ID),
            Err(ProtoError::VersionMismatch)
        );
    }

    #[test]
    fn encrypted_header_rules() {
        // too small
        assert!(parse_encrypted(&[0x15; 17], Receiver::Server).is_err());
        // type 7+
        let mut p = vec![0x17u8; 40];
        assert_eq!(
            parse_encrypted(&p, Receiver::Server),
            Err(ProtoError::BadPacketType(7))
        );
        // server ignores challenge, client ignores response
        p[0] = 0x12;
        assert_eq!(
            parse_encrypted(&p, Receiver::Server),
            Err(ProtoError::WrongReceiver(2))
        );
        p[0] = 0x13;
        assert_eq!(
            parse_encrypted(&p, Receiver::Client),
            Err(ProtoError::WrongReceiver(3))
        );
        // sequence bytes 0 and 9
        p[0] = 0x05;
        assert_eq!(
            parse_encrypted(&p, Receiver::Server),
            Err(ProtoError::BadSequenceBytes(0))
        );
        p[0] = 0x95;
        assert_eq!(
            parse_encrypted(&p, Receiver::Server),
            Err(ProtoError::BadSequenceBytes(9))
        );
        // reserved sequence
        let mut q = vec![0x85u8];
        q.extend_from_slice(&u64::MAX.to_le_bytes());
        q.extend_from_slice(&[0; 20]);
        assert_eq!(
            parse_encrypted(&q, Receiver::Server),
            Err(ProtoError::ReservedSequence)
        );
        // a keep-alive must carry exactly 8 body bytes
        let mut k = Vec::new();
        write_encrypted_header(&mut k, PacketType::KeepAlive, 3, None);
        k.extend_from_slice(&[0; 8 + 16]);
        let v = parse_encrypted(&k, Receiver::Server).unwrap();
        assert_eq!(v.sequence, 3);
        assert_eq!(v.ciphertext.len(), 8);
        k.push(0);
        assert!(parse_encrypted(&k, Receiver::Server).is_err());
        // a denied packet carries the server nonce
        let mut d = Vec::new();
        write_encrypted_header(&mut d, PacketType::ConnectionDenied, 1 << 63, Some(&[7; 8]));
        d.extend_from_slice(&[0; 16]);
        let v = parse_encrypted(&d, Receiver::Client).unwrap();
        assert_eq!(v.server_nonce, Some([7; 8]));
        assert_eq!(v.sequence, 1 << 63);
        assert!(v.ciphertext.is_empty());
    }

    #[test]
    fn private_token_round_trip() {
        let t = PrivateConnectToken {
            client_id: 42,
            timeout_seconds: 10,
            server_addresses: addrs(),
            client_to_server_key: [1; 32],
            server_to_client_key: [2; 32],
            user_data: [3; 256],
        };
        let enc = t.encode().unwrap();
        assert_eq!(&enc[1008..], &[0; 16]);
        let plain: [u8; 1008] = enc[..1008].try_into().unwrap();
        assert_eq!(PrivateConnectToken::decode(&plain).unwrap(), t);
        let mut bad = plain;
        bad[1007] = 1;
        assert!(PrivateConnectToken::decode(&bad).is_err());
    }

    #[test]
    fn max_address_list_fits_private_token() {
        let v6: SocketAddr = "[2001:db8::ffff]:65535".parse().unwrap();
        let t = PrivateConnectToken {
            client_id: u64::MAX,
            timeout_seconds: -1,
            server_addresses: AddressList::new(vec![v6; 32]).unwrap(),
            client_to_server_key: [1; 32],
            server_to_client_key: [2; 32],
            user_data: [3; 256],
        };
        assert!(t.encode().is_ok());
        assert!(AddressList::new(vec![v6; 33]).is_err());
        assert!(AddressList::new(vec![]).is_err());
    }

    #[test]
    fn connect_token_round_trip() {
        let t = ConnectToken {
            protocol_id: PROTOCOL_ID,
            create_timestamp: 100,
            expire_timestamp: 130,
            nonce: [4; 24],
            encrypted_private: [5; 1024],
            timeout_seconds: 10,
            server_addresses: addrs(),
            client_to_server_key: [6; 32],
            server_to_client_key: [7; 32],
        };
        let enc = t.encode().unwrap();
        assert_eq!(ConnectToken::decode(&enc).unwrap(), t);
        let mut bad = t.clone();
        bad.create_timestamp = 200;
        assert!(ConnectToken::decode(&bad.encode().unwrap()).is_err());
    }

    #[test]
    fn ipv6_segments_are_little_endian_u16() {
        let t = ConnectToken {
            protocol_id: PROTOCOL_ID,
            create_timestamp: 0,
            expire_timestamp: 1,
            nonce: [0; 24],
            encrypted_private: [0; 1024],
            timeout_seconds: 10,
            server_addresses: AddressList::new(vec!["[2001:db8::1]:258".parse().unwrap()]).unwrap(),
            client_to_server_key: [0; 32],
            server_to_client_key: [0; 32],
        };
        let enc = t.encode().unwrap();
        let off = 13 + 8 + 8 + 8 + 24 + 1024 + 4 + 4;
        assert_eq!(enc[off], 2);
        assert_eq!(&enc[off + 1..off + 3], &[0x01, 0x20]);
        assert_eq!(&enc[off + 17..off + 19], &[0x02, 0x01]);
    }

    #[test]
    fn challenge_and_keepalive_bodies() {
        let c = ChallengeToken {
            client_id: 9,
            user_data: [1; 256],
        };
        let enc = c.encode();
        let plain: [u8; 284] = enc[..284].try_into().unwrap();
        assert_eq!(ChallengeToken::decode(&plain).unwrap(), c);
        let b = ChallengeBody {
            token_sequence: 5,
            encrypted_token: enc,
        };
        assert_eq!(ChallengeBody::decode(&b.encode()).unwrap(), b);
        let k = KeepAliveBody {
            client_index: 3,
            max_clients: 4,
        };
        assert_eq!(KeepAliveBody::decode(&k.encode()).unwrap(), k);
        assert!(
            KeepAliveBody::decode(
                &KeepAliveBody {
                    client_index: 4,
                    max_clients: 4
                }
                .encode()
            )
            .is_err()
        );
    }

    #[test]
    fn user_data_round_trip() {
        let u = VnUserData {
            world_id: vn_types::WorldId::new(0xDEAD_BEEF),
            session_id: vn_types::SessionId::new(77).unwrap(),
            proto_minor: 0,
            group: 2,
        };
        assert_eq!(VnUserData::decode(&u.encode()).unwrap(), u);
        let enc = u.encode();
        assert_eq!(&enc[..4], b"VNU1");
        assert_eq!(&enc[4..12], &0xDEAD_BEEFu64.to_le_bytes());
        assert_eq!(&enc[12..20], &77u64.to_le_bytes());
        let mut bad = enc;
        bad[12] = 0; // session id 77 -> 0
        assert!(VnUserData::decode(&bad).is_err());
        let mut bad = enc;
        bad[0] = b'X';
        assert!(VnUserData::decode(&bad).is_err());
        let mut bad = enc;
        bad[255] = 1;
        assert!(VnUserData::decode(&bad).is_err());
    }

    proptest! {
        #[test]
        fn parse_encrypted_never_panics(data in proptest::collection::vec(any::<u8>(), 0..1400), server in any::<bool>()) {
            let r = if server { Receiver::Server } else { Receiver::Client };
            let _ = parse_encrypted(&data, r);
        }

        #[test]
        fn header_round_trip(seq in 0u64..u64::MAX, ty in 1u8..7, body in 0usize..1200) {
            let t = PacketType::from_nibble(ty).unwrap();
            let (min, max) = t.body_len_range();
            let body = body.clamp(min, max);
            let nonce = t.has_server_nonce().then_some([5u8; 8]);
            let mut out = Vec::new();
            write_encrypted_header(&mut out, t, seq, nonce.as_ref());
            out.extend(std::iter::repeat_n(0xAA, body + 16));
            let recv = if Receiver::Server.accepts(t) { Receiver::Server } else { Receiver::Client };
            let v = parse_encrypted(&out, recv);
            if out.len() < MIN_ENCRYPTED_PACKET_BYTES {
                prop_assert!(v.is_err());
            } else {
                let v = v.unwrap();
                prop_assert_eq!(v.sequence, seq);
                prop_assert_eq!(v.packet_type, t);
                prop_assert_eq!(v.server_nonce, nonce);
                prop_assert_eq!(v.ciphertext.len(), body);
            }
        }

        #[test]
        fn connect_token_decode_never_panics(data in proptest::collection::vec(any::<u8>(), 2048..=2048)) {
            let _ = ConnectToken::decode(&data);
        }

        #[test]
        fn private_token_decode_never_panics(data in proptest::collection::vec(any::<u8>(), 1008..=1008)) {
            let arr: [u8; 1008] = data.try_into().unwrap();
            let _ = PrivateConnectToken::decode(&arr);
        }

        #[test]
        fn address_list_round_trip(v4 in proptest::collection::vec((any::<[u8; 4]>(), any::<u16>()), 1..16),
                                   v6 in proptest::collection::vec((any::<[u16; 8]>(), any::<u16>()), 0..16)) {
            let mut list: Vec<SocketAddr> = v4.iter().map(|(ip, p)| SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*ip)), *p)).collect();
            list.extend(v6.iter().map(|(s, p)| SocketAddr::new(IpAddr::V6(Ipv6Addr::from(*s)), *p)));
            let t = PrivateConnectToken {
                client_id: 1, timeout_seconds: 5,
                server_addresses: AddressList::new(list).unwrap(),
                client_to_server_key: [0; 32], server_to_client_key: [0; 32], user_data: [0; 256],
            };
            let enc = t.encode().unwrap();
            let plain: [u8; 1008] = enc[..1008].try_into().unwrap();
            prop_assert_eq!(PrivateConnectToken::decode(&plain).unwrap(), t);
        }
    }
}
