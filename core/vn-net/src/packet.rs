// SPDX-License-Identifier: MIT OR Apache-2.0
//! Sealing and opening of netcode packets of type ≥ 1 (netcode 1.03 "Packets", "Reading Encrypted Packets").

use vn_proto::netcode::{
    self, AssociatedData, EncryptedPacket, MAC_BYTES, MAX_PAYLOAD_BYTES, PacketType,
    SERVER_NONCE_BYTES,
};

use crate::crypto::{self, Key};

/// Builds `| prefix | sequence | [server nonce] | sealed body | tag |`.
pub fn seal_packet(
    key: &Key,
    protocol_id: u64,
    packet_type: PacketType,
    sequence: u64,
    server_nonce: Option<&[u8; SERVER_NONCE_BYTES]>,
    body: &[u8],
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(
        1usize
            .saturating_add(8)
            .saturating_add(SERVER_NONCE_BYTES)
            .saturating_add(body.len())
            .saturating_add(MAC_BYTES),
    );
    let prefix = netcode::write_encrypted_header(&mut out, packet_type, sequence, server_nonce);
    let start = out.len();
    out.extend_from_slice(body);
    let ad = AssociatedData::new(protocol_id, prefix, server_nonce);
    let tag = crypto::seal(
        key,
        &netcode::sequence_nonce(sequence),
        ad.as_bytes(),
        out.get_mut(start..)?,
    )
    .ok()?;
    out.extend_from_slice(&tag);
    Some(out)
}

/// A decrypted body held on the stack (no allocation per packet).
pub struct OpenedBody {
    buf: [u8; MAX_PAYLOAD_BYTES],
    len: usize,
}

impl OpenedBody {
    /// The plaintext.
    pub fn as_slice(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

impl Drop for OpenedBody {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.buf.zeroize();
    }
}

/// Opens a parsed packet under `key`. `None` when it does not authenticate.
pub fn open_packet(key: &Key, protocol_id: u64, pkt: &EncryptedPacket<'_>) -> Option<OpenedBody> {
    let mut body = OpenedBody {
        buf: [0u8; MAX_PAYLOAD_BYTES],
        len: pkt.ciphertext.len(),
    };
    let dst = body.buf.get_mut(..pkt.ciphertext.len())?;
    dst.copy_from_slice(pkt.ciphertext);
    let ad = pkt.associated_data(protocol_id);
    crypto::open(
        key,
        &netcode::sequence_nonce(pkt.sequence),
        ad.as_bytes(),
        dst,
        &pkt.tag,
    )
    .ok()?;
    Some(body)
}

/// Exact datagram size of a packet of `body_len` at `sequence`.
pub fn datagram_len(packet_type: PacketType, sequence: u64, body_len: usize) -> usize {
    let nonce = if packet_type.has_server_nonce() {
        SERVER_NONCE_BYTES
    } else {
        0
    };
    1usize
        .saturating_add(usize::from(netcode::sequence_bytes(sequence)))
        .saturating_add(nonce)
        .saturating_add(body_len)
        .saturating_add(MAC_BYTES)
}
