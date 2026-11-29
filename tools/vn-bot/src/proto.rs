// SPDX-License-Identifier: MIT OR Apache-2.0
//! The bot **probe** datagrams: a provisional, test-only format between `vn-bot` and its reference server.
//!
//! This is **not** the ViNetwork wire protocol (that is `vn-net`/`vn-proto`, ADR-0002: netcode 1.03 + VNP with
//! ChaCha20-Poly1305). It exists so the load generator can run today, over the in-process network emulator or real
//! loopback UDP, until `vn-client-core`/`vn-net` expose a client API (see the crate docs and the wave-1 NEEDS).
//! It is unauthenticated and must never be exposed beyond loopback or a lab network.
//!
//! Layout (little-endian, `vn_types` codec): `magic "VB" | version u8 | type u8 | body`. Every datagram is at
//! most [`MAX_DATAGRAM`] bytes (ADR-0002: ≤ 1,200 B of plaintext per datagram). Decoders never panic, reject
//! unknown types, trailing bytes and non-finite floats, and allocate nothing beyond the input (ADR-0001 §4 I0).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::arithmetic_side_effects
    )
)]

use vn_types::{DecodeError, EncodeError, Reader, Vec3, Writer};

/// Magic bytes.
pub const MAGIC: [u8; 2] = *b"VB";
/// Format version.
pub const VERSION: u8 = 1;
/// Largest datagram (ADR-0002 §D4: ciphertext ≤ 1,200 B per datagram).
pub const MAX_DATAGRAM: usize = 1200;
/// Bytes per modelled downstream kinematic record (ADR-0003 §D12: average 16 B).
pub const RECORD_BYTES: usize = 16;
/// Snapshot header size: magic 2 + version 1 + type 1 + bot 4 + down_seq 4 + server_tick 4 + sent_us 8 + records 2.
pub const SNAPSHOT_HEADER: usize = 26;
/// Most records one snapshot datagram carries.
pub const MAX_RECORDS_PER_DATAGRAM: usize = (MAX_DATAGRAM - SNAPSHOT_HEADER) / RECORD_BYTES;

const T_STATE: u8 = 1;
const T_ACK: u8 = 2;
const T_SNAPSHOT: u8 = 3;
const T_BYE: u8 = 4;

/// Client → server: one owner update of the bot's entity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct State {
    /// Bot index.
    pub bot: u32,
    /// Per-bot upstream sequence, from 0.
    pub seq: u32,
    /// Simulation tick the pose belongs to (wire u32, contracts §2.5).
    pub tick: u32,
    /// Sender clock at send (µs).
    pub sent_us: u64,
    /// Position.
    pub pos: Vec3,
    /// Velocity.
    pub vel: Vec3,
    /// Agent kind (0 ped, 1 vehicle, 2 aircraft).
    pub kind: u8,
}

/// Server → client: acknowledgement of one [`State`], used for RTT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ack {
    /// Bot index.
    pub bot: u32,
    /// Per-bot downstream sequence.
    pub down_seq: u32,
    /// The acknowledged upstream sequence.
    pub acked_seq: u32,
    /// The `sent_us` of the acknowledged state, echoed.
    pub echo_sent_us: u64,
    /// Server clock at receive (µs) (for one-way jitter).
    pub server_recv_us: u64,
    /// Server tick.
    pub server_tick: u32,
}

/// Server → client: a modelled snapshot carrying `records` opaque kinematic records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    /// Bot index.
    pub bot: u32,
    /// Per-bot downstream sequence.
    pub down_seq: u32,
    /// Server tick.
    pub server_tick: u32,
    /// Server clock at send (µs).
    pub sent_us: u64,
    /// Number of 16-byte records that follow.
    pub records: u16,
}

/// A decoded probe datagram.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Probe {
    /// Client → server state.
    State(State),
    /// Server → client acknowledgement.
    Ack(Ack),
    /// Server → client snapshot.
    Snapshot(Snapshot),
    /// Client → server: the bot leaves.
    Bye {
        /// Bot index.
        bot: u32,
    },
}

/// Probe codec errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProbeError {
    /// Not a probe datagram.
    #[error("bad magic")]
    BadMagic,
    /// Another format version.
    #[error("unsupported probe version {0}")]
    Version(u8),
    /// Unknown message type.
    #[error("unknown probe type {0}")]
    UnknownType(u8),
    /// Too many records for one datagram, or a record payload of the wrong size.
    #[error("bad record payload")]
    BadRecords,
    /// The bounded decoder refused the bytes.
    #[error("decode: {0}")]
    Decode(#[from] DecodeError),
    /// The encoder refused the value.
    #[error("encode: {0}")]
    Encode(#[from] EncodeError),
}

fn header(w: &mut Writer, t: u8) -> Result<(), EncodeError> {
    w.write_raw(&MAGIC)?;
    w.write_u8(VERSION)?;
    w.write_u8(t)
}

fn write_vec3(w: &mut Writer, v: Vec3) -> Result<(), EncodeError> {
    w.write_f32_finite(v.x)?;
    w.write_f32_finite(v.y)?;
    w.write_f32_finite(v.z)
}

fn read_vec3(r: &mut Reader<'_>) -> Result<Vec3, DecodeError> {
    Ok(Vec3::new(
        r.read_f32_finite()?,
        r.read_f32_finite()?,
        r.read_f32_finite()?,
    ))
}

/// Encodes a probe datagram.
pub fn encode(p: &Probe) -> Result<Vec<u8>, ProbeError> {
    let mut w = Writer::with_capacity(MAX_DATAGRAM, 64);
    match p {
        Probe::State(s) => {
            header(&mut w, T_STATE)?;
            w.write_u32(s.bot)?;
            w.write_u32(s.seq)?;
            w.write_u32(s.tick)?;
            w.write_u64(s.sent_us)?;
            write_vec3(&mut w, s.pos)?;
            write_vec3(&mut w, s.vel)?;
            w.write_u8(s.kind)?;
        }
        Probe::Ack(a) => {
            header(&mut w, T_ACK)?;
            w.write_u32(a.bot)?;
            w.write_u32(a.down_seq)?;
            w.write_u32(a.acked_seq)?;
            w.write_u64(a.echo_sent_us)?;
            w.write_u64(a.server_recv_us)?;
            w.write_u32(a.server_tick)?;
        }
        Probe::Snapshot(s) => {
            let n = usize::from(s.records);
            if n > MAX_RECORDS_PER_DATAGRAM {
                return Err(ProbeError::BadRecords);
            }
            header(&mut w, T_SNAPSHOT)?;
            w.write_u32(s.bot)?;
            w.write_u32(s.down_seq)?;
            w.write_u32(s.server_tick)?;
            w.write_u64(s.sent_us)?;
            w.write_u16(s.records)?;
            // Opaque stand-in for the records: zero bytes of the modelled size.
            let pad = [0u8; RECORD_BYTES];
            for _ in 0..n {
                w.write_raw(&pad)?;
            }
        }
        Probe::Bye { bot } => {
            header(&mut w, T_BYE)?;
            w.write_u32(*bot)?;
        }
    }
    Ok(w.into_vec())
}

/// Decodes a probe datagram. Never panics; rejects anything malformed.
pub fn decode(buf: &[u8]) -> Result<Probe, ProbeError> {
    if buf.len() > MAX_DATAGRAM {
        return Err(ProbeError::Decode(DecodeError::MessageTooLarge {
            len: buf.len(),
            max: MAX_DATAGRAM,
        }));
    }
    let mut r = Reader::new(buf);
    if r.read_array::<2>()? != MAGIC {
        return Err(ProbeError::BadMagic);
    }
    let v = r.read_u8()?;
    if v != VERSION {
        return Err(ProbeError::Version(v));
    }
    let t = r.read_u8()?;
    let p = match t {
        T_STATE => Probe::State(State {
            bot: r.read_u32()?,
            seq: r.read_u32()?,
            tick: r.read_u32()?,
            sent_us: r.read_u64()?,
            pos: read_vec3(&mut r)?,
            vel: read_vec3(&mut r)?,
            kind: r.read_u8()?,
        }),
        T_ACK => Probe::Ack(Ack {
            bot: r.read_u32()?,
            down_seq: r.read_u32()?,
            acked_seq: r.read_u32()?,
            echo_sent_us: r.read_u64()?,
            server_recv_us: r.read_u64()?,
            server_tick: r.read_u32()?,
        }),
        T_SNAPSHOT => {
            let s = Snapshot {
                bot: r.read_u32()?,
                down_seq: r.read_u32()?,
                server_tick: r.read_u32()?,
                sent_us: r.read_u64()?,
                records: r.read_u16()?,
            };
            let n = usize::from(s.records);
            let want = n.checked_mul(RECORD_BYTES).ok_or(ProbeError::BadRecords)?;
            if n > MAX_RECORDS_PER_DATAGRAM || r.remaining() != want {
                return Err(ProbeError::BadRecords);
            }
            r.read_slice(want)?;
            Probe::Snapshot(s)
        }
        T_BYE => Probe::Bye { bot: r.read_u32()? },
        other => return Err(ProbeError::UnknownType(other)),
    };
    r.finish()?;
    Ok(p)
}

/// Byte range of `State::sent_us` in an encoded state datagram.
const STATE_SENT_US: core::ops::Range<usize> = 16..24;

/// Overwrites `sent_us` of an encoded [`State`] in place (real-time transports stamp the actual send time just
/// before the syscall). Returns false and leaves `buf` untouched if it is not a state datagram.
pub fn patch_state_sent_us(buf: &mut [u8], sent_us: u64) -> bool {
    if buf.get(..4) != Some(&[MAGIC[0], MAGIC[1], VERSION, T_STATE][..]) {
        return false;
    }
    match buf.get_mut(STATE_SENT_US) {
        Some(dst) => {
            dst.copy_from_slice(&sent_us.to_le_bytes());
            true
        }
        None => false,
    }
}

/// The bot index a datagram claims (for routing), if it decodes.
#[must_use]
pub fn bot_of(p: &Probe) -> u32 {
    match p {
        Probe::State(s) => s.bot,
        Probe::Ack(a) => a.bot,
        Probe::Snapshot(s) => s.bot,
        Probe::Bye { bot } => *bot,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn samples() -> Vec<Probe> {
        vec![
            Probe::State(State {
                bot: 7,
                seq: 42,
                tick: 900,
                sent_us: 123_456_789,
                pos: Vec3::new(1.0, -2.5, 300.0),
                vel: Vec3::new(70.0, 0.0, 0.0),
                kind: 1,
            }),
            Probe::Ack(Ack {
                bot: 7,
                down_seq: 3,
                acked_seq: 42,
                echo_sent_us: 123_456_789,
                server_recv_us: 99,
                server_tick: 901,
            }),
            Probe::Snapshot(Snapshot {
                bot: 7,
                down_seq: 4,
                server_tick: 902,
                sent_us: 5,
                records: 73,
            }),
            Probe::Bye { bot: 7 },
        ]
    }

    #[test]
    fn round_trip_and_sizes() {
        for p in samples() {
            let b = encode(&p).unwrap();
            assert!(b.len() <= MAX_DATAGRAM);
            assert_eq!(decode(&b).unwrap(), p);
        }
        let full = encode(&samples()[2]).unwrap();
        assert_eq!(full.len(), SNAPSHOT_HEADER + 73 * RECORD_BYTES);
        assert_eq!(MAX_RECORDS_PER_DATAGRAM, 73);
    }

    #[test]
    fn rejects_malformed() {
        let good = encode(&samples()[0]).unwrap();
        assert_eq!(decode(b"XX\x01\x01"), Err(ProbeError::BadMagic));
        let mut v = good.clone();
        v[2] = 9;
        assert_eq!(decode(&v), Err(ProbeError::Version(9)));
        let mut t = good.clone();
        t[3] = 77;
        assert_eq!(decode(&t), Err(ProbeError::UnknownType(77)));
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(matches!(
            decode(&trailing),
            Err(ProbeError::Decode(DecodeError::TrailingBytes { .. }))
        ));
        assert!(decode(&good[..good.len() - 1]).is_err());
        let mut nan = good.clone();
        nan[24..28].copy_from_slice(&f32::NAN.to_le_bytes());
        assert_eq!(
            decode(&nan),
            Err(ProbeError::Decode(DecodeError::NonFinite))
        );
        let mut snap = encode(&samples()[2]).unwrap();
        snap.truncate(snap.len() - 1);
        assert_eq!(decode(&snap), Err(ProbeError::BadRecords));
        assert!(decode(&vec![0u8; MAX_DATAGRAM + 1]).is_err());
        assert!(
            encode(&Probe::Snapshot(Snapshot {
                bot: 0,
                down_seq: 0,
                server_tick: 0,
                sent_us: 0,
                records: 74
            }))
            .is_err()
        );
    }

    #[test]
    fn patch_sent_us() {
        let mut b = encode(&samples()[0]).unwrap();
        assert!(patch_state_sent_us(&mut b, 777));
        match decode(&b).unwrap() {
            Probe::State(s) => assert_eq!(s.sent_us, 777),
            other => panic!("{other:?}"),
        }
        let mut ack = encode(&samples()[1]).unwrap();
        let before = ack.clone();
        assert!(!patch_state_sent_us(&mut ack, 1));
        assert_eq!(ack, before);
        assert!(!patch_state_sent_us(&mut [b'V', b'B', VERSION, T_STATE], 1));
    }

    proptest! {
        /// Arbitrary bytes never panic the decoder.
        #[test]
        fn decoder_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..1300)) {
            let _ = decode(&bytes);
        }

        /// Arbitrary bytes after a valid header never panic either (reaches the body decoders).
        #[test]
        fn body_decoder_never_panics(t in 0u8..6, body in proptest::collection::vec(any::<u8>(), 0..1300)) {
            let mut b = vec![b'V', b'B', VERSION, t];
            b.extend_from_slice(&body);
            let _ = decode(&b);
        }

        /// Every encodable state round-trips.
        #[test]
        fn state_round_trips(bot: u32, seq: u32, tick: u32, sent_us: u64, x in -1e6f32..1e6, y in -1e6f32..1e6, z in -1e3f32..1e4, kind: u8) {
            let p = Probe::State(State { bot, seq, tick, sent_us, pos: Vec3::new(x, y, z), vel: Vec3::new(y, z, x), kind });
            prop_assert_eq!(decode(&encode(&p).unwrap()).unwrap(), p);
        }
    }
}
