// SPDX-License-Identifier: MIT OR Apache-2.0
#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects))] // validation module (ADR-0001 §4 I0)
//! The **dev wire**: a minimal, plaintext, loopback-only datagram format between the client core and the in-crate
//! dev server double.
//!
//! It exists only because `vn-proto`/`vn-net` (netcode 1.03 + VNP, ADR-0002 §D1, §D5) are placeholders in wave 1.
//! Its message set mirrors the ADR-0002 §D5 CONTROL/SNAPSHOT/OWNER subset the M1 client needs (Hello, Welcome, Spawn,
//! Despawn, OwnershipGrant/Revoke, Correction, snapshot, owner update, timesync) so the core's state machine does not
//! change when the real transport replaces it.
//! TODO(M1-integration): replace with vn-proto messages over vn-net (ADR-0002 §D5); delete this module.
//!
//! Decoding is panic-free and bounded (ADR-0001 §4 I0): every length is capped, floats must be finite, wire ids must
//! satisfy 1 ≤ id < 2^53, unknown kinds and trailing bytes are errors, and each side refuses the other side's kinds.

use vn_types::codec::{DecodeError, EncodeError, Reader, Writer};
use vn_types::{Vec3, WireEntityId};

use crate::math::{Quat, Transform};

/// Datagram magic ("VNDV", little-endian).
pub const MAGIC: u32 = u32::from_le_bytes(*b"VNDV");
/// Dev wire version.
pub const VERSION: u8 = 1;
/// Largest datagram (ADR-0002 §D5 keeps payloads ≤ 1,200 B).
pub const MAX_DATAGRAM: usize = 1200;
/// Snapshot entries per datagram (14 B header + 5 B + 24 × 48 B ≤ 1,200 B).
pub const MAX_SNAPSHOT_ENTRIES: usize = 24;
/// Longest build string.
pub const MAX_BUILD_LEN: usize = 64;
/// Longest adapter id / version string.
pub const MAX_ADAPTER_STR: usize = 32;
/// Longest kick reason.
pub const MAX_REASON_LEN: usize = 128;
/// Header bytes: magic u32, version u8, kind u8, session u64.
pub const HEADER_LEN: usize = 14;

/// Spawn flag: this is the receiving client's own avatar (bind to the adapter's local player).
pub const SPAWN_FLAG_OWN_AVATAR: u8 = 0x1;

/// Which side sent a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Client → server.
    ToServer,
    /// Server → client.
    ToClient,
}

/// One message.
#[derive(Debug, Clone, PartialEq)]
pub enum Msg {
    /// C→S: open a session.
    Hello {
        /// Dev wire protocol minor.
        proto: u16,
        /// Client build string.
        build: String,
        /// Adapter id (`vn_adapter_info.id`).
        adapter_id: String,
        /// Adapter version.
        adapter_version: String,
        /// Adapter `supported` capability mask (informational; the server keys on id and version, ADR-0005 §8).
        caps: u64,
    },
    /// S→C: session accepted.
    Welcome {
        /// Session id.
        session: u64,
        /// Current server tick.
        tick: u32,
        /// Owner-update rate the server accepts.
        up_hz: u8,
        /// Interpolation delay bounds (ms).
        interp_min_ms: u16,
        /// Interpolation delay bounds (ms).
        interp_max_ms: u16,
    },
    /// S→C: entity enters the client's interest set (idempotent; resent as a keyframe).
    Spawn {
        /// Wire entity id.
        id: WireEntityId,
        /// `VN_ENTITY_KIND_*`.
        kind: u8,
        /// Opaque model id.
        model: u64,
        /// `SPAWN_FLAG_*`.
        flags: u8,
        /// Tick of `transform`.
        tick: u32,
        /// Transform at `tick`.
        transform: Transform,
    },
    /// S→C: entity leaves the interest set.
    Despawn {
        /// Wire entity id.
        id: WireEntityId,
    },
    /// S→C: transforms at `tick`.
    Snapshot {
        /// Server tick.
        tick: u32,
        /// Entries (≤ [`MAX_SNAPSHOT_ENTRIES`]).
        entries: Vec<(WireEntityId, Transform)>,
    },
    /// S→C: the client now simulates the entity.
    Grant {
        /// Wire entity id.
        id: WireEntityId,
        /// `ownership_epoch` (contracts §2.6).
        epoch: u16,
    },
    /// S→C: ownership withdrawn.
    Revoke {
        /// Wire entity id.
        id: WireEntityId,
        /// The epoch being revoked.
        epoch: u16,
    },
    /// S→C: an owner update was rejected; this is the server's state at `seq` (ADR-0003 §D8).
    Correction {
        /// Wire entity id.
        id: WireEntityId,
        /// Ownership epoch the correction belongs to.
        epoch: u16,
        /// The owner_seq it answers.
        seq: u16,
        /// Server state.
        transform: Transform,
    },
    /// C→S: owner update (ADR-0002 §D5 0x05).
    Owner {
        /// Wire entity id.
        id: WireEntityId,
        /// Ownership epoch.
        epoch: u16,
        /// Owner sequence (wrapping).
        seq: u16,
        /// Local state.
        transform: Transform,
    },
    /// C→S: timesync request.
    Ping {
        /// Client time (µs).
        client_time_us: u64,
    },
    /// S→C: timesync answer.
    Pong {
        /// Echoed client time.
        client_time_us: u64,
        /// Server tick when answered.
        tick: u32,
    },
    /// S→C: session ended by the server.
    Kick {
        /// Reason text.
        reason: String,
    },
    /// C→S: client leaves.
    Bye,
}

const K_HELLO: u8 = 1;
const K_WELCOME: u8 = 2;
const K_SPAWN: u8 = 3;
const K_DESPAWN: u8 = 4;
const K_SNAPSHOT: u8 = 5;
const K_GRANT: u8 = 6;
const K_REVOKE: u8 = 7;
const K_CORRECTION: u8 = 8;
const K_OWNER: u8 = 9;
const K_PING: u8 = 10;
const K_PONG: u8 = 11;
const K_KICK: u8 = 12;
const K_BYE: u8 = 13;

/// Decoding failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Malformed body (bounded codec error).
    Decode(DecodeError),
    /// Wrong magic or version.
    BadHeader,
    /// Unknown message kind.
    UnknownKind(u8),
    /// A message the receiving side never accepts.
    WrongDirection,
    /// Datagram longer than [`MAX_DATAGRAM`].
    TooLong,
    /// An invalid field value (e.g. entity kind).
    BadValue,
}

impl From<DecodeError> for WireError {
    fn from(e: DecodeError) -> Self {
        WireError::Decode(e)
    }
}

impl Msg {
    /// Which side sends this message.
    pub fn direction(&self) -> Direction {
        match self {
            Msg::Hello { .. } | Msg::Owner { .. } | Msg::Ping { .. } | Msg::Bye => {
                Direction::ToServer
            }
            _ => Direction::ToClient,
        }
    }

    fn kind(&self) -> u8 {
        match self {
            Msg::Hello { .. } => K_HELLO,
            Msg::Welcome { .. } => K_WELCOME,
            Msg::Spawn { .. } => K_SPAWN,
            Msg::Despawn { .. } => K_DESPAWN,
            Msg::Snapshot { .. } => K_SNAPSHOT,
            Msg::Grant { .. } => K_GRANT,
            Msg::Revoke { .. } => K_REVOKE,
            Msg::Correction { .. } => K_CORRECTION,
            Msg::Owner { .. } => K_OWNER,
            Msg::Ping { .. } => K_PING,
            Msg::Pong { .. } => K_PONG,
            Msg::Kick { .. } => K_KICK,
            Msg::Bye => K_BYE,
        }
    }
}

fn put_transform(w: &mut Writer, t: &Transform) -> Result<(), EncodeError> {
    for f in [t.position.x, t.position.y, t.position.z] {
        w.write_f32_finite(f)?;
    }
    for f in [t.rotation.x, t.rotation.y, t.rotation.z, t.rotation.w] {
        w.write_f32_finite(f)?;
    }
    for f in [t.velocity.x, t.velocity.y, t.velocity.z] {
        w.write_f32_finite(f)?;
    }
    Ok(())
}

fn get_vec3(r: &mut Reader<'_>) -> Result<Vec3, DecodeError> {
    Ok(Vec3::new(
        r.read_f32_finite()?,
        r.read_f32_finite()?,
        r.read_f32_finite()?,
    ))
}

fn get_transform(r: &mut Reader<'_>) -> Result<Transform, DecodeError> {
    let position = get_vec3(r)?;
    let rotation = Quat {
        x: r.read_f32_finite()?,
        y: r.read_f32_finite()?,
        z: r.read_f32_finite()?,
        w: r.read_f32_finite()?,
    };
    let velocity = get_vec3(r)?;
    Ok(Transform {
        position,
        rotation,
        velocity,
    })
}

fn get_id(r: &mut Reader<'_>) -> Result<WireEntityId, WireError> {
    WireEntityId::new(r.read_u64()?).map_err(|_| WireError::BadValue)
}

fn get_kind(r: &mut Reader<'_>) -> Result<u8, WireError> {
    let k = r.read_u8()?;
    if (1..=3).contains(&k) {
        Ok(k)
    } else {
        Err(WireError::BadValue)
    }
}

/// Encode one datagram. Fails (never panics) if a field exceeds its bound.
pub fn encode(session: u64, msg: &Msg) -> Result<Vec<u8>, EncodeError> {
    let mut w = Writer::new(MAX_DATAGRAM);
    w.write_u32(MAGIC)?;
    w.write_u8(VERSION)?;
    w.write_u8(msg.kind())?;
    w.write_u64(session)?;
    match msg {
        Msg::Hello {
            proto,
            build,
            adapter_id,
            adapter_version,
            caps,
        } => {
            w.write_u16(*proto)?;
            w.write_str(build, MAX_BUILD_LEN)?;
            w.write_str(adapter_id, MAX_ADAPTER_STR)?;
            w.write_str(adapter_version, MAX_ADAPTER_STR)?;
            w.write_u64(*caps)?;
        }
        Msg::Welcome {
            session,
            tick,
            up_hz,
            interp_min_ms,
            interp_max_ms,
        } => {
            w.write_u64(*session)?;
            w.write_u32(*tick)?;
            w.write_u8(*up_hz)?;
            w.write_u16(*interp_min_ms)?;
            w.write_u16(*interp_max_ms)?;
        }
        Msg::Spawn {
            id,
            kind,
            model,
            flags,
            tick,
            transform,
        } => {
            w.write_u64(id.get())?;
            w.write_u8(*kind)?;
            w.write_u64(*model)?;
            w.write_u8(*flags)?;
            w.write_u32(*tick)?;
            put_transform(&mut w, transform)?;
        }
        Msg::Despawn { id } => w.write_u64(id.get())?,
        Msg::Snapshot { tick, entries } => {
            w.write_u32(*tick)?;
            w.write_seq_len(entries.len(), MAX_SNAPSHOT_ENTRIES)?;
            for (id, t) in entries {
                w.write_u64(id.get())?;
                put_transform(&mut w, t)?;
            }
        }
        Msg::Grant { id, epoch } | Msg::Revoke { id, epoch } => {
            w.write_u64(id.get())?;
            w.write_u16(*epoch)?;
        }
        Msg::Correction {
            id,
            epoch,
            seq,
            transform,
        }
        | Msg::Owner {
            id,
            epoch,
            seq,
            transform,
        } => {
            w.write_u64(id.get())?;
            w.write_u16(*epoch)?;
            w.write_u16(*seq)?;
            put_transform(&mut w, transform)?;
        }
        Msg::Ping { client_time_us } => w.write_u64(*client_time_us)?,
        Msg::Pong {
            client_time_us,
            tick,
        } => {
            w.write_u64(*client_time_us)?;
            w.write_u32(*tick)?;
        }
        Msg::Kick { reason } => w.write_str(reason, MAX_REASON_LEN)?,
        Msg::Bye => {}
    }
    Ok(w.into_vec())
}

/// Decode one datagram addressed to `receiver`. Returns the header session and the message.
pub fn decode(buf: &[u8], receiver: Direction) -> Result<(u64, Msg), WireError> {
    if buf.len() > MAX_DATAGRAM {
        return Err(WireError::TooLong);
    }
    let mut r = Reader::new(buf);
    if r.read_u32()? != MAGIC || r.read_u8()? != VERSION {
        return Err(WireError::BadHeader);
    }
    let kind = r.read_u8()?;
    let session = r.read_u64()?;
    let msg = match kind {
        K_HELLO => Msg::Hello {
            proto: r.read_u16()?,
            build: r.read_str(MAX_BUILD_LEN)?.to_owned(),
            adapter_id: r.read_str(MAX_ADAPTER_STR)?.to_owned(),
            adapter_version: r.read_str(MAX_ADAPTER_STR)?.to_owned(),
            caps: r.read_u64()?,
        },
        K_WELCOME => Msg::Welcome {
            session: r.read_u64()?,
            tick: r.read_u32()?,
            up_hz: r.read_u8()?,
            interp_min_ms: r.read_u16()?,
            interp_max_ms: r.read_u16()?,
        },
        K_SPAWN => Msg::Spawn {
            id: get_id(&mut r)?,
            kind: get_kind(&mut r)?,
            model: r.read_u64()?,
            flags: r.read_u8()?,
            tick: r.read_u32()?,
            transform: get_transform(&mut r)?,
        },
        K_DESPAWN => Msg::Despawn {
            id: get_id(&mut r)?,
        },
        K_SNAPSHOT => {
            let tick = r.read_u32()?;
            let n = r.read_seq_len(MAX_SNAPSHOT_ENTRIES)?;
            let mut entries = Vec::with_capacity(n);
            for _ in 0..n {
                let id = get_id(&mut r)?;
                entries.push((id, get_transform(&mut r)?));
            }
            Msg::Snapshot { tick, entries }
        }
        K_GRANT => Msg::Grant {
            id: get_id(&mut r)?,
            epoch: r.read_u16()?,
        },
        K_REVOKE => Msg::Revoke {
            id: get_id(&mut r)?,
            epoch: r.read_u16()?,
        },
        K_CORRECTION => Msg::Correction {
            id: get_id(&mut r)?,
            epoch: r.read_u16()?,
            seq: r.read_u16()?,
            transform: get_transform(&mut r)?,
        },
        K_OWNER => Msg::Owner {
            id: get_id(&mut r)?,
            epoch: r.read_u16()?,
            seq: r.read_u16()?,
            transform: get_transform(&mut r)?,
        },
        K_PING => Msg::Ping {
            client_time_us: r.read_u64()?,
        },
        K_PONG => Msg::Pong {
            client_time_us: r.read_u64()?,
            tick: r.read_u32()?,
        },
        K_KICK => Msg::Kick {
            reason: r.read_str(MAX_REASON_LEN)?.to_owned(),
        },
        K_BYE => Msg::Bye,
        other => return Err(WireError::UnknownKind(other)),
    };
    r.finish()?;
    if msg.direction() != receiver {
        return Err(WireError::WrongDirection);
    }
    Ok((session, msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn wid(v: u64) -> WireEntityId {
        WireEntityId::new(v).unwrap()
    }

    fn tr(x: f32) -> Transform {
        Transform {
            position: Vec3::new(x, -x, 1.0),
            rotation: Quat::IDENTITY,
            velocity: Vec3::new(0.5, 0.0, 0.0),
        }
    }

    fn samples() -> Vec<Msg> {
        vec![
            Msg::Hello {
                proto: 1,
                build: "dev".into(),
                adapter_id: "mock".into(),
                adapter_version: "0.0.0".into(),
                caps: 0x3FF,
            },
            Msg::Welcome {
                session: 9,
                tick: 100,
                up_hz: 20,
                interp_min_ms: 66,
                interp_max_ms: 200,
            },
            Msg::Spawn {
                id: wid(5),
                kind: 1,
                model: 7,
                flags: SPAWN_FLAG_OWN_AVATAR,
                tick: 3,
                transform: tr(1.0),
            },
            Msg::Despawn { id: wid(5) },
            Msg::Snapshot {
                tick: 4,
                entries: (1..=MAX_SNAPSHOT_ENTRIES as u64)
                    .map(|i| (wid(i), tr(i as f32)))
                    .collect(),
            },
            Msg::Grant {
                id: wid(5),
                epoch: 2,
            },
            Msg::Revoke {
                id: wid(5),
                epoch: 2,
            },
            Msg::Correction {
                id: wid(5),
                epoch: 2,
                seq: 65535,
                transform: tr(3.0),
            },
            Msg::Owner {
                id: wid(5),
                epoch: 2,
                seq: 1,
                transform: tr(4.0),
            },
            Msg::Ping { client_time_us: 77 },
            Msg::Pong {
                client_time_us: 77,
                tick: 8,
            },
            Msg::Kick {
                reason: "bye".into(),
            },
            Msg::Bye,
        ]
    }

    #[test]
    fn roundtrip_and_direction() {
        for m in samples() {
            let buf = encode(42, &m).unwrap();
            assert!(buf.len() <= MAX_DATAGRAM, "{m:?} is {} bytes", buf.len());
            let (s, back) = decode(&buf, m.direction()).unwrap();
            assert_eq!((s, &back), (42, &m));
            let other = match m.direction() {
                Direction::ToServer => Direction::ToClient,
                Direction::ToClient => Direction::ToServer,
            };
            assert_eq!(decode(&buf, other), Err(WireError::WrongDirection));
        }
    }

    #[test]
    fn refuses_malformed() {
        let good = encode(1, &Msg::Despawn { id: wid(5) }).unwrap();
        let mut bad = good.clone();
        bad[0] ^= 1;
        assert_eq!(decode(&bad, Direction::ToClient), Err(WireError::BadHeader));
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(decode(&trailing, Direction::ToClient).is_err());
        let mut zero_id = good.clone();
        zero_id[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            decode(&zero_id, Direction::ToClient),
            Err(WireError::BadValue)
        );
        let mut big_id = good.clone();
        big_id[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&(1u64 << 53).to_le_bytes());
        assert_eq!(
            decode(&big_id, Direction::ToClient),
            Err(WireError::BadValue)
        );
        let mut unknown = good;
        unknown[5] = 200;
        assert_eq!(
            decode(&unknown, Direction::ToClient),
            Err(WireError::UnknownKind(200))
        );
        assert_eq!(
            decode(&[0u8; MAX_DATAGRAM + 1], Direction::ToClient),
            Err(WireError::TooLong)
        );
        // Non-finite floats are refused by the decoder.
        let mut nan = encode(
            1,
            &Msg::Owner {
                id: wid(1),
                epoch: 1,
                seq: 1,
                transform: tr(1.0),
            },
        )
        .unwrap();
        let off = HEADER_LEN + 8 + 2 + 2;
        nan[off..off + 4].copy_from_slice(&f32::NAN.to_le_bytes());
        assert!(decode(&nan, Direction::ToServer).is_err());
        // Too many snapshot entries cannot be encoded.
        let over = Msg::Snapshot {
            tick: 0,
            entries: (1..=MAX_SNAPSHOT_ENTRIES as u64 + 1)
                .map(|i| (wid(i), tr(0.0)))
                .collect(),
        };
        assert!(encode(0, &over).is_err());
        // Bad entity kind.
        let mut spawn = encode(
            0,
            &Msg::Spawn {
                id: wid(1),
                kind: 1,
                model: 1,
                flags: 0,
                tick: 0,
                transform: tr(0.0),
            },
        )
        .unwrap();
        spawn[HEADER_LEN + 8] = 9;
        assert_eq!(
            decode(&spawn, Direction::ToClient),
            Err(WireError::BadValue)
        );
    }

    proptest! {
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..1400)) {
            let _ = decode(&bytes, Direction::ToClient);
            let _ = decode(&bytes, Direction::ToServer);
        }

        #[test]
        fn mutated_valid_datagrams_never_panic(idx in 0usize..13, pos in any::<usize>(), byte in any::<u8>()) {
            let m = &samples()[idx];
            let mut buf = encode(1, m).unwrap();
            let p = pos % buf.len();
            buf[p] = byte;
            let _ = decode(&buf, Direction::ToClient);
            let _ = decode(&buf, Direction::ToServer);
        }

        #[test]
        fn owner_roundtrip(id in 1u64..(1u64 << 53), epoch in any::<u16>(), seq in any::<u16>(),
                           x in -1.0e6f32..1.0e6, y in -1.0e6f32..1.0e6, z in -1.0e4f32..1.0e4) {
            let m = Msg::Owner {
                id: wid(id), epoch, seq,
                transform: Transform::at(Vec3::new(x, y, z)),
            };
            let buf = encode(3, &m).unwrap();
            prop_assert_eq!(decode(&buf, Direction::ToServer).unwrap(), (3, m));
        }
    }
}
