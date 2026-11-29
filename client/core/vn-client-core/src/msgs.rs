// SPDX-License-Identifier: MIT OR Apache-2.0
#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects))] // validation module (ADR-0001 §4 I0)
//! What the client and the server say to each other inside `vn-net` (ADR-0002 rev 4.1 §D5, §D6).
//!
//! | Where | What | Owner of the layout |
//! |---|---|---|
//! | CONTROL (channel 0) | `Hello`, `Welcome`, `RouteTicket`, `Drain`, `Kick` (`type u16 ‖ ver u8 ‖ body`) | `vn_proto::control` |
//! | CONTROL | `Spawn`, `Despawn`, `OwnershipGrant`, `OwnershipRevoke`, `Correction` (0x0101..=0x0105) | `vn_proto::replctl` |
//! | SNAPSHOT chunk `0x03` | `tick u32 ‖ n u8 ‖ n records`: `slot 9b, gen 3b, baseline_age 5b` + masked kinematic fields | header and fields: `vn_repl::delta` |
//! | OWNER chunk `0x05` | `n u8 ‖ n records`: `slot 9b, gen 3b, ownership_epoch 16b, owner_seq 16b` + keyframe record | header: `vn_proto::snapshot::OwnerRecordHeader`; record: `vn_repl::delta` |
//! | TIMESYNC `0x07`, BUDGET `0x08` | parsed here from the bodies `vn-net` hands over | `vn_proto::vnp` |
//!
//! This module adds only what those crates do not export yet: decoding one S→C CONTROL message into a single enum,
//! the SNAPSHOT/OWNER record framing on top of `vn_repl::delta` (as `vn_proto::snapshot` specifies it), the
//! TIMESYNC/BUDGET body parsers (`vn-net` hands chunk bodies over as bytes), and one [INVENTED] reading:
//! [`split_archetype`] (the entity kind the adapter needs lives in the top byte of `Spawn.archetype`).
//!
//! The kinematic record is `vn_repl`'s ([`KinematicQuant::standard`]): x/y 21 bits at 1 cm, z 20 bits, velocity
//! 13 bits at 0.1 m/s, yaw 10 bits, flags 8 bits. The client cannot learn the world's quantisation origin yet (not
//! in `Welcome`), so M1 uses [`DEFAULT_ORIGIN_XY`] [INVENTED]: ±10,485.76 m around 0, which holds the mock world
//! (±8 km). Rotation is reduced to yaw about +z: the kinematic component carries heading only (ADR-0003 §D12).
//!
//! Every decoder is bounded and panic-free (ADR-0001 §4 I0): lengths are capped, values range-checked, trailing
//! bytes and non-zero padding refused, wire ids must satisfy 1 ≤ id < 2^53, entity kinds must be 1..=3.

use vn_proto::control::{self as pc, Envelope};
use vn_proto::replctl as rc;
use vn_repl::bits::{BitError, BitReader, BitWriter};
use vn_repl::delta::{DeltaError, RecordHeader, decode_kin_delta, encode_kin_delta};
use vn_repl::schema::{KinematicQuant, Kinematics, QuantError, QuantKin};
use vn_types::codec::{DecodeError, EncodeError, Reader, Versioned};
use vn_types::{ClientSlot, Vec3};

use crate::math::{Quat, Transform};

/// Quantisation origin of x and y (m) until `Welcome` or the schema carries the world's [INVENTED].
pub const DEFAULT_ORIGIN_XY: f32 = -10_485.76;
/// Longest bit-packed kinematic record (mask + every field at full width: 8 + 127 bits → 17 bytes).
pub const MAX_STATE_BYTES: usize = 24;
/// Records per SNAPSHOT chunk accepted by the decoder (records are ≥ 25 bits, so a 1,150-byte body holds < 370).
pub const MAX_SNAPSHOT_RECORDS: usize = 255;
/// Largest SNAPSHOT / OWNER chunk body the encoders produce (one datagram, never fragmented, ADR-0002 §D5).
pub const MAX_CHUNK_BODY: usize = 1100;
/// A message or record could not be decoded (or a local value could not be encoded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsgError {
    /// Envelope or body decoding failed.
    Decode(DecodeError),
    /// Envelope from vn-proto.
    Proto(String),
    /// Bit-level failure.
    Bits(BitError),
    /// Delta decoding failure.
    Delta(DeltaError),
    /// Quantisation failure (non-finite or out-of-range local value).
    Quant(QuantError),
    /// Encoding exceeded a bound.
    Encode(EncodeError),
    /// A field value is not allowed.
    BadValue(&'static str),
}

impl core::fmt::Display for MsgError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MsgError::Decode(e) => write!(f, "decode: {e}"),
            MsgError::Proto(e) => write!(f, "vn-proto: {e}"),
            MsgError::Bits(e) => write!(f, "bits: {e}"),
            MsgError::Delta(e) => write!(f, "delta: {e}"),
            MsgError::Quant(e) => write!(f, "quantisation: {e}"),
            MsgError::Encode(e) => write!(f, "encode: {e}"),
            MsgError::BadValue(w) => write!(f, "invalid {w}"),
        }
    }
}

impl From<DecodeError> for MsgError {
    fn from(e: DecodeError) -> Self {
        MsgError::Decode(e)
    }
}
impl From<BitError> for MsgError {
    fn from(e: BitError) -> Self {
        MsgError::Bits(e)
    }
}
impl From<DeltaError> for MsgError {
    fn from(e: DeltaError) -> Self {
        MsgError::Delta(e)
    }
}
impl From<QuantError> for MsgError {
    fn from(e: QuantError) -> Self {
        MsgError::Quant(e)
    }
}
impl From<EncodeError> for MsgError {
    fn from(e: EncodeError) -> Self {
        MsgError::Encode(e)
    }
}
impl From<vn_proto::ProtoError> for MsgError {
    fn from(e: vn_proto::ProtoError) -> Self {
        MsgError::Proto(e.to_string())
    }
}

/// The M1 kinematic quantisation ([`DEFAULT_ORIGIN_XY`]).
pub fn default_quant() -> Result<KinematicQuant, QuantError> {
    KinematicQuant::standard(DEFAULT_ORIGIN_XY, DEFAULT_ORIGIN_XY)
}

/// Heading (rad, about +z, counter-clockwise from +x) of a rotation.
pub fn yaw_of(q: Quat) -> f32 {
    let siny = 2.0 * (q.w * q.z + q.x * q.y);
    let cosy = 1.0 - 2.0 * (q.y * q.y + q.z * q.z);
    siny.atan2(cosy)
}

/// The rotation about +z by `yaw` (rad).
pub fn quat_of_yaw(yaw: f32) -> Quat {
    let (s, c) = (yaw * 0.5).sin_cos();
    Quat {
        x: 0.0,
        y: 0.0,
        z: s,
        w: c,
    }
}

/// Transform → kinematic state (rotation reduced to yaw).
pub fn kinematics_of(t: &Transform) -> Kinematics {
    Kinematics {
        pos: t.position,
        vel: t.velocity,
        yaw: yaw_of(t.rotation),
        flags: 0,
    }
}

/// Kinematic state → transform.
pub fn transform_of(k: &Kinematics) -> Transform {
    Transform {
        position: k.pos,
        rotation: quat_of_yaw(k.yaw),
        velocity: k.vel,
    }
}

/// Quantises a transform.
pub fn quantize(quant: &KinematicQuant, t: &Transform) -> Result<QuantKin, MsgError> {
    Ok(quant.quantize(&kinematics_of(t))?)
}

/// The transform a quantised state stands for.
pub fn dequantize(quant: &KinematicQuant, q: &QuantKin) -> Transform {
    transform_of(&quant.dequantize(q))
}

/// Encodes a full (keyframe) kinematic record, byte-padded.
pub fn encode_state(quant: &KinematicQuant, q: &QuantKin) -> Result<Vec<u8>, MsgError> {
    let mut w = BitWriter::new(MAX_STATE_BYTES);
    encode_kin_delta(&mut w, quant, None, q)?;
    Ok(w.into_bytes())
}

/// Decodes a full kinematic record written by [`encode_state`].
pub fn decode_state(quant: &KinematicQuant, bytes: &[u8]) -> Result<QuantKin, MsgError> {
    let mut r = BitReader::new(bytes);
    let q = decode_kin_delta(&mut r, quant, None)?;
    r.finish()?;
    Ok(q)
}

/// Archetype → entity kind and model [INVENTED client reading of `Spawn.archetype`]: bits 24..32 carry the
/// `VN_ENTITY_KIND_*` (1..=3), bits 0..24 the adapter-class model id. `vn_proto::replctl::Spawn` has no separate kind
/// field, but the adapter's `spawn` needs one (hand-off NEEDS for network-architect).
pub fn split_archetype(archetype: u32) -> Option<(u8, u64)> {
    let kind = u8::try_from(archetype >> 24).ok()?;
    (1..=3)
        .contains(&kind)
        .then_some((kind, u64::from(archetype & 0x00FF_FFFF)))
}

/// The archetype for `kind` (1..=3) and a model id below 2^24 (the inverse of [`split_archetype`]).
pub fn make_archetype(kind: u8, model: u64) -> Option<u32> {
    if !(1..=3).contains(&kind) {
        return None;
    }
    let model = u32::try_from(model).ok().filter(|m| *m <= 0x00FF_FFFF)?;
    Some((u32::from(kind) << 24) | model)
}

/// A decoded server-to-client CONTROL message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToClient {
    /// Session accepted.
    Welcome(pc::Welcome),
    /// Fresh route ticket.
    RouteTicket(pc::RouteTicketMsg),
    /// Reconnect through `auth` later.
    Drain(pc::Drain),
    /// Session ended by the server.
    Kick(pc::Kick),
    /// Entity enters the view.
    Spawn(rc::Spawn),
    /// Entity leaves the view.
    Despawn(rc::Despawn),
    /// Ownership granted.
    Grant(rc::OwnershipGrant),
    /// Ownership revoked.
    Revoke(rc::OwnershipRevoke),
    /// Owner update rejected.
    Correction(rc::Correction),
    /// A type this client does not know (ignored: B1 forward compatibility, ADR-0002 §D8).
    Unknown(u16),
}

/// Seals a versioned message into its CONTROL envelope.
pub fn seal<T: Versioned>(msg: &T) -> Result<Vec<u8>, MsgError> {
    Ok(pc::seal_envelope(msg)?)
}

fn body<T: Versioned>(env: &Envelope<'_>) -> Result<T, MsgError> {
    Ok(pc::decode_message::<T>(env)?)
}

/// Decodes one server-to-client CONTROL message.
pub fn decode_to_client(msg: &[u8]) -> Result<ToClient, MsgError> {
    let env = pc::open_envelope(msg)?;
    let t = env.ty;
    Ok(if t == pc::types::WELCOME {
        ToClient::Welcome(body(&env)?)
    } else if t == pc::types::ROUTE_TICKET {
        ToClient::RouteTicket(body(&env)?)
    } else if t == pc::types::DRAIN {
        ToClient::Drain(body(&env)?)
    } else if t == pc::types::KICK {
        ToClient::Kick(body(&env)?)
    } else if t == rc::types::SPAWN {
        ToClient::Spawn(body(&env)?)
    } else if t == rc::types::DESPAWN {
        ToClient::Despawn(body(&env)?)
    } else if t == rc::types::OWNERSHIP_GRANT {
        ToClient::Grant(body(&env)?)
    } else if t == rc::types::OWNERSHIP_REVOKE {
        ToClient::Revoke(body(&env)?)
    } else if t == rc::types::CORRECTION {
        ToClient::Correction(body(&env)?)
    } else if t == pc::types::HELLO {
        return Err(MsgError::BadValue("Hello is client-to-server"));
    } else {
        ToClient::Unknown(t.get())
    })
}

/// Decodes the client's `Hello` (server side).
pub fn decode_hello(msg: &[u8]) -> Result<pc::Hello, MsgError> {
    let env = pc::open_envelope(msg)?;
    body(&env)
}

/// Packs an adapter version string `major.minor.patch` into `Hello.adapter_version`:
/// `major << 24 | minor << 16 | patch` (each part saturating) [INVENTED; `Hello` carries a u32].
pub fn pack_version(v: &str) -> u32 {
    let mut parts = v
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse::<u32>().unwrap_or(u32::MAX));
    let major = parts.next().unwrap_or(0).min(0xFF);
    let minor = parts.next().unwrap_or(0).min(0xFF);
    let patch = parts.next().unwrap_or(0).min(0xFFFF);
    (major << 24) | (minor << 16) | patch
}

/// A decoded SNAPSHOT chunk body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotBody<'a> {
    /// Server tick (wire form).
    pub tick: u32,
    /// Record count.
    pub count: u8,
    /// Bit-packed records.
    pub records: &'a [u8],
}

/// Splits a SNAPSHOT chunk body (`tick u32 ‖ n u8 ‖ records`).
pub fn parse_snapshot_body(body: &[u8]) -> Result<SnapshotBody<'_>, MsgError> {
    let mut r = Reader::new(body);
    let tick = r.read_u32()?;
    let count = r.read_u8()?;
    let records = r.read_slice(r.remaining())?;
    if count == 0 && !records.is_empty() {
        return Err(MsgError::BadValue("SNAPSHOT records without count"));
    }
    Ok(SnapshotBody {
        tick,
        count,
        records,
    })
}

/// One decoded snapshot record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotRecord {
    /// Slot.
    pub slot: ClientSlot,
    /// Baseline age (0 = absolute).
    pub baseline_age: u8,
    /// The state, or `None` if its baseline is unknown to this client (the record was skipped).
    pub state: Option<QuantKin>,
}

/// Decodes the records of a SNAPSHOT chunk. `baseline(slot, age)` resolves delta baselines (the receiver's
/// `vn_repl::delta::ReceivedHistory`); an unknown baseline skips that record (its bits are still consumed). Stops at
/// the first malformed record: what was decoded before it is returned with the error.
pub fn decode_snapshot_records(
    quant: &KinematicQuant,
    body: &SnapshotBody<'_>,
    mut baseline: impl FnMut(ClientSlot, u8) -> Option<QuantKin>,
) -> (Vec<SnapshotRecord>, Option<MsgError>) {
    let mut out = Vec::with_capacity(usize::from(body.count));
    let mut r = BitReader::new(body.records);
    for _ in 0..body.count {
        let h = match RecordHeader::decode(&mut r) {
            Ok(h) => h,
            Err(e) => return (out, Some(e.into())),
        };
        let known = if h.baseline_age == 0 {
            Some(None)
        } else {
            baseline(h.slot, h.baseline_age).map(Some)
        };
        // An unknown baseline still has the delta layout (flags present), so decode against a zero baseline only to
        // consume the bits, then discard the value.
        let base = match known {
            Some(b) => b,
            None => Some(QuantKin::default()),
        };
        match decode_kin_delta(&mut r, quant, base.as_ref()) {
            Ok(q) => out.push(SnapshotRecord {
                slot: h.slot,
                baseline_age: h.baseline_age,
                state: known.map(|_| q),
            }),
            Err(e) => return (out, Some(e.into())),
        }
    }
    if let Err(e) = r.finish() {
        return (out, Some(e.into()));
    }
    (out, None)
}

/// One record for [`encode_snapshot`]: the slot, an optional `(age, baseline)` and the current state.
pub type SnapshotInput = (ClientSlot, Option<(u8, QuantKin)>, QuantKin);

/// Encodes as many records as fit in [`MAX_CHUNK_BODY`] (minus the 5-byte prefix); returns the count written and
/// the bit-packed bytes. Records that do not fit are left for the caller's next chunk.
pub fn encode_snapshot(
    quant: &KinematicQuant,
    records: &[SnapshotInput],
) -> Result<(u8, Vec<u8>), MsgError> {
    let cap = MAX_CHUNK_BODY.saturating_sub(5);
    let mut w = BitWriter::new(cap);
    let mut n: u8 = 0;
    for (slot, base, cur) in records {
        if n == u8::MAX {
            break;
        }
        let mut probe = w.clone();
        let age = base.map_or(0, |(a, _)| a);
        let ok = RecordHeader {
            slot: *slot,
            baseline_age: age,
        }
        .encode(&mut probe)
        .is_ok()
            && encode_kin_delta(&mut probe, quant, base.as_ref().map(|(_, b)| b), cur).is_ok();
        if !ok {
            break;
        }
        w = probe;
        n = n.saturating_add(1);
    }
    Ok((n, w.into_bytes()))
}

/// One owner update record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerRecord {
    /// Slot.
    pub slot: ClientSlot,
    /// Ownership epoch the client believes it holds.
    pub epoch: u16,
    /// Per-entity owner sequence.
    pub seq: u16,
    /// Full kinematic state.
    pub state: QuantKin,
}

/// Encodes OWNER records into an OWNER chunk's `(count, records)`: the vn-proto 44-bit header
/// (`slot 9b, gen 3b, ownership_epoch 16b, owner_seq 16b`, same LSB-first bit order as `vn_proto::bits`) followed by
/// a full kinematic record [INVENTED: OWNER records are always absolute].
pub fn encode_owner(
    quant: &KinematicQuant,
    records: &[OwnerRecord],
) -> Result<(u8, Vec<u8>), MsgError> {
    let count = u8::try_from(records.len()).map_err(|_| MsgError::BadValue("OWNER count"))?;
    let mut w = BitWriter::new(MAX_CHUNK_BODY.saturating_sub(1));
    for rec in records {
        w.write(u64::from(rec.slot.slot()), 9)?;
        w.write(u64::from(rec.slot.generation()), 3)?;
        w.write(u64::from(rec.epoch), 16)?;
        w.write(u64::from(rec.seq), 16)?;
        encode_kin_delta(&mut w, quant, None, &rec.state)?;
    }
    Ok((count, w.into_bytes()))
}

/// Decodes an OWNER chunk body (`n u8 ‖ records`), as the server does. Refuses partial or padded-wrong input.
pub fn decode_owner(quant: &KinematicQuant, body: &[u8]) -> Result<Vec<OwnerRecord>, MsgError> {
    let (&count, records) = body
        .split_first()
        .ok_or(MsgError::BadValue("empty OWNER"))?;
    let mut r = BitReader::new(records);
    let mut out = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let slot = u16::try_from(r.read(9)?).map_err(|_| MsgError::BadValue("slot"))?;
        let generation = u8::try_from(r.read(3)?).map_err(|_| MsgError::BadValue("generation"))?;
        let slot = ClientSlot::new(slot, generation).map_err(|_| MsgError::BadValue("slot"))?;
        let epoch = u16::try_from(r.read(16)?).map_err(|_| MsgError::BadValue("epoch"))?;
        let seq = u16::try_from(r.read(16)?).map_err(|_| MsgError::BadValue("seq"))?;
        let state = decode_kin_delta(&mut r, quant, None)?;
        out.push(OwnerRecord {
            slot,
            epoch,
            seq,
            state,
        });
    }
    r.finish()?;
    Ok(out)
}

/// A server-to-client TIMESYNC body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncS2C {
    /// Echo of the client's clock (µs, wrapping u32).
    pub client_time_us: u32,
    /// Server tick when sent.
    pub server_tick: u32,
    /// Phase within the tick.
    pub tick_phase: u16,
    /// Path liveness token (vn-net echoes it).
    pub path_token: u32,
}

/// Parses a S→C TIMESYNC body (`u32 ‖ u32 ‖ u16 ‖ u32`).
pub fn parse_timesync_s2c(body: &[u8]) -> Result<TimeSyncS2C, MsgError> {
    let mut r = Reader::new(body);
    let t = TimeSyncS2C {
        client_time_us: r.read_u32()?,
        server_tick: r.read_u32()?,
        tick_phase: r.read_u16()?,
        path_token: r.read_u32()?,
    };
    r.finish()?;
    Ok(t)
}

/// A client-to-server TIMESYNC body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncC2S {
    /// Client clock (µs, wrapping u32).
    pub client_time_us: u32,
    /// Last server tick seen.
    pub server_tick: u32,
    /// Phase within the tick.
    pub tick_phase: u16,
    /// Interpolation delay in 2 ms units.
    pub interp_delay: u8,
    /// Path token echo.
    pub echo: u32,
}

/// Parses a C→S TIMESYNC body (`u32 ‖ u32 ‖ u16 ‖ u8 ‖ u32`), as the server does.
pub fn parse_timesync_c2s(body: &[u8]) -> Result<TimeSyncC2S, MsgError> {
    let mut r = Reader::new(body);
    let t = TimeSyncC2S {
        client_time_us: r.read_u32()?,
        server_tick: r.read_u32()?,
        tick_phase: r.read_u16()?,
        interp_delay: r.read_u8()?,
        echo: r.read_u32()?,
    };
    r.finish()?;
    Ok(t)
}

/// Parses a S→C BUDGET body: `(down_bps_div16, up_hz)`.
pub fn parse_budget_s2c(body: &[u8]) -> Result<(u16, u8), MsgError> {
    let mut r = Reader::new(body);
    let v = (r.read_u16()?, r.read_u8()?);
    r.finish()?;
    Ok(v)
}

/// A finite placeholder state at `pos` (zero velocity, yaw 0).
pub fn at(pos: Vec3) -> Transform {
    Transform::at(pos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use vn_repl::delta::ReceivedHistory;
    use vn_types::Tick;

    fn q() -> KinematicQuant {
        default_quant().unwrap()
    }
    fn slot(s: u16, g: u8) -> ClientSlot {
        ClientSlot::new(s, g).unwrap()
    }
    fn tr(x: f32, y: f32, yaw: f32) -> Transform {
        Transform {
            position: Vec3::new(x, y, 3.5),
            rotation: quat_of_yaw(yaw),
            velocity: Vec3::new(1.5, -2.0, 0.0),
        }
    }

    #[test]
    fn transform_survives_quantisation_within_a_centimetre() {
        let quant = q();
        for (x, y, yaw) in [
            (0.0, 0.0, 0.0),
            (-7999.9, 7999.9, 3.0),
            (12.34, -56.78, -1.2),
        ] {
            let t = tr(x, y, yaw);
            let back = dequantize(&quant, &quantize(&quant, &t).unwrap());
            assert!(
                (back.position.x - x).abs() <= 0.006,
                "{x} -> {}",
                back.position.x
            );
            assert!((back.position.y - y).abs() <= 0.006);
            assert!((back.position.z - 3.5).abs() <= 0.006);
            assert!((back.velocity.x - 1.5).abs() <= 0.06);
            let dyaw = (yaw_of(back.rotation) - yaw).rem_euclid(core::f32::consts::TAU);
            assert!(dyaw.min(core::f32::consts::TAU - dyaw) < 0.01, "yaw {yaw}");
        }
        assert!(quantize(&quant, &tr(f32::NAN, 0.0, 0.0)).is_err());
        // vn-repl clamps out-of-range values to the representable edge (+10,485.75 m here).
        let edge = dequantize(&quant, &quantize(&quant, &tr(20_000.0, 0.0, 0.0)).unwrap());
        assert!(
            (edge.position.x - 10_485.75).abs() < 0.02,
            "{}",
            edge.position.x
        );
    }

    #[test]
    fn control_messages_decode_and_archetypes_split() {
        let quant = q();
        let state = encode_state(&quant, &quantize(&quant, &tr(1.0, 2.0, 0.5)).unwrap()).unwrap();
        assert!(state.len() <= MAX_STATE_BYTES);
        assert_eq!(
            decode_state(&quant, &state).unwrap(),
            quantize(&quant, &tr(1.0, 2.0, 0.5)).unwrap()
        );
        let arch = make_archetype(2, 9).unwrap();
        assert_eq!(split_archetype(arch), Some((2, 9)));
        assert_eq!(split_archetype(9), None);
        assert_eq!(split_archetype(4 << 24), None);
        assert_eq!(make_archetype(0, 1), None);
        assert_eq!(make_archetype(1, 1 << 24), None);
        let spawn = rc::Spawn {
            slot: slot(3, 1),
            wire_id: 77,
            archetype: arch,
            flags: rc::SPAWN_FLAG_SELF,
        };
        assert_eq!(
            decode_to_client(&seal(&spawn).unwrap()).unwrap(),
            ToClient::Spawn(spawn)
        );
        let g = rc::OwnershipGrant {
            slot: slot(3, 1),
            ownership_epoch: 4,
        };
        assert_eq!(
            decode_to_client(&seal(&g).unwrap()).unwrap(),
            ToClient::Grant(g)
        );
        let r = rc::OwnershipRevoke {
            slot: slot(3, 1),
            ownership_epoch: 4,
        };
        assert_eq!(
            decode_to_client(&seal(&r).unwrap()).unwrap(),
            ToClient::Revoke(r)
        );
        let d = rc::Despawn { slot: slot(3, 1) };
        assert_eq!(
            decode_to_client(&seal(&d).unwrap()).unwrap(),
            ToClient::Despawn(d)
        );
        let c = rc::Correction {
            slot: slot(3, 1),
            ownership_epoch: 4,
            owner_seq: 65535,
            record: vn_types::BoundedBytes::from_slice(&state).unwrap(),
        };
        assert_eq!(
            decode_to_client(&seal(&c).unwrap()).unwrap(),
            ToClient::Correction(c)
        );
        let mut trailing = seal(&d).unwrap();
        trailing.push(0);
        assert!(decode_to_client(&trailing).is_err());
        // Unknown types are reported, not refused (forward compatibility); Hello is the wrong direction.
        assert_eq!(
            decode_to_client(&[0x55, 0x01, 1]).unwrap(),
            ToClient::Unknown(0x0155)
        );
        assert!(decode_to_client(&[0x01, 0x00, 1]).is_err());
    }

    #[test]
    fn snapshot_records_round_trip_with_and_without_baselines() {
        let quant = q();
        let a = quantize(&quant, &tr(10.0, 20.0, 0.1)).unwrap();
        let a2 = quantize(&quant, &tr(10.2, 20.1, 0.12)).unwrap();
        let b = quantize(&quant, &tr(-300.0, 4.0, 2.0)).unwrap();
        let recs = vec![
            (slot(1, 0), None, a),
            (slot(2, 3), None, b),
            (slot(1, 0), Some((3, a)), a2),
        ];
        let (n, bytes) = encode_snapshot(&quant, &recs).unwrap();
        assert_eq!(n, 3);
        let mut body = 33u32.to_le_bytes().to_vec();
        body.push(n);
        body.extend_from_slice(&bytes);
        let sb = parse_snapshot_body(&body).unwrap();
        assert_eq!(sb.tick, 33);
        let mut hist = ReceivedHistory::new();
        hist.insert(Tick::new(30), a);
        let (out, err) = decode_snapshot_records(&quant, &sb, |s, age| {
            (s == slot(1, 0))
                .then(|| hist.baseline(Tick::new(33), age).ok().flatten())
                .flatten()
        });
        assert_eq!(err, None);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].state, Some(a));
        assert_eq!(out[1].state, Some(b));
        assert_eq!(out[2].state, Some(a2));
        // Unknown baseline: the record is skipped, the rest still decodes.
        let recs = vec![(slot(1, 0), Some((5, a)), a2), (slot(2, 3), None, b)];
        let (n, bytes) = encode_snapshot(&quant, &recs).unwrap();
        let mut body = 40u32.to_le_bytes().to_vec();
        body.push(n);
        body.extend_from_slice(&bytes);
        let sb = parse_snapshot_body(&body).unwrap();
        let (out, err) = decode_snapshot_records(&quant, &sb, |_, _| None);
        assert_eq!(err, None);
        assert_eq!(out[0].state, None);
        assert_eq!(out[1].state, Some(b));
    }

    #[test]
    fn snapshot_encoder_stops_at_the_chunk_cap() {
        let quant = q();
        let s = quantize(&quant, &tr(1.0, 1.0, 0.0)).unwrap();
        let recs: Vec<SnapshotInput> = (0..400u16).map(|i| (slot(i % 512, 0), None, s)).collect();
        let (n, bytes) = encode_snapshot(&quant, &recs).unwrap();
        assert!(n > 40 && usize::from(n) < recs.len());
        assert!(bytes.len() <= MAX_CHUNK_BODY - 5);
    }

    #[test]
    fn owner_records_round_trip_and_refuse_truncation() {
        let quant = q();
        let recs = vec![
            OwnerRecord {
                slot: slot(0, 0),
                epoch: 1,
                seq: 9,
                state: quantize(&quant, &tr(5.0, 6.0, 1.0)).unwrap(),
            },
            OwnerRecord {
                slot: slot(511, 7),
                epoch: 65535,
                seq: 0,
                state: quantize(&quant, &tr(-5.0, 6.0, -1.0)).unwrap(),
            },
        ];
        let (n, bytes) = encode_owner(&quant, &recs).unwrap();
        let mut body = vec![n];
        body.extend_from_slice(&bytes);
        assert_eq!(decode_owner(&quant, &body).unwrap(), recs);
        assert!(decode_owner(&quant, &body[..body.len() - 1]).is_err());
        let mut padded = body.clone();
        padded.push(0);
        assert!(decode_owner(&quant, &padded).is_err());
        assert!(decode_owner(&quant, &[]).is_err());
    }

    #[test]
    fn timesync_and_budget_bodies() {
        let mut b = Vec::new();
        b.extend_from_slice(&7u32.to_le_bytes());
        b.extend_from_slice(&8u32.to_le_bytes());
        b.extend_from_slice(&9u16.to_le_bytes());
        b.extend_from_slice(&10u32.to_le_bytes());
        assert_eq!(
            parse_timesync_s2c(&b).unwrap(),
            TimeSyncS2C {
                client_time_us: 7,
                server_tick: 8,
                tick_phase: 9,
                path_token: 10
            }
        );
        assert!(parse_timesync_s2c(&b[..13]).is_err());
        assert_eq!(parse_budget_s2c(&[0, 8, 20]).unwrap(), (2048, 20));
        assert!(parse_budget_s2c(&[0, 8, 20, 0]).is_err());
        assert_eq!(pack_version("1.2.3"), (1 << 24) | (2 << 16) | 3);
        assert_eq!(pack_version("0.0.0-dev"), 0);
        assert_eq!(pack_version("garbage"), 0);
        assert_eq!(
            pack_version("999.999.99999"),
            (255 << 24) | (255 << 16) | 0xFFFF
        );
    }

    proptest! {
        #[test]
        fn decoders_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..1400)) {
            let quant = q();
            let _ = decode_to_client(&bytes);
            let _ = decode_hello(&bytes);
            let _ = decode_owner(&quant, &bytes);
            let _ = parse_timesync_s2c(&bytes);
            let _ = parse_timesync_c2s(&bytes);
            let _ = parse_budget_s2c(&bytes);
            if let Ok(sb) = parse_snapshot_body(&bytes) {
                let _ = decode_snapshot_records(&quant, &sb, |_, _| Some(QuantKin::default()));
                let _ = decode_snapshot_records(&quant, &sb, |_, _| None);
            }
        }

        #[test]
        fn mutated_corrections_never_panic(pos in any::<usize>(), byte in any::<u8>()) {
            let quant = q();
            let state = encode_state(&quant, &quantize(&quant, &tr(1.0, 2.0, 0.5)).unwrap()).unwrap();
            let mut b = seal(&rc::Correction {
                slot: slot(3, 1), ownership_epoch: 2, owner_seq: 1,
                record: vn_types::BoundedBytes::from_slice(&state).unwrap(),
            }).unwrap();
            let p = pos % b.len();
            b[p] = byte;
            if let Ok(ToClient::Correction(c)) = decode_to_client(&b) {
                let _ = decode_state(&quant, c.record.as_slice());
            }
        }

        #[test]
        fn owner_round_trip(x in -8000.0f32..8000.0, y in -8000.0f32..8000.0, yaw in -3.1f32..3.1,
                            s in 0u16..512, g in 0u8..8, epoch in any::<u16>(), seq in any::<u16>()) {
            let quant = q();
            let rec = OwnerRecord { slot: slot(s, g), epoch, seq, state: quantize(&quant, &tr(x, y, yaw)).unwrap() };
            let (n, bytes) = encode_owner(&quant, &[rec]).unwrap();
            let mut body = vec![n];
            body.extend_from_slice(&bytes);
            prop_assert_eq!(decode_owner(&quant, &body).unwrap(), vec![rec]);
        }
    }
}
