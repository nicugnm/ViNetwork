// SPDX-License-Identifier: MIT OR Apache-2.0
#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects))] // validation module (ADR-0001 §4 I0)
//! Script traffic between the client core and the server: the resource list and script net events (shared by the
//! client core, the gateway and the server's executors; moved here from `vn_client_core::scriptwire`, which re-exports
//! it, so both ends speak one codec).
//!
//! **Provisional, `[INVENTED]` wire (M2):** `vn-proto` reserves `0x3000..=0x6FFF` for IDL-generated script events
//! (one type id per event, from the `vn-idl` lock ordinals) but neither those ids, nor their codecs, nor a message
//! that tells a client which resources to run exist yet (network-architect, runtime-architect). Until they do, the
//! client core speaks two messages from the optional-extension range `0x8000..=0xFFFF`, framed like every reliable
//! framework message (`type u16 ‖ ver u8 ‖ body`, `vn_proto::control`):
//!
//! | Id | Channel | Direction | Body |
//! |---|---|---|---|
//! | [`types::RESOURCE_LIST`] | CONTROL | S→C | assets origin, then per resource: name, manifest digest, approved client capabilities |
//! | [`types::SCRIPT_EVENT`] | EVENTS | both | resource, event name (its schema id), payload ([`encode_value`]) |
//!
//! The payload codec carries the runtime's marshalled [`Value`] (contracts A6: values cross VM boundaries by copy):
//! tag `u8` then `0` nil, `1` false, `2` true, `3` finite `f64`, `4` string, `5` buffer (varint length + bytes),
//! `6` array (varint count + items), `7` map (varint count + key/value pairs; keys are a number or a string, strictly
//! ascending in the runtime's key order, so each value has exactly one encoding). Bounded: depth ≤ [`MAX_DEPTH`],
//! ≤ [`MAX_ELEMENTS`] elements, and the channel caps (contracts §5.11: client reliable messages ≤ 16 KB).
//!
//! Every decoder is bounded and panic-free on hostile input (ADR-0001 §4 I0).

use crate::value::{FiniteF64, MapKey, Value};
use vn_proto::channel::{MAX_CLIENT_RELIABLE_MESSAGE, MAX_SERVER_RELIABLE_MESSAGE};
use vn_proto::control::{Envelope, decode_message, open_envelope, seal_envelope};
use vn_types::codec::{
    DecodeError, EncodeError, MessageType, Reader, SchemaVersion, Versioned, Writer,
};
use vn_types::{Decode, Encode, ResourceId};

/// Message type ids (optional-extension range, `[INVENTED]`).
pub mod types {
    use vn_types::codec::MessageType;
    /// `ResourceList` (S→C, CONTROL).
    pub const RESOURCE_LIST: MessageType = MessageType::new(0x8101);
    /// `ScriptEvent` (both directions, EVENTS).
    pub const SCRIPT_EVENT: MessageType = MessageType::new(0x8102);
}

/// Longest assets origin (`https://host[:port]`) [INVENTED].
pub const MAX_ORIGIN: usize = 256;
/// Most resources in one list [INVENTED].
pub const MAX_RESOURCES: usize = 64;
/// Most approved capabilities per resource [INVENTED].
pub const MAX_APPROVED: usize = 32;
/// Longest capability id.
pub const MAX_CAPABILITY_ID: usize = 128;
/// Longest event name: a schema id (`vn:types/core` `schema-id`, `@vn max-len=160`).
pub const MAX_EVENT_NAME: usize = 160;
/// Deepest payload nesting [INVENTED; the runtime's marshalling cap is 64]: at most this many arrays and maps nested
/// inside one another (a scalar adds no level). Encode and decode count containers the same way (W3secu-7).
pub const MAX_DEPTH: usize = 32;
/// Most payload elements [INVENTED].
pub const MAX_ELEMENTS: usize = 4096;

/// One resource the server tells the client to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceEntry {
    /// Resource name.
    pub name: ResourceId,
    /// SHA-256 of the asset manifest payload (vn-assets: the manifest's content address).
    pub manifest: [u8; 32],
    /// Client capabilities the operator approved for it (capability ids; the client ceiling still applies).
    pub approved: Vec<String>,
}

/// `ResourceList` (S→C). Replaces the previous list: resources not named any more are stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceList {
    /// HTTPS origin the assets are served from.
    pub origin: String,
    /// The resources, in load order.
    pub resources: Vec<ResourceEntry>,
}

/// An event name on the wire: the event's schema id (`<package>/<interface>.<type>`, e.g. `acme:shop/types.stock`)
/// or a plain name, `[a-z0-9_.:/@-]{1,160}` [INVENTED grammar until the IDL fixes one].
fn is_event_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_EVENT_NAME
        && s.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'_' | b'.' | b'-' | b':' | b'/' | b'@')
        })
}

impl Encode for ResourceList {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_str(&self.origin, MAX_ORIGIN)?;
        w.write_seq_len(self.resources.len(), MAX_RESOURCES)?;
        for r in &self.resources {
            r.name.encode(w)?;
            w.write_raw(&r.manifest)?;
            w.write_seq_len(r.approved.len(), MAX_APPROVED)?;
            for c in &r.approved {
                w.write_str(c, MAX_CAPABILITY_ID)?;
            }
        }
        Ok(())
    }
}

impl Versioned for ResourceList {
    const TYPE: MessageType = types::RESOURCE_LIST;
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = MAX_SERVER_RELIABLE_MESSAGE;
    fn decode_body(_version: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let origin = r.read_str(MAX_ORIGIN)?.to_owned();
        let n = r.read_seq_len(MAX_RESOURCES)?;
        let mut resources = Vec::with_capacity(n.min(r.remaining()));
        for _ in 0..n {
            let name = ResourceId::decode(r)?;
            let manifest = r.read_array::<32>()?;
            let k = r.read_seq_len(MAX_APPROVED)?;
            let mut approved = Vec::with_capacity(k.min(r.remaining()));
            for _ in 0..k {
                approved.push(r.read_str(MAX_CAPABILITY_ID)?.to_owned());
            }
            resources.push(ResourceEntry {
                name,
                manifest,
                approved,
            });
        }
        r.finish()?;
        Ok(Self { origin, resources })
    }
}

/// `ScriptEvent`: one script net event of `resource` (both directions).
#[derive(Debug, Clone, PartialEq)]
pub struct ScriptEvent {
    /// The declaring resource (the server's sim/service side of it, or this client's side).
    pub resource: ResourceId,
    /// Event name: the schema id of the event (`[a-z0-9_.:/@-]{1,160}`).
    pub event: String,
    /// Payload.
    pub payload: Value,
}

impl Encode for ScriptEvent {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        if !is_event_name(&self.event) {
            return Err(EncodeError::InvalidValue { what: "event name" });
        }
        self.resource.encode(w)?;
        w.write_str(&self.event, MAX_EVENT_NAME)?;
        let mut budget = MAX_ELEMENTS;
        write_value(w, &self.payload, 0, &mut budget)
    }
}

impl Versioned for ScriptEvent {
    const TYPE: MessageType = types::SCRIPT_EVENT;
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    // The larger of the two directions; [`ScriptEvent::seal_c2s`] enforces the client cap.
    const MAX_ENCODED_LEN: usize = MAX_SERVER_RELIABLE_MESSAGE;
    fn decode_body(_version: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let resource = ResourceId::decode(r)?;
        let event = r.read_str(MAX_EVENT_NAME)?;
        if !is_event_name(event) {
            return Err(DecodeError::InvalidValue { what: "event name" });
        }
        let mut budget = MAX_ELEMENTS;
        let payload = read_value(r, 0, &mut budget)?;
        r.finish()?;
        Ok(Self {
            resource,
            event: event.to_owned(),
            payload,
        })
    }
}

/// Why a script message could not be encoded or decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError(pub String);

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl ScriptEvent {
    /// Seal for the client → server direction (≤ 16 KB, contracts §5.11).
    pub fn seal_c2s(&self) -> Result<Vec<u8>, WireError> {
        let b = seal_envelope(self).map_err(|e| WireError(e.to_string()))?;
        if b.len() > MAX_CLIENT_RELIABLE_MESSAGE {
            return Err(WireError(format!(
                "script event of {} bytes exceeds the {MAX_CLIENT_RELIABLE_MESSAGE}-byte client cap",
                b.len()
            )));
        }
        Ok(b)
    }
    /// Seal for the server → client direction (≤ 64 KB).
    pub fn seal_s2c(&self) -> Result<Vec<u8>, WireError> {
        seal_envelope(self).map_err(|e| WireError(e.to_string()))
    }
}

/// Seal a resource list (server side and tests).
pub fn seal_resource_list(list: &ResourceList) -> Result<Vec<u8>, WireError> {
    seal_envelope(list).map_err(|e| WireError(e.to_string()))
}

/// The message type of a reliable message, if it has an envelope.
pub fn message_type(msg: &[u8]) -> Option<MessageType> {
    open_envelope(msg).ok().map(|e: Envelope<'_>| e.ty)
}

/// Decode a `ResourceList` (CONTROL).
pub fn decode_resource_list(msg: &[u8]) -> Result<ResourceList, WireError> {
    let env = open_envelope(msg).map_err(|e| WireError(e.to_string()))?;
    decode_message::<ResourceList>(&env).map_err(|e| WireError(e.to_string()))
}

/// Decode a `ScriptEvent` (EVENTS), refusing more than `max` bytes.
pub fn decode_script_event(msg: &[u8], max: usize) -> Result<ScriptEvent, WireError> {
    if msg.len() > max {
        return Err(WireError(format!("script event of {} bytes", msg.len())));
    }
    let env = open_envelope(msg).map_err(|e| WireError(e.to_string()))?;
    decode_message::<ScriptEvent>(&env).map_err(|e| WireError(e.to_string()))
}

fn take(budget: &mut usize) -> Result<(), DecodeError> {
    *budget = budget.checked_sub(1).ok_or(DecodeError::InvalidValue {
        what: "payload element count",
    })?;
    Ok(())
}

/// Encode a payload value (also used to size payloads before they are queued).
pub fn encode_value(v: &Value, max: usize) -> Result<Vec<u8>, WireError> {
    let mut w = Writer::new(max);
    let mut budget = MAX_ELEMENTS;
    write_value(&mut w, v, 0, &mut budget).map_err(|e| WireError(e.to_string()))?;
    Ok(w.into_vec())
}

/// Decode a payload value; the whole input must be consumed.
pub fn decode_value(bytes: &[u8]) -> Result<Value, WireError> {
    let mut r = Reader::new(bytes);
    let mut budget = MAX_ELEMENTS;
    let v = read_value(&mut r, 0, &mut budget).map_err(|e| WireError(e.to_string()))?;
    r.finish().map_err(|e| WireError(e.to_string()))?;
    Ok(v)
}

fn write_key(w: &mut Writer, k: &MapKey) -> Result<(), EncodeError> {
    match k {
        MapKey::Num(n) => {
            w.write_u8(3)?;
            w.write_f64_finite(n.get())
        }
        MapKey::Str(s) => {
            w.write_u8(4)?;
            w.write_bytes(s, usize::MAX)
        }
    }
}

/// A container (array or map) at `depth` (0 = the root) is the `depth + 1`-th nested container: refused beyond
/// [`MAX_DEPTH`], so 33 nested containers are refused even when the innermost one is empty (W3secu-7: the bound
/// used to count nodes, letting an empty 33rd container through both encode and decode).
fn container_fits(depth: usize) -> Result<(), &'static str> {
    if depth >= MAX_DEPTH {
        Err("payload nesting")
    } else {
        Ok(())
    }
}

fn write_value(
    w: &mut Writer,
    v: &Value,
    depth: usize,
    budget: &mut usize,
) -> Result<(), EncodeError> {
    if depth > MAX_DEPTH {
        return Err(EncodeError::InvalidValue {
            what: "payload nesting",
        });
    }
    *budget = budget.checked_sub(1).ok_or(EncodeError::InvalidValue {
        what: "payload element count",
    })?;
    let deeper = depth.saturating_add(1);
    match v {
        Value::Nil => w.write_u8(0),
        Value::Bool(false) => w.write_u8(1),
        Value::Bool(true) => w.write_u8(2),
        Value::Number(n) => {
            w.write_u8(3)?;
            w.write_f64_finite(*n)
        }
        Value::String(s) => {
            w.write_u8(4)?;
            w.write_bytes(s, usize::MAX)
        }
        Value::Buffer(b) => {
            w.write_u8(5)?;
            w.write_bytes(b, usize::MAX)
        }
        Value::Array(items) => {
            container_fits(depth).map_err(|what| EncodeError::InvalidValue { what })?;
            w.write_u8(6)?;
            w.write_seq_len(items.len(), MAX_ELEMENTS)?;
            for i in items {
                write_value(w, i, deeper, budget)?;
            }
            Ok(())
        }
        Value::Map(entries) => {
            container_fits(depth).map_err(|what| EncodeError::InvalidValue { what })?;
            w.write_u8(7)?;
            w.write_seq_len(entries.len(), MAX_ELEMENTS)?;
            let mut prev: Option<&MapKey> = None;
            for (k, val) in entries {
                if prev.is_some_and(|p| p >= k) {
                    return Err(EncodeError::InvalidValue {
                        what: "map keys out of order",
                    });
                }
                prev = Some(k);
                *budget = budget.checked_sub(1).ok_or(EncodeError::InvalidValue {
                    what: "payload element count",
                })?;
                write_key(w, k)?;
                write_value(w, val, deeper, budget)?;
            }
            Ok(())
        }
    }
}

fn read_key(r: &mut Reader<'_>) -> Result<MapKey, DecodeError> {
    match r.read_u8()? {
        3 => FiniteF64::new(r.read_f64_finite()?)
            .map(MapKey::Num)
            .ok_or(DecodeError::InvalidValue { what: "map key" }),
        4 => Ok(MapKey::Str(r.read_bytes(r.remaining())?.to_vec())),
        _ => Err(DecodeError::InvalidValue {
            what: "map key tag",
        }),
    }
}

fn read_value(r: &mut Reader<'_>, depth: usize, budget: &mut usize) -> Result<Value, DecodeError> {
    // The same bound as [`write_value`]: a decoded value can always be re-encoded (FZ-22 finding: the reader's own
    // nesting ceiling is the codec's 64, twice the documented `MAX_DEPTH`).
    if depth > MAX_DEPTH {
        return Err(DecodeError::InvalidValue {
            what: "payload nesting",
        });
    }
    let deeper = depth.saturating_add(1);
    take(budget)?;
    let tag = r.read_u8()?;
    match tag {
        0 => Ok(Value::Nil),
        1 => Ok(Value::Bool(false)),
        2 => Ok(Value::Bool(true)),
        3 => Ok(Value::Number(r.read_f64_finite()?)),
        4 => Ok(Value::String(r.read_bytes(r.remaining())?.to_vec())),
        5 => Ok(Value::Buffer(r.read_bytes(r.remaining())?.to_vec())),
        6 => r.nested(|r| {
            container_fits(depth).map_err(|what| DecodeError::InvalidValue { what })?;
            let n = r.read_seq_len(MAX_ELEMENTS)?;
            let mut items = Vec::with_capacity(n.min(r.remaining()));
            for _ in 0..n {
                items.push(read_value(r, deeper, budget)?);
            }
            Ok(Value::Array(items))
        }),
        7 => r.nested(|r| {
            container_fits(depth).map_err(|what| DecodeError::InvalidValue { what })?;
            let n = r.read_seq_len(MAX_ELEMENTS)?;
            let mut entries: Vec<(MapKey, Value)> = Vec::with_capacity(n.min(r.remaining()));
            for _ in 0..n {
                take(budget)?;
                let k = read_key(r)?;
                if entries.last().is_some_and(|(p, _)| *p >= k) {
                    return Err(DecodeError::InvalidValue {
                        what: "map keys out of order",
                    });
                }
                let v = read_value(r, deeper, budget)?;
                entries.push((k, v));
            }
            Ok(Value::Map(entries))
        }),
        _ => Err(DecodeError::InvalidValue { what: "value tag" }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn rid(s: &str) -> ResourceId {
        ResourceId::new(s).unwrap()
    }

    #[test]
    fn resource_list_round_trip() {
        let l = ResourceList {
            origin: "https://127.0.0.1:4443".into(),
            resources: vec![ResourceEntry {
                name: rid("hello"),
                manifest: [7; 32],
                approved: vec!["player-control".into()],
            }],
        };
        let b = seal_resource_list(&l).unwrap();
        assert_eq!(message_type(&b), Some(types::RESOURCE_LIST));
        assert_eq!(decode_resource_list(&b).unwrap(), l);
        // Trailing bytes are refused.
        let mut t = b.clone();
        t.push(0);
        assert!(decode_resource_list(&t).is_err());
    }

    #[test]
    fn script_event_round_trip_and_caps() {
        let e = ScriptEvent {
            resource: rid("hello"),
            event: "greet".into(),
            payload: Value::record([
                ("text", Value::str("hi")),
                ("n", Value::Number(3.0)),
                ("list", Value::Array(vec![Value::Bool(true), Value::Nil])),
            ]),
        };
        let b = e.seal_c2s().unwrap();
        assert_eq!(decode_script_event(&b, 16 * 1024).unwrap(), e);
        assert!(decode_script_event(&b, 4).is_err(), "size cap");
        let big = ScriptEvent {
            payload: Value::String(vec![b'x'; 20 * 1024]),
            ..e.clone()
        };
        assert!(big.seal_c2s().is_err(), "16 KB client cap");
        assert!(big.seal_s2c().is_ok());
        for bad in ["Greet!", "", "a b", "x\u{0}", "caf\u{e9}"] {
            let bad_name = ScriptEvent {
                event: bad.into(),
                ..e.clone()
            };
            assert!(bad_name.seal_s2c().is_err(), "{bad:?}");
        }
        let long = ScriptEvent {
            event: "a".repeat(MAX_EVENT_NAME + 1),
            ..e.clone()
        };
        assert!(long.seal_s2c().is_err());
        let schema = ScriptEvent {
            event: "acme:shop@0.1.0/types.stock".into(),
            ..e
        };
        let b = schema.seal_s2c().unwrap();
        assert_eq!(decode_script_event(&b, 1 << 16).unwrap(), schema);
    }

    #[test]
    fn hostile_payloads_are_refused() {
        // Non-finite number.
        let mut nan = vec![3u8];
        nan.extend_from_slice(&f64::NAN.to_le_bytes());
        assert!(decode_value(&nan).is_err());
        // Unknown tag, truncated string, trailing byte.
        assert!(decode_value(&[9]).is_err());
        assert!(decode_value(&[4, 5, b'a']).is_err());
        assert!(decode_value(&[0, 0]).is_err());
        // Map keys out of order and duplicated.
        let m = |a: &str, b: &str| {
            let mut v = vec![7u8, 2];
            for k in [a, b] {
                v.push(4);
                v.push(k.len() as u8);
                v.extend_from_slice(k.as_bytes());
                v.push(0);
            }
            v
        };
        assert!(decode_value(&m("a", "b")).is_ok());
        assert!(decode_value(&m("b", "a")).is_err());
        assert!(decode_value(&m("a", "a")).is_err());
        // Nesting bomb: 200 nested arrays of one element.
        let mut deep = Vec::new();
        for _ in 0..200 {
            deep.extend_from_slice(&[6, 1]);
        }
        deep.push(0);
        assert!(decode_value(&deep).is_err());
        // Element bomb: a huge declared count with no items.
        assert!(decode_value(&[6, 0xff, 0xff, 0x03]).is_err());
    }

    fn nested(depth: usize) -> Value {
        let mut v = Value::Nil;
        for _ in 0..depth {
            v = Value::Array(vec![v]);
        }
        v
    }

    #[test]
    fn decode_refuses_what_encode_refuses_at_the_depth_bound() {
        // FZ-22 regression (fuzz/artifacts/fz22_client_stream/value-depth-above-MAX_DEPTH.bin): the decoder used the
        // reader's nesting ceiling (64), so values nested 33..64 deep decoded but could not be re-encoded.
        let ok = nested(MAX_DEPTH);
        let b = encode_value(&ok, 1 << 16).unwrap();
        assert_eq!(decode_value(&b).unwrap(), ok);
        assert!(encode_value(&nested(MAX_DEPTH + 1), 1 << 16).is_err());
        let mut deep = Vec::new();
        for _ in 0..=MAX_DEPTH {
            deep.extend_from_slice(&[6, 1]);
        }
        deep.push(0);
        assert!(
            decode_value(&deep).is_err(),
            "depth {} decoded",
            MAX_DEPTH + 1
        );
        // The same bound inside a ScriptEvent payload.
        let ev = ScriptEvent {
            resource: rid("hello"),
            event: "greet".into(),
            payload: ok,
        };
        let mut sealed = ev.seal_s2c().unwrap();
        let at = sealed.len() - 1; // the innermost Nil
        sealed.splice(at..at, [6u8, 1]);
        assert!(decode_script_event(&sealed, 1 << 16).is_err());
    }

    /// W3secu-7 regression: 33 nested containers whose innermost one is empty used to pass encode and decode
    /// (the bound counted nodes, and an empty container adds none below it); depth counts containers now, as the
    /// FZ-22 oracle does.
    #[test]
    fn thirty_three_nested_containers_are_refused_even_with_an_empty_innermost_one() {
        let mut v = Value::Array(Vec::new());
        for _ in 1..=MAX_DEPTH {
            v = Value::Array(vec![v]);
        }
        // 33 arrays.
        assert!(
            encode_value(&v, 1 << 16).is_err(),
            "encode accepted 33 containers"
        );
        let mut bytes = Vec::new();
        for _ in 0..MAX_DEPTH {
            bytes.extend_from_slice(&[6, 1]);
        }
        bytes.extend_from_slice(&[6, 0]); // the 33rd, empty
        assert!(
            decode_value(&bytes).is_err(),
            "decode accepted 33 containers"
        );
        // Maps count the same way.
        let mut m = Value::Map(Vec::new());
        for _ in 1..=MAX_DEPTH {
            m = Value::Map(vec![(MapKey::str("k"), m)]);
        }
        assert!(encode_value(&m, 1 << 16).is_err());
        // 32 nested containers, the innermost empty, still pass both ways.
        let mut ok = Value::Array(Vec::new());
        for _ in 1..MAX_DEPTH {
            ok = Value::Array(vec![ok]);
        }
        let b = encode_value(&ok, 1 << 16).unwrap();
        assert_eq!(decode_value(&b).unwrap(), ok);
    }

    fn value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Nil),
            any::<bool>().prop_map(Value::Bool),
            (-1e9f64..1e9).prop_map(Value::Number),
            "[a-z]{0,8}".prop_map(|s| Value::str(&s)),
            proptest::collection::vec(any::<u8>(), 0..8).prop_map(Value::Buffer),
        ];
        leaf.prop_recursive(4, 32, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                proptest::collection::btree_map("[a-z]{1,4}", inner, 0..4).prop_map(|m| {
                    Value::record(m.iter().map(|(k, v)| (k.as_str(), v.clone())))
                }),
            ]
        })
    }

    proptest! {
        #[test]
        fn values_round_trip(v in value()) {
            let b = encode_value(&v, 1 << 20).unwrap();
            prop_assert_eq!(decode_value(&b).unwrap(), v);
        }

        #[test]
        fn decoding_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = decode_value(&bytes);
            let _ = decode_script_event(&bytes, 1 << 16);
            let _ = decode_resource_list(&bytes);
        }
    }
}
