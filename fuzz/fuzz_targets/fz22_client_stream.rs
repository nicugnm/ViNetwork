// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-22 (threat model §10, gate M1): what a malicious server sends the client core (`vn-client-core`): CONTROL
//! messages, SNAPSHOT bodies and their delta records (against baselines), OWNER echoes, TIMESYNC and BUDGET
//! bodies, kinematic keyframes, the resource list and script events with their payload values.
//!
//! Oracles beyond "no panic" (a panic here would cross `ffi_guard` into the game process, A1):
//! - SNAPSHOT records decode to at most `count` records, delta records only against a baseline the client has;
//! - keyframes, resource lists, script events and payload values are canonical: whatever decodes re-encodes to
//!   the same bytes (`encode_state`, `seal_resource_list`, `seal_envelope`, `encode_value`);
//! - payload values respect the documented bounds: depth ≤ `MAX_DEPTH` and ≤ `MAX_ELEMENTS` elements (§10 "depth
//!   ≤ 64" is the codec ceiling; the payload codec documents 32).
#![no_main]

use std::collections::HashMap;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use vn_client_core::msgs::{self, SnapshotBody};
use vn_client_core::scriptwire::{self, MAX_DEPTH, MAX_ELEMENTS};
use vn_repl::schema::{KinematicQuant, QuantKin};
use vn_runtime_core::value::Value;

fn quant() -> &'static KinematicQuant {
    static Q: OnceLock<KinematicQuant> = OnceLock::new();
    Q.get_or_init(|| msgs::default_quant().unwrap_or_else(|e| panic!("harness quant: {e:?}")))
}

/// (depth, elements) of a value: a scalar is depth 0, one element.
fn shape(v: &Value) -> (usize, usize) {
    match v {
        Value::Array(items) => {
            let (d, n) = items
                .iter()
                .map(shape)
                .fold((0, 0), |(d, n), (d2, n2)| (d.max(d2), n + n2));
            (d + 1, n + 1)
        }
        Value::Map(entries) => {
            let (d, n) = entries
                .iter()
                .map(|(_, v)| shape(v))
                .fold((0, 0), |(d, n), (d2, n2)| (d.max(d2), n + n2 + 1));
            (d + 1, n + 1)
        }
        _ => (0, 1),
    }
}

fn value(bytes: &[u8]) {
    let Ok(v) = scriptwire::decode_value(bytes) else {
        return;
    };
    let (depth, elements) = shape(&v);
    if depth > MAX_DEPTH {
        panic!("payload value of depth {depth} decoded (MAX_DEPTH {MAX_DEPTH})");
    }
    if elements > MAX_ELEMENTS {
        panic!("payload value of {elements} elements decoded (MAX_ELEMENTS {MAX_ELEMENTS})");
    }
    match scriptwire::encode_value(&v, bytes.len() + 64) {
        Ok(again) if again == bytes => {}
        other => panic!(
            "non-canonical payload value accepted ({} B): {:?}",
            bytes.len(),
            other.map(|b| b.len())
        ),
    }
}

fn snapshot(body: &[u8], baselines: &mut HashMap<(u16, u8), QuantKin>) {
    let Ok(s): Result<SnapshotBody<'_>, _> = msgs::parse_snapshot_body(body) else {
        return;
    };
    let mut asked = Vec::new();
    let (recs, _err) = msgs::decode_snapshot_records(quant(), &s, |slot, age| {
        asked.push((slot, age));
        baselines.get(&(slot.slot(), age)).copied()
    });
    if recs.len() > usize::from(s.count) {
        panic!("{} records decoded for count {}", recs.len(), s.count);
    }
    for r in &recs {
        if r.baseline_age != 0
            && r.state.is_some()
            && !baselines.contains_key(&(r.slot.slot(), r.baseline_age))
        {
            panic!(
                "delta record for {:?} decoded without the baseline it names",
                r.slot
            );
        }
    }
    for r in recs {
        if let Some(q) = r.state {
            baselines.insert((r.slot.slot(), 1), q);
        }
    }
}

fn keyframe(bytes: &[u8]) {
    let Ok(q) = msgs::decode_state(quant(), bytes) else {
        return;
    };
    match msgs::encode_state(quant(), &q) {
        Ok(again) if again == bytes => {}
        other => panic!("non-canonical keyframe accepted: {other:?} vs {bytes:02x?}"),
    }
}

/// Same message type and body; the version byte may differ (B1: an accepted N−1 message re-seals at N).
fn same_message(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.len() >= 3 && a[..2] == b[..2] && a[3..] == b[3..]
}

fn resource_list(msg: &[u8]) {
    let Ok(l) = scriptwire::decode_resource_list(msg) else {
        return;
    };
    match scriptwire::seal_resource_list(&l) {
        Ok(again) if same_message(&again, msg) => {}
        other => panic!(
            "non-canonical resource list accepted: {:?}",
            other.map(|b| b.len())
        ),
    }
}

fn script_event(msg: &[u8]) {
    let Ok(ev) = scriptwire::decode_script_event(msg, 16 * 1024) else {
        return;
    };
    let (depth, _) = shape(&ev.payload);
    if depth > MAX_DEPTH {
        panic!("script event payload of depth {depth} decoded");
    }
    match vn_proto::control::seal_envelope(&ev) {
        Ok(again) if same_message(&again, msg) => {}
        other => panic!(
            "non-canonical script event accepted: {:?}",
            other.map(|b| b.len())
        ),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    match sel % 8 {
        0 => {
            let _ = msgs::decode_to_client(rest);
            let _ = msgs::decode_hello(rest);
        }
        1 => {
            // Several SNAPSHOT bodies in a row share the client's baselines.
            let mut baselines = HashMap::new();
            for body in vn_fuzz::split_messages(rest, 8) {
                snapshot(body, &mut baselines);
            }
        }
        2 => {
            let _ = msgs::decode_owner(quant(), rest);
        }
        3 => {
            let _ = msgs::parse_timesync_s2c(rest);
            let _ = msgs::parse_timesync_c2s(rest);
            let _ = msgs::parse_budget_s2c(rest);
        }
        4 => keyframe(rest),
        5 => resource_list(rest),
        6 => script_event(rest),
        _ => value(rest),
    }
});
