// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-13 (threat model §10, gate M1): the crash-ring decoder (`vn-server` `ring`; ADR-0001 rev 4 §4 I3, Q3, Q5).
//!
//! The ring is written by a sim child that may be compromised, so its image is hostile. Two input shapes:
//! raw images, and images built from fuzzer-chosen records (valid CRCs) with corruptions, so the decoder's
//! acceptance paths are reached. Oracles:
//! - `decode` is total, returns at most `SLOTS` records with strictly increasing sequence numbers, and every
//!   returned record re-encodes to bytes that decode to it;
//! - `attribution` names only an input record with a session and a Cell, and only the newest record;
//! - Q5: `accept_attribution` returns a session only when the record's Cell was held by the dead child, and then
//!   exactly the record's session and entity (a forged ring cannot name a stranger's session);
//! - for built images, the attribution equals the model's (the newest intact record by sequence).
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vn_server::ring::{self, Kind, RECORD, RING_BYTES, Record, SLOTS};
use vn_types::{CellId, NodeId};

#[derive(Arbitrary, Debug)]
struct Rec {
    kind: u8,
    seq: u16,
    tick: u32,
    session: u8,
    entity: u8,
    cell: u8,
    slot: u8,
    corrupt: Option<(u8, u8)>,
}

#[derive(Arbitrary, Debug)]
struct Input {
    raw: bool,
    dead: u8,
    /// Which Cells (1..=8) the dead child held: bit c-1.
    held: u8,
    recs: Vec<Rec>,
    bytes: Vec<u8>,
}

fn kind(k: u8) -> Kind {
    match k % 3 {
        0 => Kind::Tick,
        1 => Kind::Input,
        _ => Kind::InputsDone,
    }
}

fuzz_target!(|inp: Input| {
    let dead = NodeId::new(u32::from(inp.dead % 4) + 1);
    let held = inp.held;
    // Cell c (1..=8) is held by `dead` if bit c-1 is set, else by node 99; others by nobody.
    let held_by = |c: CellId| -> Option<NodeId> {
        match c.get() {
            c @ 1..=8 => Some(if held & (1 << (c - 1)) != 0 {
                dead
            } else {
                NodeId::new(99)
            }),
            _ => None,
        }
    };
    let mut model: Option<Record> = None;
    let image: Vec<u8> = if inp.raw {
        inp.bytes.iter().copied().take(RING_BYTES + 128).collect()
    } else {
        let mut img = vec![0u8; RING_BYTES];
        let mut intact: Vec<Option<Record>> = vec![None; SLOTS];
        for r in inp.recs.iter().take(SLOTS * 2) {
            let rec = Record {
                kind: kind(r.kind),
                seq: u64::from(r.seq) + 1,
                tick: u64::from(r.tick),
                session: u64::from(r.session),
                entity: u64::from(r.entity),
                cell: u32::from(r.cell % 10),
                player: 1,
            };
            let slot = usize::from(r.slot) % SLOTS;
            let mut b = rec.encode();
            let mut ok = true;
            if let Some((pos, x)) = r.corrupt
                && x != 0
            {
                b[usize::from(pos) % RECORD] ^= x;
                ok = false;
            }
            img[slot * RECORD..(slot + 1) * RECORD].copy_from_slice(&b);
            intact[slot] = ok.then_some(rec);
        }
        // The model: every intact slot, newest sequence wins (duplicates keep the lowest slot's, as decode does).
        let mut all: Vec<Record> = intact.iter().flatten().copied().collect();
        all.sort_by_key(|r| r.seq);
        all.dedup_by_key(|r| r.seq);
        model = all.last().copied();
        img
    };
    let recs = ring::decode(&image);
    if recs.len() > SLOTS {
        panic!("{} records decoded from one ring", recs.len());
    }
    for w in recs.windows(2) {
        if w[0].seq >= w[1].seq {
            panic!(
                "records out of order or duplicated: {} then {}",
                w[0].seq, w[1].seq
            );
        }
    }
    for r in &recs {
        if Record::decode(&r.encode()) != Some(*r) {
            panic!("record does not round-trip: {r:?}");
        }
    }
    if !inp.raw && recs.last().copied() != model {
        // A corrupted slot may still decode if the xor kept magic, CRC and zero padding valid (2^-32): only report
        // a difference the corruption cannot explain.
        let corrupted = inp
            .recs
            .iter()
            .any(|r| r.corrupt.is_some_and(|(_, x)| x != 0));
        if !corrupted {
            panic!(
                "newest record {:?} differs from the model {model:?}",
                recs.last()
            );
        }
    }
    let Some(a) = ring::attribution(&recs) else {
        return;
    };
    if Some(a) != recs.last().copied() || a.kind != Kind::Input || a.session == 0 || a.cell == 0 {
        panic!("attribution {a:?} is not the newest input record with a session and a Cell");
    }
    if let Some((s, e, c)) = ring::accept_attribution(&a, dead, held_by) {
        if held_by(c) != Some(dead) {
            panic!(
                "Q5: quarantined session {s:?} in Cell {c:?}, which the dead child did not hold"
            );
        }
        if s.get() != a.session || e.get() != a.entity || c.get() != a.cell {
            panic!("accepted attribution names another session, entity or Cell than its record");
        }
    }
});
