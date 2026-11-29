// SPDX-License-Identifier: MIT OR Apache-2.0
//! Criterion benchmarks for the codec hot paths (varints, ids, a bus-sized composite).

use core::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use vn_types::codec::{Reader, Writer, decode_exact, encode_to_vec};
use vn_types::{
    AuthorityEpoch, BoundedBytes, BoundedVec, CellId, CellLeaseToken, Decode, DecodeError, Encode,
    EncodeError, EntityId, LeaseEpoch, Tick, Vec3,
};

/// Roughly the shape of a Ghost/Offer record header plus a small state blob.
struct Record {
    lease: CellLeaseToken,
    entity: EntityId,
    epoch: AuthorityEpoch,
    tick: Tick,
    pos: Vec3,
    unit: BoundedVec<EntityId, 64>,
    state: BoundedBytes<4096>,
}

impl Encode for Record {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.lease.encode(w)?;
        self.entity.encode(w)?;
        self.epoch.encode(w)?;
        self.tick.encode(w)?;
        self.pos.encode(w)?;
        self.unit.encode(w)?;
        self.state.encode(w)
    }
}

impl<'de> Decode<'de> for Record {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            lease: Decode::decode(r)?,
            entity: Decode::decode(r)?,
            epoch: Decode::decode(r)?,
            tick: Decode::decode(r)?,
            pos: Decode::decode(r)?,
            unit: Decode::decode(r)?,
            state: Decode::decode(r)?,
        })
    }
}

fn sample() -> Record {
    Record {
        lease: CellLeaseToken {
            cell: CellId::new(17),
            lease_epoch: LeaseEpoch::new(3),
        },
        entity: EntityId::new(1 << 40).unwrap(),
        epoch: AuthorityEpoch::new(12),
        tick: Tick::new(1_000_000),
        pos: Vec3::new(1234.5, -987.25, 31.0),
        unit: BoundedVec::new((1..=4).map(|i| EntityId::new(i).unwrap()).collect()).unwrap(),
        state: BoundedBytes::new(vec![0x5A; 256]).unwrap(),
    }
}

fn bench_varint(c: &mut Criterion) {
    let values: Vec<u64> = (0..1024u64)
        .map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (i % 64))
        .collect();
    let mut encoded = Writer::new(16 * 1024);
    for v in &values {
        encoded.write_varint_u64(*v).unwrap();
    }
    let encoded = encoded.into_vec();

    c.bench_function("varint_encode_1024", |b| {
        b.iter(|| {
            let mut w = Writer::with_capacity(16 * 1024, 16 * 1024);
            for v in &values {
                w.write_varint_u64(black_box(*v)).unwrap();
            }
            black_box(w.len())
        })
    });
    c.bench_function("varint_decode_1024", |b| {
        b.iter(|| {
            let mut r = Reader::new(black_box(&encoded));
            let mut acc = 0u64;
            while !r.is_empty() {
                acc ^= r.read_varint_u64().unwrap();
            }
            black_box(acc)
        })
    });
}

fn bench_record(c: &mut Criterion) {
    let rec = sample();
    let bytes = encode_to_vec(&rec, 8192).unwrap();
    c.bench_function("record_encode_256B_state", |b| {
        b.iter(|| black_box(encode_to_vec(black_box(&rec), 8192).unwrap().len()))
    });
    c.bench_function("record_decode_256B_state", |b| {
        b.iter(|| black_box(decode_exact::<Record>(black_box(&bytes)).unwrap().entity))
    });
    let garbage: Vec<u8> = (0..bytes.len())
        .map(|i| (i as u8).wrapping_mul(31))
        .collect();
    c.bench_function("record_decode_garbage_reject", |b| {
        b.iter(|| black_box(decode_exact::<Record>(black_box(&garbage)).is_err()))
    });
}

criterion_group!(benches, bench_varint, bench_record);
criterion_main!(benches);
