// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hot paths of vn-repl: kinematic delta encode/decode (per record per client frame), movement validation (per owner
//! update), priority selection (per client frame) and the A3 +1 check (per AuthorityChanged per subscriber).
use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use vn_repl::bits::{BitReader, BitWriter};
use vn_repl::delta::{decode_kin_delta, encode_kin_delta};
use vn_repl::{
    KinematicQuant, Kinematics, MovementLimits, MovementValidator, PriorityAccumulator,
    PriorityFactors,
};
use vn_types::{Tick, TickSpan, Vec3};

fn bench(c: &mut Criterion) {
    let q = KinematicQuant::standard(-10_000.0, -10_000.0).unwrap();
    let k0 = Kinematics {
        pos: Vec3::new(100.0, 200.0, 3.0),
        vel: Vec3::new(5.0, 0.0, 0.0),
        yaw: 0.5,
        flags: 1,
    };
    let k1 = Kinematics {
        pos: Vec3::new(100.4, 200.1, 3.0),
        ..k0
    };
    let b = q.quantize(&k0).unwrap();
    let cur = q.quantize(&k1).unwrap();
    c.bench_function("kin delta encode", |bn| {
        bn.iter(|| {
            let mut w = BitWriter::new(64);
            encode_kin_delta(&mut w, &q, Some(black_box(&b)), black_box(&cur)).unwrap();
            black_box(w.bit_len())
        })
    });
    let mut w = BitWriter::new(64);
    encode_kin_delta(&mut w, &q, Some(&b), &cur).unwrap();
    let bytes = w.into_bytes();
    c.bench_function("kin delta decode", |bn| {
        bn.iter(|| {
            black_box(
                decode_kin_delta(&mut BitReader::new(black_box(&bytes)), &q, Some(&b)).unwrap(),
            )
        })
    });
    let limits = MovementLimits::for_speed(70.0);
    c.bench_function("movement validate (honest 20 m/s)", |bn| {
        let mut v = MovementValidator::new(&limits, Vec3::ZERO, Tick::new(0));
        let mut t = 0u64;
        bn.iter(|| {
            t += 1;
            let x = t as f32 * 20.0 / 30.0;
            black_box(
                v.validate(
                    &limits,
                    Vec3::new(x, 0.0, 0.0),
                    Vec3::new(20.0, 0.0, 0.0),
                    Tick::new(t),
                )
                .is_ok(),
            )
        })
    });
    c.bench_function("priority select (128 entities, 2 KB budget)", |bn| {
        let mut acc = PriorityAccumulator::new(TickSpan::from_secs(1));
        for k in 0..128u32 {
            acc.insert(k, Tick::new(0));
        }
        let mut out = Vec::new();
        let mut t = 0u64;
        bn.iter(|| {
            t += 1;
            for k in 0..128u32 {
                acc.accumulate(
                    k,
                    &PriorityFactors {
                        tier_weight: 0.3 + (k % 3) as f32 * 0.2,
                        v_d: 5.0,
                        ..Default::default()
                    },
                );
            }
            acc.select(Tick::new(t), 2048, |_| 16, &mut out);
            black_box(out.len())
        })
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
