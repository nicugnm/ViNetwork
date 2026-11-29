// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hot-path benchmarks for vn-assets: blob hashing (verify on read), manifest envelope verification (canonical
//! check + Ed25519 + strict payload parse), and a cache-hit request through the handler.

use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use vn_assets::service::BLOB_PREFIX;
use vn_assets::{
    AssetLimits, AssetRequest, AssetService, AssetStore, ClientFile, Digest, ManifestSigner,
    TrustedKeys, build, publish, verify_envelope,
};
use vn_types::{ResourceId, ResourceVersion};

const V: ResourceVersion = ResourceVersion {
    major: 1,
    minor: 0,
    patch: 0,
};

fn hashing(c: &mut Criterion) {
    let mut g = c.benchmark_group("digest");
    for size in [64 * 1024usize, 1 << 20] {
        let data = vec![0x5au8; size];
        let d = Digest::of(&data);
        g.throughput(Throughput::Bytes(size as u64));
        g.bench_function(format!("verify {} KiB blob", size / 1024), |b| {
            b.iter(|| d.matches(black_box(&data)))
        });
    }
    g.finish();
}

fn envelopes(c: &mut Criterion) {
    let signer = ManifestSigner::from_seed(&[3; 32]);
    let trusted = TrustedKeys::new().with(signer.verifying_key());
    let limits = AssetLimits::default();
    let mut g = c.benchmark_group("manifest");
    for n in [10usize, 500] {
        let files: Vec<ClientFile> = (0..n)
            .map(|i| {
                ClientFile::new(
                    format!("ui/assets/file-{i:04}.png"),
                    format!("content {i}").into_bytes(),
                )
            })
            .collect();
        let m = build(ResourceId::new("hud").unwrap(), V, &files, &limits).unwrap();
        let env = signer.sign(&m).envelope;
        g.throughput(Throughput::Bytes(env.len() as u64));
        g.bench_function(format!("verify envelope ({n} files)"), |b| {
            b.iter(|| {
                verify_envelope(black_box(&env), &trusted, &limits, Some(m.digest())).unwrap()
            })
        });
    }
    g.finish();
}

fn serving(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let signer = ManifestSigner::from_seed(&[3; 32]);
    let store = Arc::new(
        AssetStore::open(
            dir.path(),
            AssetLimits::default(),
            TrustedKeys::new().with(signer.verifying_key()),
        )
        .unwrap(),
    );
    let body = vec![1u8; 256 * 1024];
    let signed = publish(
        &store,
        &signer,
        ResourceId::new("hud").unwrap(),
        V,
        &[ClientFile::new("big.bin", body)],
    )
    .unwrap();
    let service = AssetService::new(store);
    let req = AssetRequest::get(format!(
        "{BLOB_PREFIX}{}",
        signed.manifest.files()[0].digest.hex()
    ));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert_eq!(rt.block_on(service.handle(&req)).status, 200);
    let mut g = c.benchmark_group("service");
    g.bench_function("GET 256 KiB blob (cache hit)", |b| {
        b.iter(|| rt.block_on(service.handle(black_box(&req))).status)
    });
    service.invalidate(&signed.manifest.files()[0].digest);
    let cold = AssetService::new(service.store().clone());
    g.bench_function("GET 256 KiB blob (disk read + verify)", |b| {
        b.iter(|| {
            cold.invalidate(&signed.manifest.files()[0].digest);
            rt.block_on(cold.handle(black_box(&req))).status
        })
    });
    g.finish();
}

criterion_group!(benches, hashing, envelopes, serving);
criterion_main!(benches);
