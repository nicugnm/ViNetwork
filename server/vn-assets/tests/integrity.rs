// SPDX-License-Identifier: MIT OR Apache-2.0
//! Asset integrity: what the store and the handler serve always hashes to its name, tampering anywhere is refused,
//! and a client can verify a download end to end from the manifest digest alone (ADR-0002 §D9; FZ-21).

mod common;

use std::fs;

use common::*;
use proptest::prelude::*;
use vn_assets::service::{BLOB_PREFIX, MANIFEST_PREFIX};
use vn_assets::{
    AssetLimits, AssetManifest, AssetRequest, Digest, ManifestError, ManifestSigner, TrustedKeys,
    verify_envelope,
};

fn blob_path(w: &World, d: &Digest) -> std::path::PathBuf {
    let hex = d.hex();
    w.dir.path().join("blobs").join(&hex[..2]).join(hex)
}

fn manifest_path(w: &World, d: &Digest) -> std::path::PathBuf {
    let hex = d.hex();
    w.dir
        .path()
        .join("manifests")
        .join(&hex[..2])
        .join(format!("{hex}.dsse"))
}

/// What a client does: fetch the manifest by the digest from its signed resource list, verify it, then fetch and
/// verify every file.
async fn client_download(
    w: &World,
    digest: Digest,
    trusted: &TrustedKeys,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let resp = w
        .service
        .handle(&AssetRequest::get(format!(
            "{MANIFEST_PREFIX}{}",
            digest.hex()
        )))
        .await;
    if resp.status != 200 {
        return Err(format!("manifest status {}", resp.status));
    }
    let signed = verify_envelope(&resp.body, trusted, &AssetLimits::default(), Some(digest))
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for f in signed.manifest.files() {
        let r = w
            .service
            .handle(&AssetRequest::get(format!(
                "{BLOB_PREFIX}{}",
                f.digest.hex()
            )))
            .await;
        if r.status != 200 {
            return Err(format!("{} status {}", f.path, r.status));
        }
        if !f.digest.matches(&r.body) || r.body.len() as u64 != f.size {
            return Err(format!("{} failed its hash", f.path));
        }
        out.push((f.path.to_string(), r.body.to_vec()));
    }
    Ok(out)
}

#[tokio::test]
async fn published_files_download_and_verify_end_to_end() {
    let w = world();
    let trusted = TrustedKeys::new().with(signer().verifying_key());
    let got = client_download(&w, w.signed.digest, &trusted)
        .await
        .unwrap();
    let mut want: Vec<(String, Vec<u8>)> = files().into_iter().map(|f| (f.path, f.bytes)).collect();
    want.sort();
    assert_eq!(got, want);
    // The manifest carries every file's hash and size.
    for f in files() {
        let e = w.signed.manifest.file(&f.path).unwrap();
        assert_eq!(e.digest, Digest::of(&f.bytes));
        assert_eq!(e.size, f.bytes.len() as u64);
    }
    // A client trusting another key refuses the same bytes.
    let other = TrustedKeys::new().with(ManifestSigner::from_seed(&[1; 32]).verifying_key());
    assert!(client_download(&w, w.signed.digest, &other).await.is_err());
    // A digest the client did not ask for is refused even when validly signed.
    let resp = w
        .service
        .handle(&AssetRequest::get(format!(
            "{MANIFEST_PREFIX}{}",
            w.signed.digest.hex()
        )))
        .await;
    assert_eq!(
        verify_envelope(
            &resp.body,
            &trusted,
            &AssetLimits::default(),
            Some(Digest::of(b"x"))
        ),
        Err(ManifestError::DigestMismatch)
    );
}

#[tokio::test]
async fn tampered_blobs_are_never_served() {
    let w = world();
    let logo = w.signed.manifest.file("ui/img/logo.png").unwrap().clone();
    let html = w.signed.manifest.file("ui/index.html").unwrap().clone();
    let url = format!("{BLOB_PREFIX}{}", logo.digest.hex());

    // Bit flip on disk before the first read.
    let mut bytes = fs::read(blob_path(&w, &logo.digest)).unwrap();
    bytes[1234] ^= 0x40;
    fs::write(blob_path(&w, &logo.digest), &bytes).unwrap();
    let r = w.service.handle(&AssetRequest::get(url.clone())).await;
    assert_eq!(r.status, 500);
    assert!(!logo.digest.matches(&r.body));
    assert_eq!(
        w.service
            .stats()
            .integrity_failures
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    // Quarantined, so the next request is a plain miss; a re-publish repairs it.
    assert_eq!(
        w.service
            .handle(&AssetRequest::get(url.clone()))
            .await
            .status,
        404
    );
    w.store.put_blob(&files()[2].bytes).unwrap();
    let r = w.service.handle(&AssetRequest::get(url.clone())).await;
    assert_eq!(r.status, 200);
    assert!(logo.digest.matches(&r.body));

    // Swapping in another blob's content, truncating, and growing past the cap are all refused.
    let hurl = format!("{BLOB_PREFIX}{}", html.digest.hex());
    fs::write(blob_path(&w, &html.digest), &files()[0].bytes).unwrap();
    assert_eq!(
        w.service
            .handle(&AssetRequest::get(hurl.clone()))
            .await
            .status,
        500
    );
    w.store.put_blob(&files()[1].bytes).unwrap();
    let main = w.signed.manifest.file("client/main.luau").unwrap().clone();
    let full = fs::read(blob_path(&w, &main.digest)).unwrap();
    fs::write(blob_path(&w, &main.digest), &full[..full.len() - 1]).unwrap();
    assert_eq!(
        w.service
            .handle(&AssetRequest::get(format!(
                "{BLOB_PREFIX}{}",
                main.digest.hex()
            )))
            .await
            .status,
        500
    );
}

#[tokio::test]
async fn oversized_files_on_disk_are_refused_without_reading_them_whole() {
    let limits = AssetLimits {
        max_blob: 100_000,
        ..AssetLimits::default()
    };
    let w = world_with(limits);
    let main = w.signed.manifest.file("client/main.luau").unwrap().clone();
    fs::write(blob_path(&w, &main.digest), vec![0u8; 100_001]).unwrap();
    let r = w
        .service
        .handle(&AssetRequest::get(format!(
            "{BLOB_PREFIX}{}",
            main.digest.hex()
        )))
        .await;
    assert_eq!(r.status, 500);
}

#[tokio::test]
async fn tampered_manifests_are_never_served() {
    let w = world();
    let d = w.signed.digest;
    let url = format!("{MANIFEST_PREFIX}{}", d.hex());
    let text = fs::read_to_string(manifest_path(&w, &d)).unwrap();
    // Re-sign a different manifest with a rogue key and drop it under the real name.
    let rogue = ManifestSigner::from_seed(&[9; 32]);
    let fake =
        AssetManifest::parse(&w.signed.manifest.canonical(), &AssetLimits::default()).unwrap();
    fs::write(manifest_path(&w, &d), &rogue.sign(&fake).envelope).unwrap();
    assert_eq!(
        w.service
            .handle(&AssetRequest::get(url.clone()))
            .await
            .status,
        500
    );
    // Restore, then flip one payload character: the digest no longer matches.
    w.store.ingest_manifest(text.as_bytes()).unwrap();
    assert_eq!(
        w.service
            .handle(&AssetRequest::get(url.clone()))
            .await
            .status,
        200
    );
    w.service.invalidate(&d);
    let flipped = text.replacen("\"payload\":\"ey", "\"payload\":\"eZ", 1);
    assert_ne!(flipped, text);
    fs::write(manifest_path(&w, &d), flipped).unwrap();
    assert_eq!(w.service.handle(&AssetRequest::get(url)).await.status, 500);
}

#[tokio::test]
async fn ingest_refuses_manifests_whose_blobs_do_not_match() {
    let w = world();
    let s = signer();
    // Lie about a size: the blob exists but the manifest says otherwise.
    let mut files = files();
    files.truncate(1);
    let m = vn_assets::build(
        vn_types::ResourceId::new("liar").unwrap(),
        version(0, 1, 0),
        &files,
        &AssetLimits::default(),
    )
    .unwrap();
    let canonical = String::from_utf8(m.canonical()).unwrap();
    let size = files[0].bytes.len();
    let lying = canonical.replace(
        &format!("\"size\":{size}"),
        &format!("\"size\":{}", size + 1),
    );
    let lying = AssetManifest::parse(lying.as_bytes(), &AssetLimits::default()).unwrap();
    assert!(matches!(
        w.store.ingest_manifest(&s.sign(&lying).envelope),
        Err(vn_assets::StoreError::MissingBlob(_))
    ));
    // A manifest naming a blob nobody uploaded.
    let ghost = vn_assets::build(
        vn_types::ResourceId::new("ghost").unwrap(),
        version(0, 1, 0),
        &[vn_assets::ClientFile::new(
            "x.luau",
            b"never uploaded".to_vec(),
        )],
        &AssetLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        w.store.ingest_manifest(&s.sign(&ghost).envelope),
        Err(vn_assets::StoreError::MissingBlob(_))
    ));
    assert_eq!(w.store.manifests().unwrap(), vec![w.signed.digest]);
}

#[tokio::test]
async fn routes_methods_and_conditional_requests() {
    let w = world();
    let d = w.signed.manifest.files()[0].digest;
    let url = format!("{BLOB_PREFIX}{}", d.hex());
    let ok = w.service.handle(&AssetRequest::get(url.clone())).await;
    assert_eq!(ok.status, 200);
    let etag = ok.headers.get("etag").unwrap().to_str().unwrap().to_owned();
    assert_eq!(etag, format!("\"sha256-{}\"", d.hex()));
    assert_eq!(ok.headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(
        ok.headers.get("content-type").unwrap(),
        "application/octet-stream"
    );
    assert_eq!(ok.headers.get("content-disposition").unwrap(), "attachment");
    assert!(
        ok.headers
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    assert!(
        ok.headers
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("sandbox")
    );
    let mut cond = AssetRequest::get(url.clone());
    cond.if_none_match = Some(format!("W/{etag}"));
    let nm = w.service.handle(&cond).await;
    assert_eq!(nm.status, 304);
    assert!(nm.body.is_empty());
    let mut head = AssetRequest::get(url.clone());
    head.method = http::Method::HEAD;
    let h = w.service.handle(&head).await;
    assert_eq!(h.status, 200);
    assert!(h.body.is_empty());
    assert_eq!(
        h.headers.get("content-length").unwrap().to_str().unwrap(),
        ok.body.len().to_string()
    );
    let mut post = AssetRequest::get(url.clone());
    post.method = http::Method::POST;
    let p = w.service.handle(&post).await;
    assert_eq!(p.status, 405);
    assert_eq!(p.headers.get("allow").unwrap(), "GET, HEAD");
    let mut body = AssetRequest::get(url.clone());
    body.has_body = true;
    assert_eq!(w.service.handle(&body).await.status, 400);
    for (path, status) in [
        (format!("{BLOB_PREFIX}{}", d.hex().to_uppercase()), 400),
        (format!("{BLOB_PREFIX}../../manifests"), 400),
        (format!("{BLOB_PREFIX}{}/", d.hex()), 400),
        (
            format!("{BLOB_PREFIX}{}", Digest::of(b"unknown").hex()),
            404,
        ),
        ("/v1/blobs/sha512/00".to_owned(), 404),
        ("/".to_owned(), 404),
        ("/etc/passwd".to_owned(), 404),
    ] {
        assert_eq!(
            w.service
                .handle(&AssetRequest::get(path.clone()))
                .await
                .status,
            status,
            "{path}"
        );
    }
    // Manifests revalidate (signatures may rotate), with an ETag over the envelope.
    let m = w
        .service
        .handle(&AssetRequest::get(format!(
            "{MANIFEST_PREFIX}{}",
            w.signed.digest.hex()
        )))
        .await;
    assert_eq!(m.status, 200);
    assert_eq!(m.headers.get("cache-control").unwrap(), "no-cache");
    assert_eq!(m.headers.get("content-type").unwrap(), "application/json");
    assert_eq!(
        m.headers.get("etag").unwrap().to_str().unwrap(),
        format!("\"sha256-{}\"", Digest::of(&m.body).hex())
    );
}

#[tokio::test]
async fn cache_serves_only_verified_bytes() {
    let w = world();
    let d = w.signed.manifest.files()[0].digest;
    let url = format!("{BLOB_PREFIX}{}", d.hex());
    assert_eq!(
        w.service
            .handle(&AssetRequest::get(url.clone()))
            .await
            .status,
        200
    );
    // Once verified and cached, a later disk change is not observed until the entry is invalidated.
    fs::write(blob_path(&w, &d), b"evil").unwrap();
    let r = w.service.handle(&AssetRequest::get(url.clone())).await;
    assert_eq!(r.status, 200);
    assert!(d.matches(&r.body));
    w.service.invalidate(&d);
    assert_eq!(w.service.handle(&AssetRequest::get(url)).await.status, 500);
    let s = w.service.stats();
    assert!(s.cache_hits.load(std::sync::atomic::Ordering::Relaxed) >= 1);
}

#[test]
fn hot_reload_keeps_the_previous_version_until_collected() {
    let w = world();
    let s = signer();
    let mut next = files();
    next[0] = vn_assets::ClientFile::new("client/main.luau", b"return 2\n".to_vec());
    let v2 = vn_assets::publish(
        &w.store,
        &s,
        vn_types::ResourceId::new("hud").unwrap(),
        version(1, 2, 4),
        &next,
    )
    .unwrap();
    // Both versions stay servable while clients switch (contracts §5.6).
    assert!(w.store.read_manifest(&w.signed.digest).is_ok());
    assert!(w.store.read_manifest(&v2.digest).is_ok());
    let report = w.store.retain(&[v2.digest]).unwrap();
    assert_eq!(report.manifests, 1);
    assert_eq!(report.blobs, 1, "only the old main.luau was unique to v1");
    assert!(w.store.read_manifest(&w.signed.digest).is_err());
    for f in v2.manifest.files() {
        assert!(w.store.read_blob(&f.digest).is_ok());
    }
}

/// A signed envelope, built once (no store needed).
fn envelope() -> &'static [u8] {
    static ENV: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    ENV.get_or_init(|| {
        let m = vn_assets::build(
            vn_types::ResourceId::new("hud").unwrap(),
            version(1, 2, 3),
            &files(),
            &AssetLimits::default(),
        )
        .unwrap();
        signer().sign(&m).envelope
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Hostile envelopes and payloads never panic the verifier.
    #[test]
    fn verifier_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let trusted = TrustedKeys::new().with(signer().verifying_key());
        let _ = verify_envelope(&bytes, &trusted, &AssetLimits::default(), None);
        let _ = AssetManifest::parse(&bytes, &AssetLimits::default());
    }

    /// Any single-byte change to a signed envelope is refused: canonical form leaves no slack.
    #[test]
    fn any_byte_change_is_refused(pos in any::<prop::sample::Index>(), delta in 1u8..=255) {
        let trusted = TrustedKeys::new().with(signer().verifying_key());
        prop_assert!(verify_envelope(envelope(), &trusted, &AssetLimits::default(), None).is_ok());
        let mut env = envelope().to_vec();
        let i = pos.index(env.len());
        env[i] = env[i].wrapping_add(delta);
        prop_assert!(verify_envelope(&env, &trusted, &AssetLimits::default(), None).is_err());
    }

    /// Structured mutations of a valid envelope (JSON-aware) are refused too.
    #[test]
    fn json_mutations_are_refused(choice in 0usize..6) {
        let trusted = TrustedKeys::new().with(signer().verifying_key());
        let text = String::from_utf8(envelope().to_vec()).unwrap();
        let mutated = match choice {
            0 => text.replacen('{', "{ ", 1),
            1 => format!("{text}\n"),
            // A malformed extra signature entry (a well-formed one by an unknown key is ignored, as in DSSE).
            2 => text.replacen("\"signatures\":[", "\"signatures\":[{\"keyid\":\"x\",\"sig\":\"AA==\"},", 1),
            3 => text.replacen("\"payloadType\"", "\"payloadtype\"", 1),
            4 => text.replacen("}]}", "}],\"extra\":1}", 1),
            _ => text.replacen("\"payload\":\"", "\"payload\":\"\\u0065", 1),
        };
        prop_assert_ne!(&mutated, &text);
        prop_assert!(verify_envelope(mutated.as_bytes(), &trusted, &AssetLimits::default(), None).is_err());
    }
}
