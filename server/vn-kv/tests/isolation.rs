// SPDX-License-Identifier: MIT OR Apache-2.0
//! No cross-resource access without a grant (contracts §5.3 P9; ADR-0008 §D7 "Access"; threat model T-25 / R8-6).

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use common::*;
use proptest::prelude::*;
use vn_kv::{KvCore, KvError, KvGrant, KvGrants, KvReader, NoLeaseAuthority};
use vn_storage::{Engine, MemEngine, TagKey, WriteBatch};

#[tokio::test]
async fn other_namespaces_are_denied_without_a_grant() {
    let s = service();
    s.svc
        .write(&p("shop2"), set("shop2", b"secret", b"x", T0))
        .await
        .unwrap();
    s.svc
        .write(&p("sho"), set("sho", b"secret", b"y", T0))
        .await
        .unwrap();
    let a = p("shop");
    for ns in ["shop2", "sho", "bank"] {
        assert_eq!(
            s.svc.get(&a, &r(ns), b"secret").await,
            Err(KvError::Denied),
            "{ns}"
        );
        assert_eq!(
            s.svc.list(&a, &r(ns), b"", None, 100).await,
            Err(KvError::Denied),
            "{ns}"
        );
        assert_eq!(
            s.svc.write(&a, set(ns, b"secret", b"z", T0)).await,
            Err(KvError::Denied),
            "{ns}"
        );
    }
    // Its own namespace lists nothing of the prefix-related neighbours.
    s.svc
        .write(&a, set("shop", b"mine", b"1", T0))
        .await
        .unwrap();
    let page = s.svc.list(&a, &r("shop"), b"", None, 100).await.unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].0, b"mine");
    assert_eq!(
        s.svc
            .get(&p("shop2"), &r("shop2"), b"secret")
            .await
            .unwrap()
            .unwrap()
            .value,
        b"x"
    );
}

#[tokio::test]
async fn grants_are_mode_and_prefix_bound() {
    let s = service();
    s.svc
        .write(&p("bank"), set("bank", b"pub/rate", b"1.5", T0))
        .await
        .unwrap();
    s.svc
        .write(&p("bank"), set("bank", b"priv/key", b"hunter2", T0))
        .await
        .unwrap();
    let mut g = KvGrants::new();
    g.add(r("shop"), KvGrant::parse("kv:bank/pub/:r", 256).unwrap());
    g.add(r("audit"), KvGrant::parse("kv:bank/:rw", 256).unwrap());
    s.svc.set_grants(g);
    let shop = p("shop");
    assert_eq!(
        s.svc
            .get(&shop, &r("bank"), b"pub/rate")
            .await
            .unwrap()
            .unwrap()
            .value,
        b"1.5"
    );
    assert_eq!(
        s.svc.get(&shop, &r("bank"), b"priv/key").await,
        Err(KvError::Denied)
    );
    assert_eq!(
        s.svc.write(&shop, set("bank", b"pub/rate", b"0", T0)).await,
        Err(KvError::Denied)
    );
    assert_eq!(
        s.svc.list(&shop, &r("bank"), b"", None, 100).await,
        Err(KvError::Denied)
    );
    let page = s
        .svc
        .list(&shop, &r("bank"), b"pub/", None, 100)
        .await
        .unwrap();
    assert_eq!(page.entries.len(), 1);
    // A cursor cannot walk out of the listed prefix.
    assert!(matches!(
        s.svc
            .list(&shop, &r("bank"), b"pub/", Some(b"priv/".as_slice()), 100)
            .await,
        Err(KvError::Invalid(_))
    ));
    s.svc
        .write(&p("audit"), set("bank", b"priv/key", b"rotated", T0))
        .await
        .unwrap();
    assert_eq!(
        s.svc
            .get(&p("bank"), &r("bank"), b"priv/key")
            .await
            .unwrap()
            .unwrap()
            .value,
        b"rotated"
    );
}

#[test]
fn a_record_moved_to_another_namespace_fails_verification() {
    let engine = Arc::new(MemEngine::new());
    let mut core =
        KvCore::open(engine.clone(), TagKey::insecure_test_key(), test_limits()).unwrap();
    let a = core.apply(
        WriteBatch::new(),
        &[set("bank", b"k", b"bank-secret", T0)],
        T0,
    );
    assert!(a.commit.is_ok());
    let src = vn_kv::layout::data_key(&r("bank"), b"k");
    let dst = vn_kv::layout::data_key(&r("shop"), b"k");
    let raw = engine.get(vn_kv::layout::DATA, &src).unwrap().unwrap();
    let mut b = WriteBatch::new();
    b.put(vn_kv::layout::DATA, dst, raw);
    engine.commit(b, vn_storage::Durability::Immediate).unwrap();
    let reader: KvReader = core.reader();
    assert!(matches!(
        reader.get(&r("shop"), b"k"),
        Err(KvError::Unavailable(_))
    ));
    assert!(matches!(
        reader.list(&r("shop"), b"", None, 100),
        Err(KvError::Unavailable(_))
    ));
}

#[tokio::test]
async fn cross_namespace_requests_never_consume_the_victims_rate() {
    let s = service_with(
        vn_kv::KvLimits {
            writes: vn_kv::limits::RateSpec { per_s: 1, burst: 1 },
            ..test_limits()
        },
        Arc::new(NoLeaseAuthority),
    );
    // shop is denied (no grant) and charged nothing of bank's bucket.
    for _ in 0..5 {
        assert_eq!(
            s.svc.write(&p("shop"), set("bank", b"k", b"v", T0)).await,
            Err(KvError::Denied)
        );
    }
    s.svc
        .write(&p("bank"), set("bank", b"k", b"v", T0))
        .await
        .unwrap();
}

const NAMES: [&str; 5] = ["a", "ab", "abc", "b", "a-b"];

fn arb_key() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 1..8),
        proptest::collection::vec(Just(0xFFu8), 250..=256),
        proptest::collection::vec(Just(0u8), 1..4),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Lists of one namespace return exactly its keys, paged completely, for namespaces that are prefixes of each
    /// other and keys at the edges of the key space.
    #[test]
    fn lists_never_leak_across_namespaces(
        writes in proptest::collection::vec((0usize..NAMES.len(), arb_key()), 1..120),
        prefix_len in 0usize..2,
        page in 1usize..7,
    ) {
        let engine = Arc::new(MemEngine::new());
        let mut core = KvCore::open(engine, TagKey::insecure_test_key(), test_limits()).unwrap();
        let mut model: BTreeMap<&str, BTreeSet<Vec<u8>>> = BTreeMap::new();
        let reqs: Vec<_> = writes.iter().map(|(n, k)| set(NAMES[*n], k, b"v", T0)).collect();
        for chunk in reqs.chunks(16) {
            let a = core.apply(WriteBatch::new(), chunk, T0);
            prop_assert!(a.commit.is_ok());
        }
        for (n, k) in &writes {
            model.entry(NAMES[*n]).or_default().insert(k.clone());
        }
        let reader = core.reader();
        for name in NAMES {
            let want = model.get(name).cloned().unwrap_or_default();
            let prefix: Vec<u8> = want.iter().next().map(|k| k[..prefix_len.min(k.len())].to_vec()).unwrap_or_default();
            let mut got = BTreeSet::new();
            let mut cursor: Option<Vec<u8>> = None;
            loop {
                let pg = reader.list(&r(name), &prefix, cursor.as_deref(), page).unwrap();
                prop_assert!(pg.entries.len() <= page);
                for (k, _) in &pg.entries {
                    prop_assert!(k.starts_with(&prefix));
                    prop_assert!(got.insert(k.clone()), "duplicate key across pages");
                }
                match pg.next_cursor {
                    Some(c) => cursor = Some(c),
                    None => break,
                }
            }
            let want: BTreeSet<_> = want.into_iter().filter(|k| k.starts_with(&prefix)).collect();
            prop_assert_eq!(got, want, "namespace {}", name);
        }
    }
}
