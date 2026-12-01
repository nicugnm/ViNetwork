// SPDX-License-Identifier: MIT OR Apache-2.0
//! The registry against the codecs it names (wave-2 network seam): every replication schema's id, version and cap
//! equal the `vn-repl` codec's `Versioned` constants, signed bodies reproduce `vn-repl`'s digests from the
//! registered domain tags, and nothing framed by `vn-repl` is missing from the registry. A drift on either side
//! fails here instead of on the wire.

use sha2::{Digest, Sha256};
use vn_proto::registry::{
    self, AUTHORITY_RECORD_DIGEST_DOMAIN, Framing, OFFER_DIGEST_DOMAIN, Plane,
    RESOLVE_DIGEST_DOMAIN, SchemaEntry, bus_ids, ids,
};
use vn_repl::authority::{
    AuthorityChanged, AuthorityFetch, AuthorityRecord, AuthorityRecordBody, DecisionId, FetchId,
    Offer, OfferHeader, Resolve, ResolveBody,
};
use vn_repl::checkpoint::MAX_BATCH_BYTES;
use vn_repl::stream::{CellDelta, Keyframe, MAX_FRAME_BYTES};
use vn_types::codec::{Encode, MessageType, Versioned, Writer};
use vn_types::{AuthorityEpoch, CellId, CellLeaseToken, EntityId, LeaseEpoch};

fn entry(ty: MessageType) -> &'static SchemaEntry {
    registry::schema(ty).unwrap_or_else(|| panic!("{:#06x} not registered", ty.get()))
}

fn framed_matches<T: Versioned>(name: &str) {
    let e = entry(T::TYPE);
    assert_eq!(e.name, name);
    assert_eq!(e.framing, Framing::Bus, "{name}");
    assert_eq!(e.version, T::VERSION, "{name} version");
    assert_eq!(e.max_len, T::MAX_ENCODED_LEN, "{name} cap");
    assert_eq!(
        registry::range_of(T::TYPE.get()).map(|r| r.plane),
        Some(Plane::Bus),
        "{name}"
    );
}

#[test]
fn bus_framed_schemas_are_the_vn_repl_wire_types() {
    framed_matches::<CellDelta>("repl.CellDelta");
    framed_matches::<Keyframe>("repl.Keyframe");
    framed_matches::<Offer>("repl.Offer");
    framed_matches::<AuthorityChanged>("repl.AuthorityChanged");
    framed_matches::<Resolve>("repl.Resolve");
    framed_matches::<AuthorityFetch>("repl.AuthorityFetch");
    framed_matches::<AuthorityRecord>("repl.AuthorityRecord");
    assert_eq!(CellDelta::TYPE, ids::CELL_DELTA);
    assert_eq!(Keyframe::TYPE, ids::KEYFRAME);
    assert_eq!(Offer::TYPE.get(), bus_ids::OFFER);
    assert_eq!(Resolve::TYPE.get(), bus_ids::RESOLVE);
    assert_eq!(AuthorityRecord::TYPE.get(), bus_ids::AUTHORITY_RECORD);
    assert_eq!(MAX_FRAME_BYTES, entry(ids::CELL_DELTA).max_len);
}

#[test]
fn every_bus_framed_entry_is_named_by_a_vn_repl_codec() {
    let framed = [
        CellDelta::TYPE,
        Keyframe::TYPE,
        Offer::TYPE,
        AuthorityChanged::TYPE,
        Resolve::TYPE,
        AuthorityFetch::TYPE,
        AuthorityRecord::TYPE,
    ];
    for e in registry::REPLICATION_SCHEMAS
        .iter()
        .filter(|e| e.framing == Framing::Bus)
    {
        assert!(framed.contains(&e.ty), "{e:?} has no vn-repl codec");
    }
}

fn sha(domain: &[u8], body: &impl Encode) -> [u8; 32] {
    let mut w = Writer::new(512);
    body.encode(&mut w).unwrap();
    assert!(w.as_slice().len() <= 64, "signed bodies fit SIGNED_MAX");
    let mut h = Sha256::new();
    h.update(domain);
    h.update(w.as_slice());
    h.finalize().into()
}

fn tok(c: u32, e: u32) -> CellLeaseToken {
    CellLeaseToken {
        cell: CellId::new(c),
        lease_epoch: LeaseEpoch::new(e),
    }
}

#[test]
fn signed_bodies_reproduce_vn_repl_digests_from_the_registered_domains() {
    let entity = EntityId::new(0x0102_0304_0506).unwrap();
    for decision in [None, Some(DecisionId(9))] {
        let terms = OfferHeader {
            entity,
            epoch: AuthorityEpoch::new(3),
            source: tok(1, 2),
            target: tok(4, 1),
            decision,
            attempt: 2,
        };
        assert_eq!(sha(OFFER_DIGEST_DOMAIN, &terms), terms.digest().0);
    }
    assert_eq!(OFFER_DIGEST_DOMAIN, vn_repl::authority::OFFER_DIGEST_DOMAIN);

    let resolve = ResolveBody {
        entity,
        epoch: AuthorityEpoch::new(8),
        winner: tok(2, 5),
        decision: DecisionId(77),
    };
    assert_eq!(sha(RESOLVE_DIGEST_DOMAIN, &resolve), resolve.digest().0);

    let record = AuthorityRecordBody {
        entity,
        epoch: AuthorityEpoch::new(8),
        holder: tok(2, 5),
        decision: DecisionId(77),
        request: FetchId(11),
    };
    assert_eq!(
        sha(AUTHORITY_RECORD_DIGEST_DOMAIN, &record),
        record.digest().0
    );

    // Each signed schema names the bus-framed message it lives in, and that carrier is registered.
    for (ty, inside) in [
        (ids::OFFER_TERMS, bus_ids::OFFER),
        (ids::RESOLVE_BODY, bus_ids::RESOLVE),
        (ids::AUTHORITY_RECORD_BODY, bus_ids::AUTHORITY_RECORD),
    ] {
        let e = entry(ty);
        assert_eq!(e.framing, Framing::Signed { inside });
        assert!(e.digest.is_some());
        assert_eq!(entry(MessageType::new(inside)).framing, Framing::Bus);
    }
}

#[test]
fn checkpoint_batch_is_persisted_with_the_vn_repl_cap() {
    let e = entry(ids::CHECKPOINT_BATCH);
    assert_eq!(e.max_len, MAX_BATCH_BYTES);
    assert_eq!(
        e.framing,
        Framing::Persisted {
            carried_in: Some(bus_ids::CHECKPOINT_WRITE)
        }
    );
    assert_eq!(
        registry::range_of(e.ty.get()).map(|r| r.plane),
        Some(Plane::Persisted)
    );
}
