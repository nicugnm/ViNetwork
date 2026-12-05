// SPDX-License-Identifier: MIT OR Apache-2.0
//! Versioned wire schemas of the bodies `vn-bus` carries unchanged (contracts §3.3 B1; ADR-0002 §D9).
//!
//! Wave-2 reconciliation: the A3 authority messages, the Offer and the Cell stream frames have **one** definition,
//! here, used by the cell worker, the cell manager, the store, gateways and the bus. `vn-bus` lists these types in
//! its catalogue under the same type ids (its `bus_message!(foreign …)` rule declarations check the ids at compile
//! time), so a frame decoded by the bus is the value [`crate::AuthorityView`] consumes.
//!
//! | Type | Id | Cap |
//! |---|---|---|
//! | [`Offer`] | `0x1001` | 256 KiB |
//! | [`AuthorityChanged`] | `0x1007` | 512 B |
//! | [`Resolve`] | `0x1008` | 256 B |
//! | [`AuthorityFetch`] | `0x1009` | 256 B (schema 2: the claim, H6-5) |
//! | [`AuthorityRecord`] | `0x100A` | 256 B |
//! | [`CellDelta`] | `0x1104` | [`crate::stream::MAX_FRAME_BYTES`] |
//! | [`Keyframe`] (`Resync`) | `0x1105` | 8 MiB |
//!
//! Every schema is at version 1 except [`AuthorityFetch`], at 2 since ADR-0003 rev 4.2 §3.5 (the claim; a clean break
//! without a version-1 reader, brief §0); the bump rule of B1 (decode N and N−1) applies from the first release. Caps
//! are `[INVENTED]` upper bounds of the encodings (a frame above its cap is refused before decoding, FZ-6).

use vn_types::{DecodeError, MessageType, Reader, SchemaVersion, Versioned};

use crate::authority::{AuthorityChanged, AuthorityFetch, AuthorityRecord, Offer, Resolve};
use crate::stream::{CellDelta, Keyframe, MAX_FRAME_BYTES};

/// The schema version of every type here except [`AuthorityFetch`] ([`FETCH_VERSION`]).
pub const WIRE_VERSION: SchemaVersion = SchemaVersion::new(1);

macro_rules! versioned {
    ($t:ty, $ty:literal, $max:expr) => {
        versioned!($t, $ty, $max, WIRE_VERSION);
    };
    ($t:ty, $ty:literal, $max:expr, $version:expr) => {
        impl Versioned for $t {
            const TYPE: MessageType = MessageType::new($ty);
            const VERSION: SchemaVersion = $version;
            const MAX_ENCODED_LEN: usize = $max;
            fn decode_body(
                version: SchemaVersion,
                r: &mut Reader<'_>,
            ) -> Result<Self, DecodeError> {
                if version != $version {
                    return Err(DecodeError::UnsupportedVersion {
                        ty: $ty,
                        got: version.get(),
                        current: $version.get(),
                    });
                }
                <Self as vn_types::Decode<'_>>::decode(r)
            }
        }
    };
}

versioned!(Offer, 0x1001, 256 * 1024);
versioned!(AuthorityChanged, 0x1007, 512);
versioned!(Resolve, 0x1008, 256);
/// `AuthorityFetch` schema 2 (ADR-0003 rev 4.2 §3.5, H6-5: the claim); no version-1 reader.
pub const FETCH_VERSION: SchemaVersion = SchemaVersion::new(2);
versioned!(AuthorityFetch, 0x1009, 256, FETCH_VERSION);
versioned!(AuthorityRecord, 0x100A, 256);
versioned!(CellDelta, 0x1104, MAX_FRAME_BYTES);
versioned!(Keyframe, 0x1105, 8 * 1024 * 1024);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{
        AuthorityLink, AuthorityRecordBody, DecisionId, FetchId, OfferHeader, ResolveBody,
        Signature64,
    };
    use crate::record::EntityRecord;
    use crate::schema::Kinematics;
    use vn_types::codec::{decode_versioned, encode_versioned};
    use vn_types::{
        AuthorityEpoch, CellId, CellLeaseToken, EntityId, LeaseEpoch, NodeId, Tick, Vec3,
    };

    fn tok(c: u32, e: u32) -> CellLeaseToken {
        CellLeaseToken {
            cell: CellId::new(c),
            lease_epoch: LeaseEpoch::new(e),
        }
    }

    #[test]
    fn round_trips_at_version_1() {
        let e = EntityId::new(42).unwrap();
        let signed = crate::authority::SignedOffer {
            header: OfferHeader {
                entity: e,
                epoch: AuthorityEpoch::new(3),
                source: tok(1, 2),
                target: tok(2, 1),
                decision: Some(DecisionId(9)),
                attempt: 1,
            },
            signer: NodeId::new(5),
            signature: Signature64([7; 64]),
        };
        let mut record = EntityRecord::new(e, 1, Kinematics::default(), Tick::new(10));
        record.authority_epoch = AuthorityEpoch::new(3);
        let offer = Offer::new(
            signed,
            record,
            Vec3::new(1.0, 0.0, 0.0),
            Tick::new(11),
            &[
                (Vec3::ZERO, Tick::new(9)),
                (Vec3::new(1.0, 0.0, 0.0), Tick::new(10)),
            ],
            crate::checkpoint::Lineage::empty(),
        );
        let bytes = encode_versioned(&offer).unwrap();
        assert_eq!(
            decode_versioned::<Offer>(WIRE_VERSION, &bytes).unwrap(),
            offer
        );
        assert!(decode_versioned::<Offer>(SchemaVersion::new(2), &bytes).is_err());

        let resolve = Resolve {
            body: ResolveBody {
                entity: e,
                epoch: AuthorityEpoch::new(6),
                winner: tok(2, 3),
                decision: DecisionId(77),
            },
            signature: Signature64([1; 64]),
        };
        let changed = AuthorityChanged {
            entity: e,
            epoch: AuthorityEpoch::new(6),
            holder: tok(2, 3),
            previous: Some(CellId::new(1)),
            position: Vec3::ZERO,
            tick: Tick::new(12),
            link: AuthorityLink::Resolve(resolve),
        };
        let b = encode_versioned(&changed).unwrap();
        assert!(b.len() <= AuthorityChanged::MAX_ENCODED_LEN);
        assert_eq!(
            decode_versioned::<AuthorityChanged>(WIRE_VERSION, &b).unwrap(),
            changed
        );
        let b = encode_versioned(&resolve).unwrap();
        assert_eq!(
            decode_versioned::<Resolve>(WIRE_VERSION, &b).unwrap(),
            resolve
        );
        let fetch = AuthorityFetch {
            entity: e,
            anchor: Some((AuthorityEpoch::new(2), CellId::new(1))),
            request: FetchId(4),
            claim: Some(crate::authority::AuthorityClaim {
                holder: tok(2, 3),
                epoch: AuthorityEpoch::new(6),
                link: AuthorityLink::Resolve(resolve),
            }),
        };
        let b = encode_versioned(&fetch).unwrap();
        assert!(b.len() <= AuthorityFetch::MAX_ENCODED_LEN);
        assert_eq!(
            decode_versioned::<AuthorityFetch>(FETCH_VERSION, &b).unwrap(),
            fetch
        );
        // Schema 2 is a clean break: version 1 is not read (brief §0).
        assert!(decode_versioned::<AuthorityFetch>(WIRE_VERSION, &b).is_err());
        // The largest claim (a committed link) fits the cap.
        let big = AuthorityFetch {
            claim: Some(crate::authority::AuthorityClaim {
                holder: tok(2, 3),
                epoch: AuthorityEpoch::new(4),
                link: AuthorityLink::Committed(crate::authority::CommittedLink {
                    header: signed.header,
                    signer: NodeId::new(5),
                    commit: Signature64([3; 64]),
                }),
            }),
            ..fetch
        };
        assert!(encode_versioned(&big).unwrap().len() <= AuthorityFetch::MAX_ENCODED_LEN);
        let rec = AuthorityRecord {
            body: AuthorityRecordBody {
                entity: e,
                epoch: AuthorityEpoch::new(6),
                holder: tok(2, 3),
                decision: DecisionId(78),
                request: FetchId(4),
            },
            signature: Signature64([2; 64]),
        };
        let b = encode_versioned(&rec).unwrap();
        assert_eq!(
            decode_versioned::<AuthorityRecord>(WIRE_VERSION, &b).unwrap(),
            rec
        );
    }

    #[test]
    fn offer_refuses_a_record_that_contradicts_its_header() {
        let e = EntityId::new(42).unwrap();
        let signed = crate::authority::SignedOffer {
            header: OfferHeader {
                entity: e,
                epoch: AuthorityEpoch::new(3),
                source: tok(1, 2),
                target: tok(2, 1),
                decision: None,
                attempt: 1,
            },
            signer: NodeId::new(5),
            signature: Signature64::ZERO,
        };
        // The record claims epoch 0 while the header offers epoch 3.
        let record = EntityRecord::new(e, 1, Kinematics::default(), Tick::new(10));
        let offer = Offer::new(
            signed,
            record,
            Vec3::ZERO,
            Tick::new(1),
            &[],
            crate::checkpoint::Lineage::empty(),
        );
        let bytes = encode_versioned(&offer).unwrap();
        assert!(decode_versioned::<Offer>(WIRE_VERSION, &bytes).is_err());
    }
}
