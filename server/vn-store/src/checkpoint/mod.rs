// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cell checkpoints (contracts §3.5 C1-C6; ADR-0008 §D3, §D4).
//!
//! Sizing (ADR-0008 §D3, contracts C2, all `[INVENTED]` planning numbers): one batch per Cell per C = 5 s,
//! ≤8 MiB per batch, ≤4 KB per player per interval: ≤10,000 records/s and ≤40 MB/s at 50k, ≤1.6 MB/s for a
//! 2,000-player cluster of one; ≈200 MB live state at 50k (≈8 MB at 2k); Offer copies add ≈7% (≤20%).

pub mod core;
pub mod schema;
pub mod validate;

pub use self::core::{CellCheckpoint, CheckpointCore, StoreCommand, StoreResponse, StoredBatch};
pub use schema::{
    Aabb, CHECKPOINT_INTERVAL, CheckpointBatch, CheckpointEntity, EntityRecord, InboundLink,
    Lineage, MAX_BATCH_BYTES, OfferCopy, OfferHeader, SignedOffer, TOMBSTONE_RETENTION, Tombstone,
    decode_batch, encode_batch,
};
pub use validate::{
    IdBlocks, LeaseHistory, LeaseView, LinkVerifier, Rejection, ValidationInput, validate_and_skip,
    validate_batch,
};
