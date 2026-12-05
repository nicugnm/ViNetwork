# ADR-0008: Framework state and owner data access

- Status: **Proposed** (revision 4.3; §D4 was edited on 2026-12-01 by chief-architect with the authority rulings of
  ADR-0003 "Revision 4.2" — proofs and Commits in batches, write gate for replacements, cold-start pair evidence —
  and "Revision 4.3" — dead-proof records left out, fenced batches kept until settled, deferred tombstones).
  Date: 2026-11-29. Author: server-engineer. Reviewers: chief-architect (accepts),
  network-architect (§D4, §D5), runtime-architect (§D7-§D9), security-engineer (T4 on §D2, §D6-§D9 against
  `spec/threat-model.md` v0), tooling-engineer (§D6, §D10).
- Review r4 2026-11-29: **converged** — accept with minor edits / milestone gates after the r4.1 paragraph fixes; see
  `reviews/2026-11-29-review-r4.md`. Revision 4.1 applies them (changelog at the end).
- Binding inputs: `spec/contracts.md` rev 3 (§1 F1-F6, §2.5, §3.5 C1-C5, §3.6 S1-S6, §5.2, §5.3 P3/P4/P6-P9, §5.7, §5.8,
  §5.19), ADR-0001 rev 4 (§2 plugins, §4 I1/I5), ADR-0003 (checkpoints, RTJ, sizing). Contracts changes this ADR needs
  are listed under "Hand-offs"; until they land, contracts wins.
- **Scope (D11).** The framework store holds framework-internal state only and is never an owner database (F5). Owner
  data lives in databases owners choose, reached through plugins or HTTP (§D8). Finding map: "Revision 4" at the end.

## Context

### Sources (fetched 2026-11-29)

| Id | Fact | Source |
|---|---|---|
| K1 | redb 5.0.0 (2026-11-18), MIT OR Apache-2.0, one required dependency (`libc`); majors 3.0 2025-08-09, 4.0 2026-04-02, 5.0 2026-11-18; pure Rust, copy-on-write B+trees, "MVCC support for concurrent readers & writer, without blocking" | [CONFIRMED](https://crates.io/api/v1/crates/redb, https://github.com/cberner/redb/blob/master/README.md) |
| K2 | `Durability::None` commits "will not be persisted to disk unless followed by a commit with `Durability::Immediate`"; `ExclusiveWriter` locks the whole file and works everywhere | [CONFIRMED](https://docs.rs/redb/5.0.0/redb/enum.Durability.html, https://docs.rs/redb/5.0.0/redb/enum.ConcurrencyMode.html) |
| K3 | The default 1-phase commit uses xxhash checksums: "an attacker with an extremely high degree of control over the database's workload, including the ability to cause the database process to crash, can cause invalid data to be written with a valid checksum"; 2-phase commit mitigates it; drives that do not honour fsync defeat both; quick-repair saves allocator state and enables 2PC, so "recovery after a crash is almost instant" | [CONFIRMED](https://docs.rs/redb/5.0.0/redb/struct.WriteTransaction.html) |
| K4 | redb 4.3.0 fixed durable commits rolled back by a crash during repair ("did not affect transactions committed with two-phase commit"); 4.6.0 (2026-11-13) fixed repair falling back to a commit slot that failed its checksum | [CONFIRMED](https://github.com/cberner/redb/blob/master/CHANGELOG.md) |
| K5 | redb `StorageBackend` trait (`read`, `write`, `set_len`, `sync_data`) for custom backends | [CONFIRMED](https://docs.rs/redb/5.0.0/redb/trait.StorageBackend.html) |
| K6 | fjall 3.1.13 (2026-10-25), MIT OR Apache-2.0, LSM-tree; 3.0 introduced a new block format | [CONFIRMED](https://crates.io/api/v1/crates/fjall, https://github.com/fjall-rs/fjall/blob/main/CHANGELOG.md) |
| K7 | SQLite is public domain; 100% branch coverage, crash and power-loss tests; rusqlite 0.43.0 is MIT | [CONFIRMED](https://www.sqlite.org/copyright.html, https://www.sqlite.org/testing.html, https://crates.io/api/v1/crates/rusqlite) |
| K8 | RocksDB is dual GPLv2 / Apache-2.0; rust-rocksdb 0.25.0 is Apache-2.0 | [CONFIRMED](https://github.com/facebook/rocksdb/blob/main/README.md, https://crates.io/api/v1/crates/rocksdb) |
| K9 | openraft 0.10.1 `RaftLogStorage::append` returns after buffering and calls the callback "once logs are persisted on disk"; `truncate_after`, `purge`, `save_vote`; `RaftStateMachine`, `RaftSnapshotBuilder` | [CONFIRMED](https://docs.rs/openraft/0.10.1/openraft/storage/trait.RaftLogStorage.html) |
| K10 | tokio-postgres 0.7.18 (MIT OR Apache-2.0) `Config::connect_raw` "connects to a PostgreSQL database over an arbitrary stream" | [CONFIRMED](https://docs.rs/tokio-postgres/0.7.18/tokio_postgres/config/struct.Config.html) |
| K11 | age 0.12.1 MIT OR Apache-2.0; blake3 1.8.8 CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | [CONFIRMED](https://crates.io/api/v1/crates/age, https://crates.io/api/v1/crates/blake3) |
| K12 | GDPR Art. 15 (access), Art. 17 (erasure "without undue delay"), Art. 20 (portability) | [CONFIRMED](https://gdpr-info.eu/art-17-gdpr/, https://gdpr-info.eu/art-15-gdpr/, https://gdpr-info.eu/art-20-gdpr/) |

### Forces

1. **D11 (F2, F5, F6, W1):** no game database, SQL surface or owner schema, yet owners need durable data of their own
   choosing without the framework becoming a broker. **D2, D3, D7, D10 (S1, S4):** one Rust implementation at every
   size, no external service, allow-listed licences; replication SHOULD reuse openraft.
2. **Hostile content:** KV values and component data are chosen by third-party code, so integrity must not rest on
   non-cryptographic checksums (K3). **Acks carry weight:** C3 releases Offer copies on a checkpoint ack, P9 is "durable
   on ack", S6 forbids ids and epochs going backwards.
3. **Load** (C2, ADR-0003 §D12): checkpoints ≤10,000 records/s and ≤40 MB/s at 50k, ≤1.6 MB/s for a 2,000-player cluster
   of one; ConsensusLog ≤1,000 appends/s; KV ≤200 writes/s per resource.

## Options

**Engine** (one engine for the store and the ConsensusLog, S2):

| Option | For | Against |
|---|---|---|
| **redb** (K1-K5) | pure Rust, one dependency; ACID with explicit non-durable commits (fits "the Raft log is the durability point"); MVCC reads for online snapshots and backups; no background compaction threads; `StorageBackend` for fault injection; quick-repair for the ≤5 s store RTO | three majors in 15 months; durability fixes as late as 2026-11-13 (K4); one writer per file |
| fjall (K6) | pure Rust LSM, built for write-heavy loads | background compaction and write-stall tuning inside a core child; 3.x format is months old; throughput is not our bottleneck (≤2.5 MB/s per partition at 50k, §D5) |
| SQLite, internal only (K7) | the most proven embedded engine; online backup API | C code in the core store child; public-domain code is not on the ADR-0001 §11 allow-list; an SQL engine invites the scope creep W1/W2 removed |
| RocksDB (K8) | highest write throughput, mature | large C++ build in core on every platform, wide tuning surface, slow CI |
| Rejected outright | LMDB/heed (OpenLDAP licence [ASSUMED], not allow-listed); sled (newest release 1.0.0-alpha.124, 2024-10-11); our own engine (a multi-year correctness project) | — |

**Replication.** **One openraft group per store partition**, on the ConsensusLog's adapter: chosen (S4). Rejected:
primary-backup log shipping (a second replication protocol) and one group for everything (one leader carrying 40 MB/s
and every fsync at 50k). **Snapshot and backup format.** **Logical record streams**, one format for Raft snapshots,
re-seeding, online rebuilds and backups: chosen (engine-independent, fuzz-decoded, portable). Rejected: engine file
copies, which carry engine bugs across nodes (K4) and tie backups to one engine version.

## Decision

### §D1 Engine, crates and layout

- **redb, pinned exactly (`=5.0.0`), `ExclusiveWriter` mode,** behind the `Engine` trait of a new library crate
  `core/vn-storage` (engine adapter, record envelope, openraft `RaftLogStorage`/`RaftStateMachine` adapters, snapshot
  streams), used by `vn-store` and `vn-cell-manager`; it sits in `core/` because B2 forbids role-to-role dependencies
  (hand-off 1). `vn-store` hosts partitions, backup/restore and scrub; `vn-kv` implements P9 on it.
- **Exactly one engine at every size** (W2). Upgrades pass the §D10 crash suite first; an engine change is a cold
  migration through `vn backup` → `vn restore`, never in place. If redb fails the M1 crash gate the fallback is SQLite,
  internal only, behind the same trait, once the human approves its public-domain code under ADR-0001 §11 (R8-1).
- **Data directory** (0700, world uid; unreadable by script and edge children, ADR-0001 I5):

```
data/raft/      log.redb  sm.redb  snap/                 cell-manager ConsensusLog (S2)
data/store/     log.redb  p-000.redb … p-015.redb  snap/  one shared log DB per process, one state machine per partition
data/privacy/   erasures.log                             §D9; outside the store, so a restore cannot drop it
data/plugins/<id>/                                       owner plugin data, never framework state (F5)
secrets/<child>/                                         separate root (contracts §5.7); never inside the store (S3)
```

### §D2 Durability, integrity, compaction and corruption

- **The Raft log is the durability point.** A write is acknowledged when its entry is committed: fsynced locally with
  one voter, on a majority with three. Log commits use `Immediate` with two-phase commit and quick-repair (K3), because
  entries carry resource-chosen bytes. An fsync error aborts the store child (restart, replay) and is never retried in
  place ([ASSUMED] Linux may drop dirty pages after one); only the dev profile MAY set `store.durability = "relaxed"`.
- **Group commit.** One log writer task per process batches the appends of every hosted group and fires openraft's
  `IOFlushed` callbacks after the commit (K9); a batch closes at 2 ms or 4 MiB. **Budgets** [INVENTED; N0 measures on
  S/M-class NVMe, reports SATA and HDD]: log commit p99 ≤5 ms; checkpoint ack p99 ≤50 ms (one voter) / ≤100 ms (three);
  KV ack p99 ≤20 / ≤60 ms. `vn doctor` warns when measured fsync p99 > 20 ms.
- **State machines** apply with `Durability::None` (K2) and commit durably (2PC, quick-repair) every 10 s or 64 MiB
  [INVENTED]. The log is purged only below the last durable index (less openraft's follower-lag allowance), so a restart
  replays ≤10 s of log within the store's ≤5 s RTO (ADR-0001 death table).
- **Record envelope** [INVENTED]: every value is `{format u8, kind u8, len u32, payload, tag[16]}`, the tag a keyed
  BLAKE3 (K11) over (partition, key, payload) with its key in `secrets/store/`, verified on every read, snapshot build
  and install. A bad tag is corruption, never skipped: it catches bit rot and defeats the checksum-forging class in K3.
  A weekly scrub re-verifies every tag at ≤5 MB/s [INVENTED]; full engine checks run offline (`vn admin store check`).
- **Corruption** (engine `Corrupted`, a bad tag, an undecodable record) fail-stops that replica with an alert; nothing
  is deleted automatically. Three voters: the replica is re-seeded (§D5), automatically by default. One voter: the world
  does not start; the operator restores (§D6) or runs `vn admin store salvage <p>`, which keeps every record whose tag
  verifies, lists what it dropped (checkpoint batches = lost entities; KV keys by name) and resets fence floors from the
  cell manager's current epochs, so no fence goes backwards. A damaged one-voter log is a restore case.
- **Space.** Freed pages are reused once no reader holds them; snapshot reads are bounded (≤60 s). A partition file
  above 2× its live bytes and 256 MiB is rebuilt online: a fresh file from a read snapshot, log replay from its index,
  an atomic rename while applies pause ≤100 ms [INVENTED]; the log DB likewise. **Disk full:** below 10% or 2 GiB free
  KV writes fail `StoreFull`; below 2% or 512 MiB only Raft vote and membership state is acknowledged and the world
  degrades (Cells tick on inside the RTJ retention); alerts from 20% [INVENTED]. **Telemetry** (§5.18): commit and fsync
  histograms, batch sizes, partition bytes, per-resource KV rate and quota; every refusal is traced with its reason.

### §D3 What the store holds

| Record | Partition key | Writer (B4, TD5) | Size and rate at 50k (2k cluster of one) | Retention |
|---|---|---|---|---|
| Cell checkpoint batches (§D4) | CellId | the cell worker holding the Cell's current lease | ≈200 MB live (≈8 MB); ≤40 MB/s (≤1.6 MB/s), Offer copies +≈7% (≤20%) | latest batch per Cell; a retired Cell 3C after its last copy was acknowledged |
| Cell fence floors | CellId | store, on recovery | bytes | as the Cell |
| Session records: SessionId, PlayerId, gateway, generation, client build, times; no IP, no key | PlayerId | `auth` | ≈256 B each, ≈13 MB; bursts ≤5,000/s (T7) | 30 days after the session [INVENTED] |
| Identity links: (provider, subject) → AccountId → PlayerId, audit token | hash(provider, subject) | `auth` | ≈200 B per account | until erased (§D9) |
| Lock records (L11) | PlayerId | the placer (cell-manager) at disconnect, from the session and the last checkpointed lock state; the Cell at linger end | ≤1 KB | until the lock ends |
| KV namespaces, KV fence floors, KV dedupe (§D7) | resource | script children hosting the resource; `mgmt` | ≤64 MiB + ≤200k dedupe entries per resource | until deleted; dedupe ≥24 h |
| Management accounts (passkey public keys, Argon2id recovery-code hashes); hash-chained audit log (the mgmt, supply, sbx.selftest and node event families) | partition 0 | `mgmt`, `auth`, `cell-manager` | small | accounts until removed; audit 1 year [INVENTED] by default, operator-extendable (§5.8) |
| Issuance counters (T8), DoS deny entries (T10) | AccountId / deny key | `auth`, gateways | small | deny entries ≤24 h |

- **Never in the store:** keys and credentials (§5.7, S3): the store keeps session metadata (keys live in the secrets
  directory; per-connection AEAD keys only in gateway memory); security event logs (per-child append-only files,
  threat model §9; only the audit families above), traces, bundles, crash rings, owner data (F5).
- **PlayerId derivation** [INVENTED]: PlayerId = 1 + (keyed BLAKE3(k_pid, the account's primary identity link ‖ counter)
  mod (2^53 − 1)), k_pid in `secrets/auth/`, counter 0 unless taken or tombstoned. It meets §2.5 (random-looking,
  per-world, assigned at first join) and survives an older restore, so owner data keyed by PlayerId stays linked.

### §D4 Checkpoints

- **One batch per Cell per C = 5 s** (C1; ≤8 MiB [INVENTED]; a fuzz-decoded `vn-proto` schema):
  `{CellId, AuthSpaceId, lease_epoch, tick, entities[], offer_copies[], tombstones[]}`; an entity carries
  `{EntityId, authority_epoch, position, proof, lineage, components}`. ⟨rev 4.2⟩ The **proof** is `Fresh`, a signed
  Offer (with the source's Commit once the Cell holds it; an entity without it is ARRIVING) or a Resolve; an Offer
  copy carries the Offer, the state, the source's own proof and the Commit once signed. Batch schema 2.
- **Fence floor.** `CheckpointRecover{cell, lease_epoch}` raises floor[cell] to lease_epoch and returns the last batch
  in one apply. `CheckpointWrite` applies only if the sender holds (cell, lease_epoch) in the cell manager's lease table
  as the store follows it (B4), lease_epoch ≥ floor and (lease_epoch, tick) exceeds the stored pair; otherwise `Fenced`.
  A zombie Cell's late write never replaces its successor's recovery point. ⟨rev 4.2, H6-12⟩ Nor does a successor
  replace its predecessor's: the store refuses a lease's writes (`Recovering`) until the cell manager delivered that
  lease's sweep result (`CheckpointOpen{cell, lease_epoch}`), keeps the fenced lease's last batch until the cell
  manager closes the sweep, and answers `CheckpointLatest{cell, lease_epoch}` for that lease. ⟨rev 4.3, N1-2,
  N1-3⟩ "Closes" means `SweepClosed{cell, lease_epoch}`, which the cell manager sends only when every entity that
  batch names is **settled** (contracts A4): the store shows it in a committed batch of a current lease at or above
  the decided epoch, as a record with a complete proof, an own Offer copy or a tombstone (the cell manager reads
  that with `CheckpointLatest` for the holder's current lease). Kept batches are stored per (cell, lease_epoch), so
  a Cell fenced again before its first sweep closed keeps both; a successor's writes never replace them. They are
  the recovery point of an entity whose new holder dies before its own batch holds it.
- **Write-time validation** (contracts C6; batches are writer-chosen, so `store` checks them against the lease table):
  every position lies in the writer Cell's leased bounds dilated as in A3; an EntityId absent from the Cell's previous
  batch carries its proof — ⟨rev 4.2⟩ the predecessor's signed Offer at k naming the writer's lease (or an earlier
  lease of the same continuity) with its Commit if the Cell holds it, from a source lease that is not dead, and with
  a binding cm decision record if it carries a decision id; or a Resolve naming the writer — and authority_epoch
  exactly k + 1 (or the Resolve's epoch), or is fresh from an id block granted to the writer's node within its issue
  window; an Offer copy is the writer's own Offer with a valid proof of its epoch; a tombstone names only an entity
  the Cell's previous batch held. A decision id alone is no proof. A failing batch is refused (`Invalid`, `repl`
  security event); the cell manager may then fence the Cell. ⟨rev 4.3, N1-1⟩ One case is not a failure: a record or
  Offer copy new to the batch whose proof verifies but comes from a dead lease (its source was fenced after the
  arrival and before this batch). The store leaves that record out, commits the rest and returns the skipped
  EntityIds in the write answer (counter `store.checkpoint_dead_proof_skipped`; no security event, no fencing). The
  Cell treats a skipped entity as not checkpointed (no acknowledgement to its source, no tombstone), keeps it,
  reports it (C4) and writes it again once the sweep re-certified it by Resolve; a Byzantine writer gains nothing,
  the record is not stored. Cost: bounds compares on ≤10,000 records/s and ≈1,040
  signature checks/s at 50k [computed from C2 and ADR-0003 §D12].
- **Offer copies and tombstones ride in checkpoints** [INVENTED rule, new]. A source includes each retained Offer copy
  until its first checkpoint starting ≥ C after the target's acknowledging checkpoint committed (⟨rev 4.2⟩ a target
  acknowledges only an arrival whose Commit it holds, so the copy and its Commit outlive every ARRIVING state); a
  Cell includes
  `{EntityId, authority_epoch}` tombstones for entities it despawned in the last 3C. ⟨rev 4.3⟩ **Deferred
  tombstone** [INVENTED rule]: when a Cell despawns an entity that no committed batch of it holds (it arrived, or
  was restored by a Resolve, since the last checkpoint), its next batch carries the entity's last record with its
  proof and the batch after that the tombstone. Every entity a Cell held ACTIVE is then in one of its batches
  before it disappears, so the source's Offer copy is acknowledged and an open sweep decision is settled; a crash
  before the tombstone's batch brings the entity back (such a despawn can be undone up to 2C later, against C for
  an entity that was already checkpointed). Every checkpointed entity is then
  in some committed batch at all times, even across a whole-world crash that loses all RTJ memory (a cluster of one
  losing power). Cost at ≈675 handoffs/s (50k, ADR-0003 §D12): ≈7% more bytes, ≤20% worst case [computed].
- **Cold start** (after a stop, crash or restore) treats every Cell as fenced: each is granted a new lease_epoch and
  recovers through `CheckpointRecover`. Authority comes from the Raft-committed lease table plus the latest validated
  batch of each committed (cell, lease_epoch), never from batch contents alone. ⟨rev 4.3⟩ It also reads every
  fenced-lease batch the store still keeps for an unsettled entity (the cell manager's log lists the unclosed
  leases): the latest batch of such a Cell may be its replacement's, written after the sweep and empty of the
  entity, while the winner had not checkpointed it yet. Per EntityId: one candidate → its Cell;
  several → pair evidence ⟨rev 4.2, H6-7, H6-9⟩ under contracts A4: the target's record at k + 1 beats the source's
  record or Offer copy at k **with the Commit** (in either batch), and without it only the source's Offer copy of
  that very Offer; an uncommitted Offer never beats the source's own record at k; links along the lineage count the
  same way; a tombstone at k beats only the same Cell's record at ≤ k. Two candidates whose links form a proof
  P1-P3 are an equivocation (ADR-0003 §D7). Anything still contested goes to the cell manager's A4 sweep; every
  restored entity gets `Resolve{max verified + 2}`. "Highest epoch wins" is never applied (A3). Planned
  stops (`vn admin stop`) write a final checkpoint at a tick barrier, so a planned restart rolls nothing back. Entities
  created < C before a crash and never checkpointed stay lost (RES-16).

### §D5 Cluster: partitions, replication, re-seeding

- **Partitions.** P_s store partitions, fixed at `vn world init` (default 16, a power of two from 4 to 256 [INVENTED]);
  each is one openraft group (pinned `=0.10.1`, RES-12) with one redb state-machine file. A store process hosts any
  subset and shares one log DB among them; a cluster of one runs all groups with one voter each in its `store` child,
  the distributed code path (D2). Changing P_s is an offline `vn backup` → `vn restore --partitions N`. A record goes to
  the partition of its key (§D3); partition → voters is in the ConsensusLog; writers follow `NotLeader{hint}`.
- **Replication.** Distributed worlds default to 3 voters per partition on 3 distinct hosts (host identity from B11
  enrollment; two voters of a partition on one host are refused), so a committed write survives the loss of its writer's
  host and of any one store host (S4). With < 3 store hosts a partition has one voter: "not host-loss durable" (doctor).
- **What Raft replicates:** deterministic store commands (checkpoints and recoveries, KV, session, identity, lock,
  management and audit records), never engine pages; the leader stamps time, so expiry and retention are leader-proposed
  `Expire{before}` commands every 60 s. The ConsensusLog is its own group on the same adapter (ADR-0003).
- **Adding or re-seeding a node:** enroll it (B11); the cell manager adds it per partition (`add_learner`); openraft
  installs a logical snapshot (from a read transaction while writers continue, K1; 4 MiB chunks, SHA-256 each, ≤100 MB/s
  or 50% of the link [INVENTED]) and streams the tail; `change_membership` promotes, `transfer_leader` rebalances
  (S-RAFT). A damaged or lost replica (cell-manager voters too) is removed, its directory moved aside (never deleted by
  the framework), and re-seeded the same way. Snapshots otherwise run at durable points, ≤1 per 5 min.
- **Load at 50k** [ASSUMED estimate; N4 measures]: with 3 voters a store host writes ≈130 MB/s (log plus state-machine
  pages) and leaders send ≈90 MB/s to followers: NVMe and 10 GbE. A 2,000-player cluster of one writes ≈5 MB/s.

### §D6 Backup and restore (S6)

- **`vn backup [--out <path>|-] [--secrets] [--plugin-data]`** runs over the management socket; `backup.schedule`/`keep`
  (every 6 h, keep 14 [INVENTED]) fill `data/backups/`; off-site copies are the operator's (`--out -` to any tool, D3).
- **Consistent cut.** The cell manager and every partition commit a `BackupMark{n}`; each member is the logical stream
  at its mark, read from a read transaction, so writers never pause. A cluster of one takes all marks under one apply
  barrier: an exact cut. Distributed marks commit within a skew measured with B8 offsets, and skew > 1 s [INVENTED] is
  retried; since §D4 keeps Offer copies ≥ C after the ack, no entity in transfer falls out of a cut with skew < C.
- **Format `vnbak/1`:** a tar stream of `manifest.json` (WorldId, versions, P_s, mark indices, skew, snapshot wall time,
  every id high-water mark and epoch maximum, SHA-256 per member), one record stream per partition and for the cell
  manager, `privacy/erasures.log` and requested plugin snapshots. Production encrypts it to the age recipients in
  `backup.recipients` (K11); plaintext needs `--plaintext` and `vn doctor` warns, since backups hold personal data and
  recovery-code hashes. `--secrets` adds the secrets directory and is refused without encryption.
- **`vn restore <file> [--from-live <old data dir>]`** runs on a stopped world into a fresh data directory (the old one
  is moved aside, never deleted). It verifies hashes, decrypts, decodes every record with the fuzzed decoders (backups
  are untrusted input), rebuilds partitions and cell-manager state, re-applies the union of the erasure logs it finds
  (§D9), expires every lease, invalidates all sessions, and disables network management accounts until re-enabled over
  the local socket (revocations after the snapshot are gone). Start-up is a cold start (§D4).
- **Ids and epochs never go backwards.** Each counter (EntityId blocks, SpaceId, AuthSpaceId, CellId, NodeId, SessionId, the
  cluster timeline Tick at 31.5 ticks/s (ADR-0012, Accepted 2026-12-03),
  lease_epoch, the fenced-lease epoch floor) becomes max(manifest value, value in `--from-live` or any reachable
  surviving voter) + cap × (age + 24 h) × 2; age = now − snapshot time (future snapshots are refused); cap = the issue
  rate the cell manager and `auth` enforce [INVENTED: 50 EntityId blocks/s, 20,000 SessionIds/s, 1,000 Spaces/s, 1
  grant/s per cell lease (lease_epoch is per lease, contracts §2.6), 10 fenced grants/s per key]. Fenced grants issue
  max(stored + 1, floor): no per-key rewrite. A 7-day-old backup uses ≈0.05% of the EntityId space, a year-old ≈2.3%.
- **No point-in-time recovery** for framework state (≤5 s of simulation plus KV, not a ledger, F6).

### §D7 Per-resource KV (P9)

- **Operations** (IDL in ADR-0006): `get`, `set`, `delete`, `cas(key, expectVersion, value)`,
  `list(prefix, cursor, limit)`, async on sim and service executors, absent on clients; errors
  `RateLimited{retryAfterMs}`, `QuotaExceeded`, `StaleLease`, `Expired`, `KvDisabled`, `StoreFull`. **Namespace** = the
  resource name, stable across versions; keys ≤256 B; values ≤16 KB of bytes the store never interprets (the SDK owns
  the codec); a key's version is its commit log index. A namespace lives in one partition, hash(resource): CAS and lists
  stay local, and a hostile resource loads only that partition.
- **Limits** [INVENTED config defaults]: 64 MiB (keys, values, metadata) and 100k keys per resource, 4 GiB per world;
  writes 200/s (burst 400), reads 1,000/s (burst 2,000), lists 20/s with ≤100 keys or 256 KiB per page; ≤64 pending
  requests per resource per partition. Over a limit the call fails at once; nothing queues without bound.
- **Fairness.** Each group-commit batch takes control and checkpoint writes first, then session, lock and audit, then KV
  by deficit round robin per resource (quantum 4 KiB), KV taking ≤50% of a batch's bytes while others wait [INVENTED].
  Conformance (P9): a hostile resource at every limit keeps checkpoint ack p99 and other resources' KV p99 within the
  §D2 budgets.
- **Access.** Own namespace only, from the asserted principal bound to the sender's assignment (TD5); cross-resource
  only with the operator grant `kv:<resource>/<prefix>:r|rw` (P9), checked against the signed world config; operators
  use `vn admin kv`. A compromised script child reaches the namespaces of resources it hosts (R8-6). **Fenced writes
  (P4):** for a write with `fence: {lease key, epoch}`, `store` (the receiving host) first obtains the P4 admission for
  the TD5-bound actor from the lease authority; the write then applies only if epoch ≥ floor[(resource, lease key)],
  raising the floor in the same apply; otherwise `StaleLease`.
- **Dedupe (P3):** a per-resource CallId table kept ≥24 h within 200k entries [INVENTED]; when full, the oldest are
  evicted and a watermark rises, and a call whose UUIDv7 time is ≤ the watermark or > 24 h old is refused `Expired`. A
  retry is deduplicated or refused, never applied twice; at 200 writes/s the horizon is ≥16 min ≫ the 20 s deadline.
- **Owner switch:** `[kv] enabled = false` (world) or `kv = false` (resource) → `KvDisabled`; data is kept until
  `vn admin kv purge <resource>`; `vn admin kv export|import <resource>` (JSON Lines) moves it to an owner database. KV
  is durable on ack but rolls back with a restore; it is not a ledger (F6).

### §D8 Owner data access without a framework database

The framework ships no owner database, SQL API, ORM, migration runner or database driver (F2, F5). Owners use:

**(a) Plugin services** (P8; mechanics ADR-0001 §2, IDL ADR-0006). The owner defines the interface in the IDL (domain
methods recommended); `vn-idl` generates the `vn_plugin.h` table and the `vn-plugin-sdk` trait.
- **Async calls:** the host invokes a method with (ctx, args, completion); it returns within ≤1 ms [INVENTED] and
  completes later from any thread. ctx carries the caller context (P6: resource, side, acting player or entity,
  SpaceRef, CallId, trace; for `receipt=` methods `attested`, the player and event the host verified before invoking),
  the deadline (≤20 s, §5.2), the idempotency key (P3), the fence (P4, admitted by the host) for `fenced` methods and
  the caller's credential handle. At the deadline the host answers `DeadlineExceeded` and calls `cancel(call)`; late
  completions are dropped and counted. The plugin MUST make its database honour the deadline.
- **Bounds:** ≤256 in-flight calls per (resource, service), ≤4,096 per plugin [INVENTED], else `Busy` at once; generated
  validators check arguments and results (P1, ≤1 MiB [INVENTED]). Pools and threads belong to the plugin, one pool per
  credential (`clone` with `CLONE_THREAD` is allowed, ADR-0001 I5).
- **Sockets:** preferred is the host's `connect(destination)`, which returns a TCP descriptor brokered by `egress` to a
  manifest-declared destination (resolved and validated there; private destinations need approval, §5.12). Drivers that
  take a pre-connected stream work unchanged, e.g. tokio-postgres `connect_raw` (K10). Drivers that call `connect()`
  themselves (libpq [ASSUMED]) need `net.direct` (RES-8): ports bounded by Landlock TCP rules where ABI ≥ 4, hosts not;
  own child and secrets, operator approval, a `vn doctor` warning.
- **Gating and credentials:** a resource calls a plugin service only with `plugin:<plugin>/<service>[#<method>]`,
  checked against assignment on every call (TD5). Owner config maps each resource to a secret in
  `secrets/plugins/<id>/`; the host resolves the caller's credential and passes an opaque handle, so the plugin never
  picks a credential from a caller-supplied value and resources never see one.
- **Isolation:** `"process"` by default, `"dedicated"` where a principal must not be assertable by co-hosted code,
  in-process only in a script child ("full trust") and only for plugins with no secrets, egress or `net.direct`
  (ADR-0001 §2); `data/plugins/<id>/` is owner data, backed up only via `snapshot(dir)`.

**(b) HTTP** (P7): allow-listed HTTPS destinations via `egress` (W8); private and loopback ones are refused for
resources (use a plugin); at-most-once unless the IDL marks a call idempotent with `Idempotency-Key` (P3). On request
the SDK adds `VN-Receipt` and `VN-Fence` headers [INVENTED]; owner backends verify receipts (P6) and reject stale
fencing epochs (F6).

**(c) Owner guidance** (non-normative, F6; lessons of SEC-1, RED-4, RED-5, SEC-3, SEC-4): one database role per
resource, privileges only on its own schema, one pool per role, never a role switch on a shared session; domain methods
for third-party resources, raw SQL (if any) only for first-party ones under their own role; statement, lock and
idle-in-transaction timeouts ≤ the deadline, one call = one transaction, none held across a yield; for value-bearing
methods a unique idempotency key, an epoch check and receipt verification in that transaction; your own DB backups.

**(d) Example driver plugin** (NON-NORMATIVE; SDK names are illustrative until ADR-0006 fixes them). Its signed manifest
provides the owner-defined `acme:accounts/bank` service and needs egress `db.internal.example:5432` and the secret
`bank.pgpass`; world config maps resource `acme-bank` to that secret and grants `plugin:acme-pg/accounts#transfer`.

```rust
async fn transfer(&self, ctx: CallCtx, a: TransferArgs) -> Result<TransferOk, BankError> {
    let mut db = self.pools.get(ctx.credential())?.get_until(ctx.deadline()).await?; // one pool per resource role
    let tx = db.transaction().await?;
    let ms = ctx.remaining_ms().to_string();
    tx.execute("SELECT set_config('statement_timeout', $1, true)", &[&ms]).await?;
    tx.execute("INSERT INTO bank_calls(call_key) VALUES ($1)", &[&ctx.idempotency_key()]).await?; // unique key
    // owner logic: refuse ctx.fence() below the highest epoch seen; act for ctx.attested().player; own amounts
    tx.commit().await?;
    Ok(TransferOk {})
} // pools connect via host.connect("db.internal.example:5432") + cfg.connect_raw(stream, tls): no net.direct
```

### §D9 Privacy hooks for framework-held data

- **Framework-held data about a player:** identity links and PlayerId, session and lock records, audit entries naming
  the player, quarantine and deny entries keyed by account or session, KV keys under an opt-in player prefix, the
  checkpointed components of entities the player controls, and security events in log files (§5.8).
- **`vn admin privacy export <player>`** (local socket; network API after ADR-0007) writes one JSON document of that
  data plus the owner hooks' outputs (K12, Art. 15 and 20). **`vn admin privacy erase <player>`** deletes the identity
  link, sessions, lock records and opt-in KV keys; tombstones the PlayerId (never reissued; the tombstone holds only the
  id); unlinks audit entries (each carries a per-player token whose index row erasure deletes, so the hash chain still
  verifies but no longer links [INVENTED]); and appends {PlayerId, time} to `data/privacy/erasures.log`.
- **Owner hooks:** `privacy.export{player, deadline}` returns ≤1 MiB of JSON and `privacy.erase{player}` acknowledges,
  in any resource or plugin with the `privacy.hooks` capability; the command reports every hook that failed or timed out
  (5 min [INVENTED]) and never reports those as complete. A manifest MAY declare `kv.playerPrefix = "p/{player}/"`
  [INVENTED] so the framework exports and erases those keys itself.
- **Backups and retention:** erasure cannot edit existing backups; every backup carries `erasures.log`, restore
  re-applies the union it finds, backups expire under `backup.keep`, and the DPA template says so (R8-5). Retention
  defaults: sessions 30 days, audit 1 year, security events 90 days, IPs truncated at 30 days (§5.8); the operator is
  controller and MAY extend them with a recorded justification that `vn doctor` reports.

### §D10 Milestone gates and residuals

| Gate | Deliverable | Exit criteria (raw numbers reported) |
|---|---|---|
| **M1** | `core/vn-storage`; `vn-store` with one-voter partitions; ConsensusLog storage; checkpoints with fence floors, write-time validation, Offer copies and tombstones; session, identity and lock records | crash suite: 10,000 kill -9 runs during group commit, plus a fault-injecting `StorageBackend` (K5) that drops unsynced writes, tears 4 KiB pages and fails fsync: 0 acknowledged writes lost, 0 undetected corruptions; a whole-world power cut loses no checkpointed entity, and a poisoned batch (foreign EntityIds, out-of-bounds positions, inflated epochs, foreign tombstones) is refused at write time and captures nothing at cold start (FZ-27); store-child kill recovers ≤5 s; N0 reports log-commit, checkpoint and KV latency p50/p99 and fsync rate, with ≥10× headroom over 1.6 MB/s [INVENTED]; criterion benches (envelope, batcher, apply, snapshot stream) in CI with regression alerts; loom on the log writer; R8-1 decided |
| **M2** | `vn-kv` (P9), owner switch, `vn admin kv`; backup and restore on one host; scrub, salvage; privacy export/erase with resource hooks | P9 conformance: a hostile resource at every limit, CAS and fenced-write races, `Expired` never double-applies (proptest against a model); restore leaves every id and epoch above anything issued before the cut, also with the data directory lost; corruption drills (bit flips caught by tags, salvage lists the losses); request, envelope, snapshot and backup decoders fuzzed ≥24 h per target before release (§5.14) |
| **M3** | 3-voter partitions on distinct hosts, learner re-seed, leader transfer, distributed backup cut; plugin owner-data path (P8) | Jepsen-style chaos on both Raft uses (partitions, pauses, clock jumps, disk full, fsync errors, kill -9): KV histories linearizable, no acknowledged write lost, openraft pinned exactly (RES-12); losing any one store host loses no data; tested restore runbook with an off-site copy (§5.19); the §D8 example plugin against a real Postgres in CI (test service only, never shipped) with per-resource credentials, a brokered stream, deadline cancel and in-flight caps; RES-8 and RES-13 spikes |
| **M4** | store at 50k | sustained 40 MB/s of checkpoints plus KV and ≤1,000 log appends/s on the reference topology within the §D2 budgets; online rebuild under load; disk-full drill |
| **M5** | management API (ADR-0007) | backup, restore status, store health and privacy export/erase on the network API with RBAC, step-up and audit; DPA template text for backups and erasure |

Residuals, in the contracts register since r4.1 (each bounded in `spec/threat-model.md`):

| Id | Residual | Bound / mitigation | Owner | Gate |
|---|---|---|---|---|
| R8-1 | redb 5.0 is 11 days old and fixed durability bugs in 2026 (K1, K4) | exact pin, 2PC with quick-repair, record tags, logical snapshots and backups, crash suite; fallback SQLite, internal only (human licence approval) | server-engineer | M1 |
| R8-2 | Drives that ignore fsync can lose acknowledged writes, even with 2PC (K3) | tags detect damage; 3 voters on distinct hosts; hosting docs | server-engineer | M3 |
| R8-3 | A distributed backup is a consistent cut only while mark skew < C | skew measured; > 1 s retried | server-engineer | M3 |
| R8-4 | Restore advancement relies on enforced issue caps and the host clock | ×2 and +24 h margin, `--from-live`, future snapshots refused | server-engineer + security-engineer | M2 |
| R8-5 | Erasure cannot reach existing backups | erasure log re-applied on restore, `backup.keep`, DPA text | server-engineer | M2 |
| R8-6 | A compromised script child reaches the KV and plugin grants of the resources it hosts | TD5, `isolation = "dedicated"` (RES-3 class) | security-engineer | M2 |

## Consequences

**Positive.** One engine and one replication path at every size (D2), no external service (D3), no owner database (D11),
and owners keep their full choice of engine and schema. Crash, backup and restore behaviour is stated as checkable
rules; hostile bytes cannot forge integrity (K3); KV is bounded per resource in size, rate, queue and dedupe.

**Negative.** redb maturity risk (R8-1); two fsyncs per log commit, unmeasured; 16 Raft groups even in a cluster of one;
NVMe store hosts at 50k; operators manage backup keys; owners must build a plugin or HTTP backend for durable game data.

**Hand-offs.** (1) Landed in r4.1 (contracts §2.5, §2.6, §4.1, P3, register): `core/vn-storage`, the `vn admin
store|kv|privacy|stop` subcommands, the PlayerId note, per-lease `lease_epoch`, the R8 rows. (2) Landed in r4.1:
Offer copies and tombstones in checkpoints, the corrected cold start and a whole-world crash with a Byzantine writer in
the TLA+ model (contracts C3, C5, C6; ADR-0003 §D7). (3) runtime-architect (ADR-0004/0006): KV IDL and errors, plugin
ctx fields (deadline, credential handle, cancel), privacy hooks and `kv.playerPrefix`, the non-normative DB-plugin
example in `sdk/examples`. (4) Landed in r4.1: R8-1 to R8-6 bounded in the threat model. **Revisit if** redb fails
the M1 gate, 2PC log-commit p99 exceeds 5 ms on NVMe at N0, one-voter groups cost > 5% CPU in a cluster of one
[INVENTED], or restore caps bind.

## Revision 4 — 2026-11-29

First issue, numbered with the round; it writes S1-S6 and the owner-data paths that contracts rev 3 §9 handed to
server-engineer. **D11 removed** (not reintroduced): the SQL/persistence broker (E9), the two-backend contract with
Postgres and `vn db migrate` (E10), `db.tx`, `vn:db`, ledger/items/escrow tables, the economy conformance suite and the
hostile-SQL corpus. **Generalized:** persistence → framework store (§D1-§D6); `kv.cluster` → per-resource KV (§D7); the
economy DB → owner databases via plugins and HTTP (§D8).

Found while writing: the whole-world crash gap in C5 (§D4); P3's 24 h dedupe versus the KV quota (§D7 watermark);
PlayerIds lost by an old restore (§D3); B2 forbids `cm` depending on `vn-store` (§D1); a restore resurrecting revoked
management accounts (§D6); redb's 1-phase checksum attack with hostile content (§D2). The per-finding table (r3 ids)
was removed in revision 4.1 for length; the r4 reviews' "Earlier findings: status" tables record each outcome.

## Revision 4.1 — 2026-11-29

Paragraph fixes from `reviews/2026-11-29-review-r4.md` (no new design round).

| Finding | Resolution |
|---|---|
| SEC4-4 (major) cold start "highest epoch wins" over writer-chosen batches | §D4: write-time bounds and link validation in `store`; cold start from the Raft-committed lease table plus validated batches, pair evidence, else a cm Resolve; never highest epoch (contracts C6); §D10 M1 poisoned-batch gate |
| RED4-11 lock-record writer | §D3: the placer at disconnect, the Cell at linger end |
| SEC4-6 (1) where security events live; D11 retention | §D3: per-child log files, only audit families in the store; §D3/§D9 retention as operator-extendable defaults |
| D11 "session keys" | §D3: session metadata (keys live in the secrets directory) |
| RED4-5, RED4-14 | R8 rows in the contracts register; R8-6 gated at M2; hand-offs 1, 2 and 4 landed; §D6 `lease_epoch` per lease (no longer [ASSUMED]) |
| RED4-2, RED4-7, SEC4-12 (same paragraphs) | §D7 `store` requests the P4 admission for fenced writes; §D8(a) ctx carries the host-verified `attested`, in-process plugins only without secrets, egress or `net.direct`; §D8(d) acts only for `ctx.attested()`'s player |

## Revision 4.2 — 2026-12-01

Edits by chief-architect with the ruling on the TLA+ findings (ADR-0003 "Revision 4.2"); only §D4 changed.

| Finding | Resolution in §D4 |
|---|---|
| H6-2 Commit | entity proof and Offer copies carry the Commit; an arrival without it is ARRIVING and is not acknowledged to its source |
| H6-3 decision link | a decision id is valid only on a signed Offer whose header the cm's decision record binds |
| H6-7, H6-9 a bare Offer beats the source's record | cold-start pair evidence needs the Commit, or the source's Offer copy of that very Offer |
| H6-11 dead leases; H6-12 Byzantine replacement | a new proof must name the writer's lease (or its continuity) and come from a lease that is not dead; no write before the sweep result (`Recovering`); the fenced lease's last batch is kept until the sweep closes |
| Version | batch schema 2; dev stores are re-created (no deployed world) |

## Revision 4.3 — 2026-12-01

Edits by chief-architect with the ruling on the second model round (ADR-0003 "Revision 4.3"); only §D4 changed.

| Finding | Resolution in §D4 |
|---|---|
| N1-1 an honest batch refused because a new proof died | the store leaves the dead-proof record or copy out, commits the rest and names the skipped entities in the write answer; no security event |
| N1-2, N1-3 an entity lost when its new holder dies before a batch of it holds the entity | `SweepClosed` only when every entity the fenced batch names is settled; kept batches per (cell, lease_epoch) |
| Despawn before the first checkpoint (found while ruling; not modelled) | deferred tombstone: the record once, then the tombstone |
| A whole-world crash with an open decision (found while ruling; scratch run, 16 states) | the cold start also reads the kept fenced-lease batches |
| Version | the write answer gains the skipped ids (`spec/net.md`); batch schema 2 unchanged |
