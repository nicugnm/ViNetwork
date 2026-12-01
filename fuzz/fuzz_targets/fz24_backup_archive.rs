// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-24 (threat model §10, T-45): the `vnbak/1` backup archive reader, `vn_store::archive::read_archive`. Backups
//! are untrusted input: anyone with write access to an off-site copy can plant or alter one. The reader must verify
//! the manifest's signature against the trusted keys before it parses anything else, then every member's name,
//! order, size and SHA-256 against the manifest, within its limits (manifest ≤ 1 MiB, ≤ 1,024 members).
//!
//! Modes (first byte):
//! 1. **Raw bytes** (seeded with a valid archive, truncated, bit-flipped and oversized variants; `fuzz/seeds/`).
//!    Oracle: the fuzzer cannot sign, so an accepted archive is the harness's own signed fixture, and its content
//!    is exactly the fixture's.
//! 2. **Edits of the valid fixture**: bit flips, truncation, insertion, appended data, and member headers rewritten
//!    with another size (checksum fixed, so the header itself is valid). Oracle: accepted only with the fixture's
//!    content; the fixture under a key that is not trusted is refused.
//! 3. **Signed hostile manifests**: fuzzer-chosen manifest fields and members, signed with the trusted key (or an
//!    untrusted one) and packed by the harness's own ustar writer, with members skipped, duplicated, reordered,
//!    resized, hash-lied or followed by trailing data. Oracles on acceptance: the signer is trusted; the manifest
//!    is the one signed; format, partition count (4..=256, power of two), member count, unique and allowed member
//!    names, cut skew and marks pass the structural rules; the archive's members are exactly the manifest's list
//!    in order; every returned member has the manifest's size and SHA-256 and fits the limits; every partition and
//!    the cell manager's image are present.
//! 4. **Round trip** through `write_archive`: whatever the writer accepts, the reader accepts, with the same content
//!    (no writer/reader disagreement).
#![no_main]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use arbitrary::{Arbitrary, Unstructured};
use ed25519_dalek::{Signer as _, SigningKey};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use vn_store::archive::{
    ArchiveError, ArchiveInput, ArchiveManifest, BackupContents, BackupPublicKey, BackupSigningKey,
    CM_MEMBER, CmPart, ERASURES_MEMBER, FORMAT, MANIFEST_NAME, MAX_CUT_SKEW_TICKS, MAX_MEMBERS,
    MemberEntry, ReadLimits, SIGNATURE_NAME, SIGNING_CONTEXT, counter_name, is_extra_member,
    partition_member, read_archive, write_archive,
};
use vn_store::backup::{Counter, HighWaterMarks};
use vn_store::partition::{PartitionImage, StoreCut};
use vn_types::{Tick, UnixMillis, WorldId};

const TRUSTED_SEED: [u8; 32] = [0x24; 32];
const UNTRUSTED_SEED: [u8; 32] = [0x42; 32];
const BLOCK: usize = 512;

fn trusted() -> BackupPublicKey {
    BackupSigningKey::from_seed(&TRUSTED_SEED).public()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// The valid archive every edit starts from, and what reading it returns.
struct Fixture {
    bytes: Vec<u8>,
    contents: BackupContents,
}

fn cut(partitions: u16, tick: u64, fill: u8) -> StoreCut {
    let mut marks = HighWaterMarks::new();
    marks.set(Counter::EntityIdBlock, 3);
    marks.set(Counter::SessionId, 900);
    StoreCut {
        tick: Tick::new(tick),
        partitions: (0..partitions)
            .map(|p| PartitionImage {
                id: p,
                state: vec![fill ^ (p as u8); usize::from(p % 5) * 37 + 1],
            })
            .collect(),
        marks,
    }
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let store = cut(4, 3_000, 0x5a);
        let mut cm_marks = HighWaterMarks::new();
        cm_marks.set(Counter::DecisionId, 77);
        let cm = CmPart {
            image: b"cell-manager image (opaque here)".to_vec(),
            tick: Tick::new(3_010),
            marks: cm_marks,
        };
        let extra = vec![(ERASURES_MEMBER.to_owned(), b"erased 1\n".to_vec())];
        let mut bytes = Vec::new();
        let input = ArchiveInput {
            world: WorldId::new(0x0bac_0024),
            snapshot_time: UnixMillis::new(1_800_000_000_000),
            store: &store,
            cm: &cm,
            extra: &extra,
        };
        if let Err(e) = write_archive(
            &mut bytes,
            &input,
            &BackupSigningKey::from_seed(&TRUSTED_SEED),
        ) {
            panic!("harness: fixture archive not written: {e:?}");
        }
        let contents = match read_archive(bytes.as_slice(), &[trusted()], &ReadLimits::default()) {
            Ok(c) => c,
            Err(e) => panic!("harness: the reader refuses the writer's own archive: {e:?}"),
        };
        let other = BackupSigningKey::from_seed(&UNTRUSTED_SEED).public();
        match read_archive(bytes.as_slice(), &[other], &ReadLimits::default()) {
            Err(ArchiveError::Untrusted) => {}
            r => panic!("the fixture under an untrusted key: {r:?}"),
        }
        if let Some(dir) = std::env::var_os("VN_FZ24_SEED_DIR") {
            write_seeds(std::path::Path::new(&dir), &bytes);
        }
        Fixture { bytes, contents }
    })
}

/// Writes the raw-mode seeds (`fuzz/seeds/fz24_backup_archive/`): the valid fixture and truncated, bit-flipped and
/// oversized variants. Only when `VN_FZ24_SEED_DIR` is set (run once by hand; see fuzz/README.md).
fn write_seeds(dir: &std::path::Path, valid: &[u8]) {
    let hs = header_offsets(valid);
    let last = hs.last().copied().unwrap_or(0);
    let mut seeds: Vec<(&str, Vec<u8>)> = vec![
        ("valid", valid.to_vec()),
        ("truncated-manifest", valid[..BLOCK + 100].to_vec()),
        (
            "truncated-member",
            valid[..valid.len() - 3 * BLOCK + 7].to_vec(),
        ),
    ];
    let mut flip = valid.to_vec();
    flip[BLOCK + 10] ^= 0x20;
    seeds.push(("flipped-manifest", flip));
    let mut flip = valid.to_vec();
    flip[last + BLOCK] ^= 0x01;
    seeds.push(("flipped-member", flip));
    let mut big = valid.to_vec();
    octal(&mut big[last + 124..last + 136], (1 << 33) - 1);
    fix_checksum(&mut big[last..last + BLOCK]);
    seeds.push(("oversized-member", big));
    let mut big = valid.to_vec();
    octal(&mut big[124..136], (1 << 20) + 1);
    fix_checksum(&mut big[..BLOCK]);
    seeds.push(("oversized-manifest", big));
    if let Err(e) = std::fs::create_dir_all(dir) {
        panic!("seed dir: {e}");
    }
    for (name, bytes) in seeds {
        let mut s = vec![0u8]; // mode 0: raw bytes
        s.extend_from_slice(&bytes);
        if let Err(e) = std::fs::write(dir.join(name), s) {
            panic!("seed {name}: {e}");
        }
    }
}

/// Accepted only with the fixture's content (the fuzzer cannot sign anything else).
fn only_the_fixture(r: Result<BackupContents, ArchiveError>, what: &str) {
    if let Ok(c) = r
        && c != fixture().contents
    {
        panic!("{what}: accepted an archive whose content is not the signed fixture's: {c:?}");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// ustar writing (the harness's own, so it can produce archives the real writer never would)
// ---------------------------------------------------------------------------------------------------------------

fn octal(field: &mut [u8], v: u64) {
    let digits = field.len() - 1;
    let s = format!("{v:0digits$o}");
    let s = s.as_bytes();
    let s = &s[s.len().saturating_sub(digits)..];
    field[..s.len()].copy_from_slice(s);
    field[digits] = 0;
}

fn fix_checksum(h: &mut [u8]) {
    h[148..156].copy_from_slice(b"        ");
    let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
    let c = format!("{sum:06o}");
    h[148..154].copy_from_slice(&c.as_bytes()[c.len() - 6..]);
    h[154] = 0;
    h[155] = b' ';
}

fn header(name: &[u8], size: u64) -> [u8; BLOCK] {
    let mut h = [0u8; BLOCK];
    let n = name.len().min(99);
    h[..n].copy_from_slice(&name[..n]);
    h[100..108].copy_from_slice(b"0000600\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    octal(&mut h[124..136], size);
    octal(&mut h[136..148], 1_800_000_000);
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    fix_checksum(&mut h);
    h
}

fn member(out: &mut Vec<u8>, name: &[u8], size: u64, data: &[u8]) {
    out.extend_from_slice(&header(name, size));
    out.extend_from_slice(data);
    let pad = (BLOCK - data.len() % BLOCK) % BLOCK;
    out.extend(std::iter::repeat_n(0u8, pad));
}

fn end(out: &mut Vec<u8>) {
    out.extend(std::iter::repeat_n(0u8, 2 * BLOCK));
}

/// The offsets of every member header in a well-formed archive (fixture edits).
fn header_offsets(bytes: &[u8]) -> Vec<usize> {
    let mut v = Vec::new();
    let mut at = 0usize;
    while at + BLOCK <= bytes.len() {
        let h = &bytes[at..at + BLOCK];
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let size = std::str::from_utf8(&h[124..135])
            .ok()
            .and_then(|s| u64::from_str_radix(s.trim_matches(|c| c == '\0' || c == ' '), 8).ok())
            .unwrap_or(0);
        v.push(at);
        let data = usize::try_from(size).unwrap_or(usize::MAX);
        at = at
            .saturating_add(BLOCK)
            .saturating_add(data.div_ceil(BLOCK).saturating_mul(BLOCK));
    }
    v
}

// ---------------------------------------------------------------------------------------------------------------
// Mode 2: edits of the fixture
// ---------------------------------------------------------------------------------------------------------------

#[derive(Arbitrary, Debug)]
enum Edit {
    Flip {
        at: u32,
        xor: u8,
    },
    Truncate {
        at: u32,
    },
    Insert {
        at: u32,
        bytes: Vec<u8>,
    },
    Append {
        bytes: Vec<u8>,
    },
    /// Rewrites member header `which`'s size field (checksum fixed): oversized or undersized members.
    Resize {
        which: u8,
        size: u64,
    },
    /// Rewrites member header `which`'s name (checksum fixed).
    Rename {
        which: u8,
        name: Vec<u8>,
    },
}

fn edited(edits: Vec<Edit>) {
    let mut b = fixture().bytes.clone();
    for e in edits.into_iter().take(8) {
        let len = b.len().max(1);
        match e {
            Edit::Flip { at, xor } => {
                let i = at as usize % len;
                if let Some(x) = b.get_mut(i) {
                    *x ^= xor;
                }
            }
            Edit::Truncate { at } => b.truncate(at as usize % len),
            Edit::Insert { at, bytes } => {
                let i = (at as usize % len).min(b.len());
                b.splice(i..i, bytes.into_iter().take(4096));
            }
            Edit::Append { bytes } => b.extend(bytes.into_iter().take(4096)),
            Edit::Resize { which, size } => {
                let hs = header_offsets(&b);
                if let Some(&at) = hs.get(usize::from(which) % hs.len().max(1)) {
                    octal(&mut b[at + 124..at + 136], size % (1 << 33));
                    fix_checksum(&mut b[at..at + BLOCK]);
                }
            }
            Edit::Rename { which, name } => {
                let hs = header_offsets(&b);
                if let Some(&at) = hs.get(usize::from(which) % hs.len().max(1)) {
                    b[at..at + 100].fill(0);
                    let n = name.len().min(100);
                    b[at..at + n].copy_from_slice(&name[..n]);
                    fix_checksum(&mut b[at..at + BLOCK]);
                }
            }
        }
    }
    only_the_fixture(
        read_archive(b.as_slice(), &[trusted()], &ReadLimits::default()),
        "edited fixture",
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Mode 3: signed hostile manifests
// ---------------------------------------------------------------------------------------------------------------

#[derive(Arbitrary, Debug)]
enum Name {
    Cm,
    Partition(u16),
    Erasures,
    Plugin(String),
    Raw(String),
}

impl Name {
    fn get(&self) -> String {
        match self {
            Name::Cm => CM_MEMBER.to_owned(),
            Name::Partition(p) => partition_member(*p % 300),
            Name::Erasures => ERASURES_MEMBER.to_owned(),
            Name::Plugin(s) => format!("plugins/{s}"),
            Name::Raw(s) => s.clone(),
        }
    }
}

#[derive(Arbitrary, Debug)]
struct MemberSpec {
    name: Name,
    data: Vec<u8>,
    /// Lie about the size in the manifest (the tar header carries the real one).
    manifest_size_delta: Option<i8>,
    /// Name another digest in the manifest.
    lie_hash: bool,
}

#[derive(Arbitrary, Debug)]
enum TarPlan {
    /// Exactly the manifest's members, in order.
    Exact,
    Skip(u8),
    Duplicate(u8),
    Swap(u8, u8),
    /// The tar header of one member declares `size` (with the member's real data).
    HeaderSize(u8, u16),
    Trailing(Vec<u8>),
    /// A member the manifest does not list, after the listed ones.
    Unlisted(String),
}

#[derive(Arbitrary, Debug)]
struct Hostile {
    format_ok: bool,
    world: u64,
    snapshot_unix_ms: u64,
    store_tick: u16,
    cm_tick: u16,
    skew_lie: Option<u16>,
    partitions: u16,
    partitions_pow2: bool,
    marks: Vec<(u8, u64)>,
    unknown_mark: Option<String>,
    members: Vec<MemberSpec>,
    /// Add every required member (the cell manager and each partition) with valid data first.
    complete: bool,
    signer_field_ok: bool,
    sign_trusted: bool,
    plan: TarPlan,
    small_limits: Option<(u16, u16)>,
}

fn hostile(h: Hostile) {
    let partitions = if h.partitions_pow2 {
        1u16 << (h.partitions % 10)
    } else {
        h.partitions % 300
    };
    let mut files: Vec<(String, Vec<u8>, u64, String)> = Vec::new();
    let mut add = |name: String, data: Vec<u8>, delta: Option<i8>, lie: bool| {
        let size = (data.len() as i64)
            .saturating_add(i64::from(delta.unwrap_or(0)))
            .max(0) as u64;
        let mut digest = sha256(&data);
        if lie {
            digest[0] ^= 1;
        }
        files.push((name, data, size, hex(&digest)));
    };
    if h.complete {
        add(CM_MEMBER.to_owned(), b"cm".to_vec(), None, false);
        for p in 0..partitions.min(256) {
            add(
                partition_member(p),
                vec![p as u8; usize::from(p % 3)],
                None,
                false,
            );
        }
    }
    for m in h.members.into_iter().take(40) {
        let data: Vec<u8> = m.data.into_iter().take(700).collect();
        add(m.name.get(), data, m.manifest_size_delta, m.lie_hash);
    }
    let mut marks: BTreeMap<String, u64> = h
        .marks
        .iter()
        .take(12)
        .map(|(c, v)| {
            let c = Counter::ALL[usize::from(*c) % Counter::ALL.len()];
            (counter_name(c).to_owned(), *v)
        })
        .collect();
    if let Some(u) = h.unknown_mark {
        marks.insert(u, 1);
    }
    let store_tick = u64::from(h.store_tick);
    let cm_tick = u64::from(h.cm_tick);
    let signer = if h.signer_field_ok {
        trusted().to_hex()
    } else {
        BackupSigningKey::from_seed(&UNTRUSTED_SEED)
            .public()
            .to_hex()
    };
    let manifest = ArchiveManifest {
        format: if h.format_ok {
            FORMAT.to_owned()
        } else {
            "vnbak/2".to_owned()
        },
        world: h.world,
        snapshot_unix_ms: h.snapshot_unix_ms,
        store_tick,
        cm_tick,
        skew_ticks: h.skew_lie.map_or(cm_tick.abs_diff(store_tick), u64::from),
        partitions,
        marks,
        members: files
            .iter()
            .map(|(name, _, size, sha256)| MemberEntry {
                name: name.clone(),
                bytes: *size,
                sha256: sha256.clone(),
            })
            .collect(),
        signer,
    };
    let Ok(json) = serde_json::to_vec(&manifest) else {
        return;
    };
    let seed = if h.sign_trusted {
        TRUSTED_SEED
    } else {
        UNTRUSTED_SEED
    };
    let mut msg = SIGNING_CONTEXT.to_vec();
    msg.extend_from_slice(&json);
    let sig = SigningKey::from_bytes(&seed).sign(&msg).to_bytes();

    // The tar stream: manifest, signature, then the members per the plan.
    let mut order: Vec<usize> = (0..files.len()).collect();
    let mut header_size: Option<(usize, u64)> = None;
    let mut trailing = Vec::new();
    let mut unlisted = None;
    let n = files.len().max(1);
    match &h.plan {
        TarPlan::Exact => {}
        TarPlan::Skip(i) => {
            if !order.is_empty() {
                order.remove(usize::from(*i) % n);
            }
        }
        TarPlan::Duplicate(i) => {
            if !order.is_empty() {
                let i = usize::from(*i) % n;
                order.insert(i, i);
            }
        }
        TarPlan::Swap(a, b) => {
            if !order.is_empty() {
                order.swap(usize::from(*a) % n, usize::from(*b) % n);
            }
        }
        TarPlan::HeaderSize(i, s) => header_size = Some((usize::from(*i) % n, u64::from(*s))),
        TarPlan::Trailing(t) => trailing = t.iter().take(2048).copied().collect(),
        TarPlan::Unlisted(name) => unlisted = Some(name.clone()),
    }
    let mut tar = Vec::new();
    member(&mut tar, MANIFEST_NAME.as_bytes(), json.len() as u64, &json);
    member(&mut tar, SIGNATURE_NAME.as_bytes(), 64, &sig);
    for (pos, &i) in order.iter().enumerate() {
        let (name, data, _, _) = &files[i];
        let size = match header_size {
            Some((j, s)) if j == pos => s,
            _ => data.len() as u64,
        };
        member(&mut tar, name.as_bytes(), size, data);
    }
    if let Some(u) = &unlisted {
        member(&mut tar, u.as_bytes(), 1, b"x");
    }
    end(&mut tar);
    tar.extend_from_slice(&trailing);

    let limits = match h.small_limits {
        Some((m, t)) => ReadLimits {
            max_member_bytes: u64::from(m % 1024),
            max_total_bytes: u64::from(t),
        },
        None => ReadLimits::default(),
    };
    let Ok(c) = read_archive(tar.as_slice(), &[trusted()], &limits) else {
        return;
    };

    // Accepted: every rule must hold.
    if !h.sign_trusted {
        panic!("accepted a manifest signed by an untrusted key");
    }
    if c.signer != trusted() || c.manifest.signer != trusted().to_hex() {
        panic!("accepted with a signer field naming another key");
    }
    if c.manifest != manifest {
        panic!("accepted manifest differs from the signed one");
    }
    let m = &c.manifest;
    if m.format != FORMAT {
        panic!("accepted format {:?}", m.format);
    }
    if !(4..=256).contains(&m.partitions) || !m.partitions.is_power_of_two() {
        panic!("accepted partition count {}", m.partitions);
    }
    if m.members.len() > MAX_MEMBERS {
        panic!("accepted {} members", m.members.len());
    }
    let skew = m.cm_tick.abs_diff(m.store_tick);
    if m.skew_ticks != skew || skew > MAX_CUT_SKEW_TICKS {
        panic!(
            "accepted a cut skew of {skew} (manifest says {})",
            m.skew_ticks
        );
    }
    if m.high_water_marks().is_err() {
        panic!("accepted marks the manifest's own check refuses");
    }
    let mut names = std::collections::BTreeSet::new();
    for e in &m.members {
        if !names.insert(e.name.as_str()) {
            panic!("accepted a duplicate member {}", e.name);
        }
        let partition = (0..m.partitions).any(|p| partition_member(p) == e.name);
        if e.name != CM_MEMBER && !partition && !is_extra_member(&e.name) {
            panic!("accepted member name {:?}", e.name);
        }
    }
    if !matches!(h.plan, TarPlan::Exact) {
        // Every deviation from the manifest's list must be refused, except plans that change nothing (a swap of
        // a member with itself, a skip or duplicate of nothing, a header size equal to the data, zero padding).
        let same = match &h.plan {
            TarPlan::Swap(a, b) => {
                let (a, b) = (usize::from(*a) % n, usize::from(*b) % n);
                files.is_empty()
                    || a == b
                    || files.get(a).map(|f| (&f.0, &f.1)) == files.get(b).map(|f| (&f.0, &f.1))
            }
            TarPlan::HeaderSize(i, s) => files
                .get(usize::from(*i) % n)
                .is_some_and(|f| f.1.len() as u64 == u64::from(*s)),
            TarPlan::Trailing(t) => t.iter().take(2048).all(|b| *b == 0),
            TarPlan::Skip(_) | TarPlan::Duplicate(_) => files.is_empty(),
            _ => false,
        };
        if !same {
            panic!(
                "accepted an archive whose members deviate from the manifest ({:?})",
                h.plan
            );
        }
    }
    let mut total = 0u64;
    let mut returned: Vec<(String, &[u8])> = vec![(CM_MEMBER.to_owned(), c.cm_image.as_slice())];
    if c.partitions.len() != usize::from(m.partitions) {
        panic!(
            "{} partitions returned for {}",
            c.partitions.len(),
            m.partitions
        );
    }
    for (p, d) in c.partitions.iter().enumerate() {
        returned.push((partition_member(p as u16), d.as_slice()));
    }
    for (name, d) in &c.extra {
        returned.push((name.clone(), d.as_slice()));
    }
    if returned.len() != m.members.len() {
        panic!(
            "{} members returned, the manifest lists {}",
            returned.len(),
            m.members.len()
        );
    }
    for (name, d) in returned {
        let Some(e) = m.members.iter().find(|e| e.name == name) else {
            panic!("returned member {name} is not in the manifest");
        };
        if d.len() as u64 != e.bytes || hex(&sha256(d)) != e.sha256 {
            panic!("member {name} returned with another size or digest");
        }
        if e.bytes > limits.max_member_bytes {
            panic!("member {name} of {} B over the limit", e.bytes);
        }
        total = total.saturating_add(e.bytes);
    }
    if total > limits.max_total_bytes {
        panic!("{total} B in all over the limit");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Mode 4: writer/reader round trip
// ---------------------------------------------------------------------------------------------------------------

#[derive(Arbitrary, Debug)]
struct RoundTrip {
    partitions_log2: u8,
    store_tick: u32,
    cm_tick_delta: i8,
    fill: u8,
    cm_image: Vec<u8>,
    extra: Vec<(String, Vec<u8>)>,
    marks: Vec<(u8, u64)>,
}

fn round_trip(rt: RoundTrip) {
    let parts = 1u16 << (rt.partitions_log2 % 9);
    let mut store = cut(parts, u64::from(rt.store_tick), rt.fill);
    for (c, v) in rt.marks.iter().take(9) {
        store
            .marks
            .set(Counter::ALL[usize::from(*c) % Counter::ALL.len()], *v);
    }
    let cm = CmPart {
        image: rt.cm_image.into_iter().take(4096).collect(),
        tick: Tick::new(
            u64::from(rt.store_tick).saturating_add_signed(i64::from(rt.cm_tick_delta)),
        ),
        marks: HighWaterMarks::new(),
    };
    let extra: Vec<(String, Vec<u8>)> = rt
        .extra
        .into_iter()
        .take(8)
        .map(|(n, d)| (n, d.into_iter().take(512).collect()))
        .collect();
    let input = ArchiveInput {
        world: WorldId::new(9),
        snapshot_time: UnixMillis::new(1_800_000_000_000),
        store: &store,
        cm: &cm,
        extra: &extra,
    };
    let mut bytes = Vec::new();
    if write_archive(
        &mut bytes,
        &input,
        &BackupSigningKey::from_seed(&TRUSTED_SEED),
    )
    .is_err()
    {
        return;
    }
    let c = match read_archive(bytes.as_slice(), &[trusted()], &ReadLimits::default()) {
        Ok(c) => c,
        Err(e) => panic!("the reader refuses an archive the writer produced: {e:?}"),
    };
    if c.cm_image != cm.image {
        panic!("cell-manager image changed in the round trip");
    }
    for p in &store.partitions {
        if c.partitions.get(usize::from(p.id)) != Some(&p.state) {
            panic!("partition {} changed in the round trip", p.id);
        }
    }
    if c.extra != extra {
        panic!("extra members changed in the round trip");
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut u = Unstructured::new(rest);
    match mode % 4 {
        0 => only_the_fixture(
            read_archive(rest, &[trusted()], &ReadLimits::default()),
            "raw bytes",
        ),
        1 => {
            if let Ok(e) = Vec::<Edit>::arbitrary(&mut u) {
                edited(e);
            }
        }
        2 => {
            if let Ok(h) = Hostile::arbitrary(&mut u) {
                hostile(h);
            }
        }
        _ => {
            if let Ok(rt) = RoundTrip::arbitrary(&mut u) {
                round_trip(rt);
            }
        }
    }
});
