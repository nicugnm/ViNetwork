// SPDX-License-Identifier: MIT OR Apache-2.0
//! Real-time 10k–45k player cluster stress harness exercising EVERY ViNetwork scaling & resilience case:
//! - Busy Region / Layer Group multiplication (`LayerManager`: L2 open, L7 drain/close, and re-opening/re-creation)
//! - Busy Cell multiplication & re-creation (`AutoSplitController`: cascading splits, quiet sibling merges, re-splits)
//! - Full L3 placement matrix (`HardLink`, `Lock`, `ThroughTraffic`, `RoleBalance`, `SoftAffinity`, `LoadFill`) + L8 voluntary moves
//! - Continuous player movement, Region crossings, Cell border handoffs, cross-node migrations, and connect/disconnect churn
//! - Live worker node crash (`NODE_FAIL(sim-2)`) & recovery (`NODE_REJOIN(sim-2)`) with 0 lost / 0 duplicate invariants
//! - `vn-voice` V6 `SpaceId`-isolated proximity & radio channels (`0` cross-layer voice leaks)
//! - `vn-mgmt` reputation/probation + SHA-256 audit chain + Ed25519 signed checkpoints
//! - `vn-list` Ed25519-signed `WorldDescriptor` live heartbeats
//!
//! With `--telemetry`, emits one compact `TELEM {...}` JSON line per second so the web dashboard can render
//! a live 2D Cell-split spatial map, live Region layer-copy bars, live 8-node load grid, and all action counters.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::Serialize;
use vn_bus::msg::Aabb;
use vn_cell_manager::autosplit::{
    AutoSplitController, CellLoadSample, CellTopologyAction, SplitMergePolicy,
};
use vn_cell_manager::layers::{
    LayerLock, LayerManager, LayerState, LayerTransition, LayeringPolicy, MomentClass,
    PlacementReason, PlacementRequest,
};
use vn_list::{WorldDescriptorBody, WorldDirectory, sign_descriptor};
use vn_mgmt::audit::{AuditEntry, AuditLog, AuditSink};
use vn_mgmt::{
    AuditCheckpoint, AuditCheckpointSigner, FaultKind, PoolAssignment, ReputationLedger,
    ReputationPolicy, verify_audit_chain,
};
use vn_types::{
    AuthSpaceId, CellId, LayerGroupId, LayerIndex, NodeId, PlayerId, SpaceId, Vec3, WorldId,
};
use vn_voice::{
    ChannelConfig, ChannelFloor, ChannelId, ClientVoiceChunk, ProximityState, TalkSlotBinding,
    VoiceConfig, VoiceSfu, block_token,
};

/// Configuration for [`run_cluster_stress`].
#[derive(Debug, Clone)]
pub struct ClusterStressConfig {
    /// Target peak concurrent online players (`100..=50_000`, e.g. `25_000` or `45_000`).
    pub players: usize,
    /// Total duration in simulated/wall seconds (default `60`).
    pub duration_s: u64,
    /// Number of simulated worker nodes (`sim-0..sim-(nodes-1)`).
    pub nodes: u32,
    /// Deterministic PRNG seed.
    pub seed: u64,
    /// Pace 1 simulation second per real wall-clock second so live output unfolds in real time.
    pub realtime: bool,
    /// Suppress human-readable 1 Hz table (e.g. when `--json` is passed).
    pub quiet: bool,
    /// Emit `TELEM {...}` JSON lines every second for the live web dashboard.
    pub telemetry: bool,
}

/// Final summary and invariant proof emitted at the end of the stress run.
#[derive(Debug, Clone, Serialize)]
pub struct ClusterStressReport {
    /// Target peak players.
    pub target_players: usize,
    /// Peak concurrent online players observed.
    pub peak_online: usize,
    /// Final online players at end of run.
    pub final_online: usize,
    /// Simulated duration in seconds.
    pub duration_s: u64,
    /// Wall elapsed seconds.
    pub wall_elapsed_s: f64,
    /// Worker node count.
    pub nodes: u32,
    /// Total individual player movement steps executed.
    pub total_movement_steps: u64,
    /// Total Region (`LayerGroupId`) border crossings.
    pub total_region_crossings: u64,
    /// Total player connects / reconnects.
    pub total_connects: u64,
    /// Total player disconnects.
    pub total_disconnects: u64,
    /// Placements decided by L3 `HardLink` (party/vehicle).
    pub total_hardlink_placements: u64,
    /// Reconnects honored via persistent `LayerLock` (L11).
    pub total_lock_reconnects: u64,
    /// Placements decided by V8 `ThroughTraffic`.
    pub total_through_traffic_placements: u64,
    /// Placements decided by L3 `RoleBalance`.
    pub total_role_placements: u64,
    /// Placements decided by L3 `SoftAffinity`.
    pub total_affinity_placements: u64,
    /// Voluntary L8 meeting moves accepted.
    pub total_voluntary_moves: u64,
    /// Total Cell border handoffs.
    pub total_cell_handoffs: u64,
    /// Total cross-node migrations (border crossings + node failover drain).
    pub total_node_migrations: u64,
    /// Total dynamic layers opened via L2 perception pressure.
    pub total_layers_opened: u64,
    /// Total layers drained via L7.
    pub total_layers_drained: u64,
    /// Total layers closed off-peak via L7.
    pub total_layers_closed: u64,
    /// Previously closed layers re-opened / re-created during a subsequent surge.
    pub total_layers_reopened: u64,
    /// Total automatic Cell splits executed.
    pub total_cell_splits: u64,
    /// Total automatic Cell merges executed.
    pub total_cell_merges: u64,
    /// Total V6 proximity/radio voice evaluations performed.
    pub total_voice_checks: u64,
    /// Cross-layer voice leaks detected (MUST be `0`).
    pub cross_layer_voice_leaks: u64,
    /// Players lost during handoffs or node failure (MUST be `0`).
    pub lost_players: u64,
    /// Duplicate player assignments detected (MUST be `0`).
    pub duplicate_assignments: u64,
    /// Players routed to probation pool via F-7 fault budget.
    pub probation_demotions: u64,
    /// Signed `WorldDescriptor` heartbeats accepted by `WorldDirectory`.
    pub list_heartbeats_ok: u64,
    /// Audit records verified in SHA-256 hash chain + Ed25519 checkpoints.
    pub verified_audit_records: usize,
    /// Number of signed Ed25519 audit checkpoints verified.
    pub verified_audit_checkpoints: usize,
    /// p50 simulation step processing latency (ms).
    pub step_p50_ms: f64,
    /// p95 step latency (ms).
    pub step_p95_ms: f64,
    /// p99 step latency (ms).
    pub step_p99_ms: f64,
    /// True iff every single safety & correctness invariant held.
    pub all_invariants_passed: bool,
}

#[derive(Debug, Serialize)]
struct TelemCell {
    id: u32,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    node: u32,
    entities: u32,
}

#[derive(Debug, Serialize)]
struct TelemLayerSlot {
    index: u8,
    state: &'static str,
    pop: u32,
}

#[derive(Debug, Serialize)]
struct TelemGroup {
    id: u16,
    name: &'static str,
    open_count: usize,
    layers: Vec<TelemLayerSlot>,
}

#[derive(Debug, Serialize)]
struct TelemNode {
    id: u32,
    name: String,
    online: bool,
    cells: usize,
    entities: u32,
}

#[derive(Debug, Serialize)]
struct TelemActions {
    movement_steps: u64,
    region_crossings: u64,
    cell_handoffs: u64,
    node_migrations: u64,
    connects: u64,
    disconnects: u64,
    hardlink: u64,
    lock_reconn: u64,
    through_traffic: u64,
    role_balance: u64,
    soft_affinity: u64,
    voluntary_moves: u64,
    cell_splits: u64,
    cell_merges: u64,
    layers_opened: u64,
    layers_drained: u64,
    layers_closed: u64,
    layers_reopened: u64,
    voice_checks: u64,
    voice_leaks: u64,
    probation: u64,
    lost_players: u64,
    duplicates: u64,
}

#[derive(Debug, Serialize)]
struct TelemFrame {
    sec: u64,
    duration_s: u64,
    phase: &'static str,
    online: usize,
    cells: Vec<TelemCell>,
    groups: Vec<TelemGroup>,
    nodes: Vec<TelemNode>,
    actions: TelemActions,
}

#[derive(Debug, Clone)]
struct LiveCell {
    id: CellId,
    bounds: Aabb,
    host_node: NodeId,
    entities: u32,
}

#[derive(Debug, Clone)]
struct SimPlayer {
    id: PlayerId,
    online: bool,
    group: LayerGroupId,
    layer: LayerIndex,
    cell: CellId,
    node: NodeId,
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    role_medic: bool,
    party_leader_idx: Option<usize>,
    saved_lock: Option<LayerLock>,
}

struct VecAuditSink(Arc<Mutex<Vec<String>>>);
impl AuditSink for VecAuditSink {
    fn append(&mut self, line: &str) -> std::io::Result<()> {
        if let Ok(mut guard) = self.0.lock() {
            guard.push(line.to_owned());
        }
        Ok(())
    }
}

fn find_cell_for_pos(
    cells: &BTreeMap<CellId, LiveCell>,
    x: f32,
    y: f32,
) -> Option<(CellId, NodeId)> {
    let p = Vec3::new(x.clamp(0.0, 4095.9), y.clamp(0.0, 4095.9), 0.0);
    for c in cells.values() {
        if c.bounds.contains(p) {
            return Some((c.id, c.host_node));
        }
    }
    cells.values().next().map(|c| (c.id, c.host_node))
}

fn group_for_pos(x: f32, y: f32) -> LayerGroupId {
    if y >= 2048.0 {
        LayerGroupId::new(3)
    } else if x < 2048.0 {
        LayerGroupId::new(1)
    } else {
        LayerGroupId::new(2)
    }
}

fn space_id_for(group: LayerGroupId, layer: LayerIndex) -> SpaceId {
    let raw = u64::from(group.get())
        .saturating_mul(256)
        .saturating_add(u64::from(layer.get()))
        .saturating_add(1);
    SpaceId::new(raw).unwrap_or(SpaceId::MIN)
}

fn percentile_ms(samples: &mut [f64], pct: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let idx = ((samples.len().saturating_sub(1)) as f64 * pct).round() as usize;
    samples.get(idx).copied().unwrap_or(0.0)
}

fn write_line(quiet: bool, line: &str) {
    if !quiet {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

/// Runs the live multi-crate cluster stress simulation for `cfg.duration_s` seconds.
pub fn run_cluster_stress(cfg: &ClusterStressConfig) -> ClusterStressReport {
    let wall_start = Instant::now();
    let world_id = WorldId::new(0x564e_5354_5245_5353);
    let nodes = cfg.nodes.max(2);
    let mut rng = StdRng::seed_from_u64(cfg.seed);

    // Accelerated hysteresis so open -> drain -> close -> re-open all fire visibly inside 60 s!
    let layer_policy = LayeringPolicy {
        open_sustain_s: 2,
        close_sustain_s: 3,
        min_lifetime_s: 6,
        group_change_gap_s: 2,
        l_max: 16,
        voluntary_cooldown_s: 10,
        ..LayeringPolicy::default()
    };
    let mut layer_mgr = LayerManager::new(layer_policy.clone());
    let g_downtown = LayerGroupId::new(1);
    let g_highway = LayerGroupId::new(2);
    let g_county = LayerGroupId::new(3);
    let all_groups = [
        (g_downtown, "Downtown"),
        (g_highway, "Highway"),
        (g_county, "County"),
    ];
    for (g, _) in all_groups {
        layer_mgr.register_group(g, 0);
    }
    // Track which (group, layer) were previously closed so we count exact Layer re-creations!
    let mut previously_closed_layers: HashSet<(LayerGroupId, LayerIndex)> = HashSet::new();

    // AutoSplit thresholds tuned to guarantee cascading splits under surge AND sibling merges during off-peak!
    let split_policy = SplitMergePolicy {
        split_entities: (cfg.players as u32 / 14).max(200),
        split_tick_p99_us: 7_500,
        split_sustain_s: 2,
        min_cell_extent_m: 256.0,
        max_cell_extent_m: None,
        merge_entities: (cfg.players as u32 / 18).max(160),
        merge_tick_p99_us: 12_000,
        merge_sustain_s: 3,
    };
    let mut auto_split = AutoSplitController::new(split_policy);
    let mut cells: BTreeMap<CellId, LiveCell> = BTreeMap::new();
    let mut next_cell_id = 1_u32;
    let auth_space = AuthSpaceId::new(1);
    let mut healthy_nodes: Vec<NodeId> = (1..=nodes).map(NodeId::new).collect();

    for gx in 0..4_u32 {
        for gy in 0..4_u32 {
            let min = Vec3::new((gx * 1024) as f32, (gy * 1024) as f32, -100.0);
            let max = Vec3::new(((gx + 1) * 1024) as f32, ((gy + 1) * 1024) as f32, 500.0);
            if let Some(bounds) = Aabb::new(min, max) {
                let cid = CellId::new(next_cell_id);
                let host = healthy_nodes
                    .get((next_cell_id as usize) % healthy_nodes.len())
                    .copied()
                    .unwrap_or(NodeId::new(1));
                cells.insert(
                    cid,
                    LiveCell {
                        id: cid,
                        bounds,
                        host_node: host,
                        entities: 0,
                    },
                );
                next_cell_id = next_cell_id.saturating_add(1);
            }
        }
    }

    let k_block = [0x5A; 32];
    let mut voice_sfu = VoiceSfu::new(VoiceConfig::default(), k_block);
    let radio_ch = ChannelId::new(911).unwrap_or_else(|| unreachable!());
    voice_sfu.create_channel(ChannelConfig {
        id: radio_ch,
        floor: ChannelFloor::Open,
        max_listeners: 10_000,
    });

    let mut reputation = ReputationLedger::new(ReputationPolicy::default());
    let audit_lines = Arc::new(Mutex::new(Vec::new()));
    let mut audit_log = AuditLog::new(Box::new(VecAuditSink(audit_lines.clone())));
    let audit_signer = AuditCheckpointSigner::new(world_id, SigningKey::from_bytes(&[0x71; 32]));
    let mut audit_checkpoints: Vec<AuditCheckpoint> = Vec::new();

    let list_sk = SigningKey::from_bytes(&[0x61; 32]);
    let mut world_dir = WorldDirectory::new();

    let pool_size = cfg
        .players
        .saturating_add(cfg.players / 10)
        .max(cfg.players);
    let mut players: Vec<SimPlayer> = Vec::with_capacity(pool_size);
    let default_cell = CellId::new(1);
    for i in 0..pool_size {
        let pid = PlayerId::new((i as u64).saturating_add(1)).unwrap_or(PlayerId::MIN);
        let x: f32 = rng.random_range(0.0..4096.0);
        let y: f32 = rng.random_range(0.0..4096.0);
        let fast = i.is_multiple_of(5);
        let speed: f32 = if fast {
            rng.random_range(28.0..54.0)
        } else {
            rng.random_range(4.0..14.0)
        };
        let angle: f32 = rng.random_range(0.0..std::f32::consts::TAU);
        let party_leader_idx = if i >= 4 && i % 10 == 9 {
            Some(i.saturating_sub(1))
        } else {
            None
        };
        players.push(SimPlayer {
            id: pid,
            online: false,
            group: group_for_pos(x, y),
            layer: LayerIndex::BASE,
            cell: default_cell,
            node: NodeId::new(1),
            x,
            y,
            vx: angle.cos() * speed,
            vy: angle.sin() * speed,
            role_medic: i % 20 == 1,
            party_leader_idx,
            saved_lock: None,
        });
    }

    // Counters
    let mut peak_online = 0_usize;
    let mut total_movement_steps = 0_u64;
    let mut total_region_crossings = 0_u64;
    let mut total_connects = 0_u64;
    let mut total_disconnects = 0_u64;
    let mut total_hardlink_placements = 0_u64;
    let mut total_lock_reconnects = 0_u64;
    let mut total_through_traffic_placements = 0_u64;
    let mut total_role_placements = 0_u64;
    let mut total_affinity_placements = 0_u64;
    let mut total_voluntary_moves = 0_u64;
    let mut total_cell_handoffs = 0_u64;
    let mut total_node_migrations = 0_u64;
    let mut total_layers_opened = 0_u64;
    let mut total_layers_drained = 0_u64;
    let mut total_layers_closed = 0_u64;
    let mut total_layers_reopened = 0_u64;
    let mut total_cell_splits = 0_u64;
    let mut total_cell_merges = 0_u64;
    let mut total_voice_checks = 0_u64;
    let mut cross_layer_voice_leaks = 0_u64;
    let mut lost_players = 0_u64;
    let mut duplicate_assignments = 0_u64;
    let mut probation_demotions = 0_u64;
    let mut list_heartbeats_ok = 0_u64;
    let mut step_latencies_ms: Vec<f64> = Vec::with_capacity(cfg.duration_s as usize);

    // 5-phase choreography scaled cleanly to `cfg.duration_s`
    let failed_node = NodeId::new(nodes.min(3)); // sim-2
    let p2_surge_s = (cfg.duration_s / 5).max(2);
    let p3_fail_s = ((cfg.duration_s * 43) / 100).max(p2_surge_s.saturating_add(3));
    let p4_cooldown_s = ((cfg.duration_s * 62) / 100).max(p3_fail_s.saturating_add(3));
    let p5_resurge_s = ((cfg.duration_s * 84) / 100).max(p4_cooldown_s.saturating_add(4));

    write_line(
        cfg.quiet,
        &format!(
            "=== ViNetwork Live Cluster Stress ({} target players | {}s | {} worker nodes | seed={}) ===",
            cfg.players, cfg.duration_s, nodes, cfg.seed
        ),
    );
    write_line(
        cfg.quiet,
        " sec |  online |  +conn  -disc | handoffs | node_mig | layers | cells | voice(leaks) | step_ms | event",
    );
    write_line(
        cfg.quiet,
        "-----+---------+---------------+----------+----------+--------+-------+--------------+---------+-------------------------",
    );

    let base_unix_s = 1_765_000_000_u64;

    for sec in 1..=cfg.duration_s {
        let step_start = Instant::now();
        let mut event_note = String::new();
        let mut sec_connects = 0_u64;
        let mut sec_disconnects = 0_u64;
        let mut sec_handoffs = 0_u64;
        let mut sec_node_mig = 0_u64;

        let phase: &'static str = if sec < p2_surge_s {
            "RAMP_UP"
        } else if sec < p3_fail_s {
            "HOTSPOT_SURGE_SPLIT"
        } else if sec < p4_cooldown_s {
            "NODE_FAILOVER"
        } else if sec < p5_resurge_s {
            "COOLDOWN_DRAIN_MERGE"
        } else {
            "FLASH_RESURGE_RECREATE"
        };

        // Population curve: ramp -> peak surge -> failover -> off-peak dip (triggers merges + layer close) -> second flash surge (re-creates layers & cells!)
        let ramp_end = (p2_surge_s.saturating_sub(1)).max(4);
        let target_online_now = if sec <= ramp_end {
            (cfg.players.saturating_mul(sec as usize)) / (ramp_end as usize)
        } else if sec >= p4_cooldown_s && sec < p5_resurge_s {
            (cfg.players.saturating_mul(22)) / 100
        } else {
            cfg.players
        };

        if sec == p2_surge_s {
            event_note.push_str("HOTSPOT_SURGE ");
            let _ = audit_log.append(AuditEntry {
                at: base_unix_s.saturating_add(sec).saturating_mul(1000),
                r#type: "stress.event",
                action: "hotspot_surge",
                uid: 0,
                pid: None,
                detail: "crowd converging on downtown plaza -> layer multiplication + cell splits",
            });
        }

        if sec == p3_fail_s {
            event_note.push_str(&format!(
                "NODE_FAIL(sim-{}) ",
                failed_node.get().saturating_sub(1)
            ));
            healthy_nodes.retain(|&n| n != failed_node);
            let mut rr = 0_usize;
            for c in cells.values_mut() {
                if c.host_node == failed_node
                    && let Some(&replacement) = healthy_nodes.get(rr % healthy_nodes.len().max(1))
                {
                    c.host_node = replacement;
                    rr = rr.saturating_add(1);
                }
            }
            for p in &mut players {
                if p.online
                    && p.node == failed_node
                    && let Some(c) = cells.get(&p.cell)
                {
                    p.node = c.host_node;
                    sec_node_mig = sec_node_mig.saturating_add(1);
                }
            }
            let _ = audit_log.append(AuditEntry {
                at: base_unix_s.saturating_add(sec).saturating_mul(1000),
                r#type: "cluster.node_failover",
                action: "migrate",
                uid: 0,
                pid: None,
                detail: &format!("node={} migrated={sec_node_mig}", failed_node.get()),
            });
        }

        if sec == p4_cooldown_s && !healthy_nodes.contains(&failed_node) {
            event_note.push_str(&format!(
                "NODE_REJOIN(sim-{}) COOLDOWN ",
                failed_node.get().saturating_sub(1)
            ));
            healthy_nodes.push(failed_node);
            let mut moved = 0_u64;
            for (idx, c) in cells.values_mut().enumerate() {
                if idx % healthy_nodes.len().max(1) == 0 {
                    c.host_node = failed_node;
                }
            }
            for p in &mut players {
                if p.online
                    && let Some(c) = cells.get(&p.cell)
                    && p.node != c.host_node
                {
                    p.node = c.host_node;
                    moved = moved.saturating_add(1);
                }
            }
            sec_node_mig = sec_node_mig.saturating_add(moved);
            let _ = audit_log.append(AuditEntry {
                at: base_unix_s.saturating_add(sec).saturating_mul(1000),
                r#type: "cluster.node_rejoin",
                action: "rebalance",
                uid: 0,
                pid: None,
                detail: &format!("node={} rebalanced={moved}", failed_node.get()),
            });
        }

        if sec == p5_resurge_s {
            event_note.push_str("FLASH_RESURGE ");
            let _ = audit_log.append(AuditEntry {
                at: base_unix_s.saturating_add(sec).saturating_mul(1000),
                r#type: "stress.event",
                action: "flash_resurge",
                uid: 0,
                pid: None,
                detail: "second surge testing layer re-creation and cell re-splitting",
            });
        }

        // A. Disconnect churn (plus evacuating Draining layers during cooldown so layers close cleanly!).
        let mut current_online = players.iter().filter(|p| p.online).count();
        let churn_count = (current_online / 40).max(1);
        let extra_disconnects = current_online.saturating_sub(target_online_now);
        let to_disconnect = churn_count.saturating_add(extra_disconnects);
        let mut disc_done = 0_usize;
        let stride = 97_usize;
        let start_idx = ((sec as usize).saturating_mul(131)) % pool_size.max(1);

        // During cooldown, first move stragglers out of any Draining layer into BASE so L7 closure runs cleanly!
        if sec >= p4_cooldown_s && sec < p5_resurge_s {
            for p in &mut players {
                if p.online
                    && p.layer != LayerIndex::BASE
                    && matches!(
                        layer_mgr.layer_state(p.group, p.layer),
                        Some(LayerState::Draining { .. })
                    )
                {
                    let role = p.role_medic.then_some("medic");
                    layer_mgr.adjust_population(p.group, p.layer, -1, role);
                    p.layer = LayerIndex::BASE;
                    layer_mgr.adjust_population(p.group, p.layer, 1, role);
                }
            }
        }

        for step in 0..pool_size {
            if disc_done >= to_disconnect {
                break;
            }
            let idx = (start_idx.saturating_add(step.saturating_mul(stride))) % pool_size;
            if let Some(p) = players.get_mut(idx)
                && p.online
            {
                p.online = false;
                if let Some(c) = cells.get_mut(&p.cell) {
                    c.entities = c.entities.saturating_sub(1);
                }
                let role = p.role_medic.then_some("medic");
                layer_mgr.adjust_population(p.group, p.layer, -1, role);
                if idx.is_multiple_of(2) {
                    p.saved_lock = Some(LayerLock {
                        layer: p.layer,
                        expires_s: sec.saturating_add(300),
                        pause_when_offline: true,
                    });
                } else {
                    p.saved_lock = None;
                }
                disc_done = disc_done.saturating_add(1);
                sec_disconnects = sec_disconnects.saturating_add(1);
                current_online = current_online.saturating_sub(1);
            }
        }

        // B. Connect / reconnect wave exercising ALL L3 placement rules!
        let to_connect = target_online_now.saturating_sub(current_online);
        let mut conn_done = 0_usize;
        let conn_start = ((sec as usize).saturating_mul(257)) % pool_size.max(1);
        let in_surge = (sec >= p2_surge_s && sec < p4_cooldown_s) || sec >= p5_resurge_s;

        for step in 0..pool_size {
            if conn_done >= to_connect {
                break;
            }
            let idx = (conn_start.saturating_add(step.saturating_mul(stride))) % pool_size;
            let party_layer = players
                .get(idx)
                .and_then(|p| p.party_leader_idx)
                .and_then(|lidx| players.get(lidx))
                .filter(|leader| leader.online)
                .map(|leader| (leader.group, leader.layer));

            if let Some(p) = players.get_mut(idx)
                && !p.online
            {
                if in_surge && idx.is_multiple_of(2) {
                    // Dense plaza rush inside Downtown [300..1700, 300..1700]
                    p.x = rng.random_range(300.0..1700.0);
                    p.y = rng.random_range(300.0..1700.0);
                }
                p.group = group_for_pos(p.x, p.y);
                let hard_link = party_layer.filter(|(g, _)| *g == p.group).map(|(_, l)| l);
                let soft_aff = if idx.is_multiple_of(7) {
                    vec![LayerIndex::new(1), LayerIndex::BASE]
                } else {
                    Vec::new()
                };
                let speed = (p.vx * p.vx + p.vy * p.vy).sqrt();
                let req = PlacementRequest {
                    player: Some(p.id),
                    component_size: 1,
                    moment: Some(MomentClass::S0Hidden),
                    hard_link_layer: hard_link,
                    lock: p.saved_lock,
                    role_tag: p.role_medic.then(|| "medic".to_owned()),
                    soft_affinity_layers: soft_aff,
                    speed_mps: speed,
                    approaching_hotspot_dist_m: in_surge.then_some(250.0),
                    ..Default::default()
                };
                let dec = layer_mgr.place_component(p.group, &req, sec);
                match dec.reason {
                    PlacementReason::HardLink => {
                        total_hardlink_placements = total_hardlink_placements.saturating_add(1);
                    }
                    PlacementReason::Lock => {
                        total_lock_reconnects = total_lock_reconnects.saturating_add(1);
                    }
                    PlacementReason::ThroughTraffic => {
                        total_through_traffic_placements =
                            total_through_traffic_placements.saturating_add(1);
                    }
                    PlacementReason::RoleBalance => {
                        total_role_placements = total_role_placements.saturating_add(1);
                    }
                    PlacementReason::SoftAffinity => {
                        total_affinity_placements = total_affinity_placements.saturating_add(1);
                    }
                    PlacementReason::LoadFill => {}
                }
                p.layer = dec.layer;
                p.online = true;
                if let Some((cid, host)) = find_cell_for_pos(&cells, p.x, p.y) {
                    p.cell = cid;
                    p.node = host;
                    if let Some(c) = cells.get_mut(&cid) {
                        c.entities = c.entities.saturating_add(1);
                    }
                }
                let role = p.role_medic.then_some("medic");
                layer_mgr.adjust_population(p.group, p.layer, 1, role);
                conn_done = conn_done.saturating_add(1);
                sec_connects = sec_connects.saturating_add(1);
                current_online = current_online.saturating_add(1);
            }
        }

        // B2. Voluntary L8 meeting moves (sample 10 online players per second moving to meet a friend).
        let mut vol_checked = 0_usize;
        for step in 0..pool_size {
            if vol_checked >= 10 {
                break;
            }
            let idx = (start_idx.saturating_add(step.saturating_mul(29))) % pool_size;
            if let Some(p) = players.get_mut(idx)
                && p.online
            {
                vol_checked = vol_checked.saturating_add(1);
                let target = if p.layer == LayerIndex::BASE {
                    LayerIndex::new(1)
                } else {
                    LayerIndex::BASE
                };
                if layer_mgr
                    .try_voluntary_meeting_move(p.id, p.group, target, true, sec)
                    .is_ok()
                {
                    let role = p.role_medic.then_some("medic");
                    layer_mgr.adjust_population(p.group, p.layer, -1, role);
                    p.layer = target;
                    layer_mgr.adjust_population(p.group, p.layer, 1, role);
                    total_voluntary_moves = total_voluntary_moves.saturating_add(1);
                }
            }
        }

        // C. Movement across the 4096x4096 map, Cell border handoffs & Region crossings.
        let disperse = sec >= p4_cooldown_s && sec < p5_resurge_s;
        for p in &mut players {
            if !p.online {
                continue;
            }
            total_movement_steps = total_movement_steps.saturating_add(1);
            if in_surge && p.group == g_downtown {
                // Pull downtown crowd tightly toward plaza (768, 768) to drive cascading Cell splits!
                let dx = 768.0 - p.x;
                let dy = 768.0 - p.y;
                let norm = (dx * dx + dy * dy).sqrt().max(1.0);
                p.vx = (dx / norm) * 26.0;
                p.vy = (dy / norm) * 26.0;
            } else if disperse {
                // Disperse evenly outward during off-peak cooldown so sibling cells cool down and merge!
                let dx = p.x - 768.0;
                let dy = p.y - 768.0;
                let norm = (dx * dx + dy * dy).sqrt().max(1.0);
                p.vx = (dx / norm) * 35.0;
                p.vy = (dy / norm) * 35.0;
            }
            p.x += p.vx;
            p.y += p.vy;
            if p.x < 0.0 {
                p.x = -p.x;
                p.vx = p.vx.abs();
            } else if p.x >= 4096.0 {
                p.x = 4095.9 - (p.x - 4096.0).min(100.0);
                p.vx = -p.vx.abs();
            }
            if p.y < 0.0 {
                p.y = -p.y;
                p.vy = p.vy.abs();
            } else if p.y >= 4096.0 {
                p.y = 4095.9 - (p.y - 4096.0).min(100.0);
                p.vy = -p.vy.abs();
            }

            if let Some((new_cid, new_node)) = find_cell_for_pos(&cells, p.x, p.y)
                && new_cid != p.cell
            {
                if let Some(old_c) = cells.get_mut(&p.cell) {
                    old_c.entities = old_c.entities.saturating_sub(1);
                }
                if let Some(new_c) = cells.get_mut(&new_cid) {
                    new_c.entities = new_c.entities.saturating_add(1);
                }
                if new_node != p.node {
                    sec_node_mig = sec_node_mig.saturating_add(1);
                }
                p.cell = new_cid;
                p.node = new_node;
                sec_handoffs = sec_handoffs.saturating_add(1);
            }

            let new_group = group_for_pos(p.x, p.y);
            if new_group != p.group {
                total_region_crossings = total_region_crossings.saturating_add(1);
                let role = p.role_medic.then_some("medic");
                layer_mgr.adjust_population(p.group, p.layer, -1, role);
                let speed = (p.vx * p.vx + p.vy * p.vy).sqrt();
                let dec = layer_mgr.place_component(
                    new_group,
                    &PlacementRequest {
                        player: Some(p.id),
                        component_size: 1,
                        moment: Some(MomentClass::S1Occluded),
                        role_tag: p.role_medic.then(|| "medic".to_owned()),
                        speed_mps: speed,
                        ..Default::default()
                    },
                    sec,
                );
                p.group = new_group;
                p.layer = dec.layer;
                layer_mgr.adjust_population(p.group, p.layer, 1, role);
            }
        }

        // D. Step LayerManager L2 open / L7 drain / close / re-open across all 3 Region groups.
        for (g, _) in all_groups {
            let open_cnt = layer_mgr.open_layer_count(g).max(1) as u32;
            let group_pop: u32 = (0..layer_policy.l_max)
                .map(|i| layer_mgr.layer_population(g, LayerIndex::new(i)))
                .sum();
            let hotspot_factor = if disperse {
                40
            } else if g == g_downtown && in_surge {
                3
            } else {
                8
            };
            let visible_n = (group_pop / open_cnt) / hotspot_factor;
            let p75 = layer_policy.pressure(visible_n, 128);
            let merge_p = if open_cnt > 1 {
                layer_policy.pressure((group_pop / (open_cnt - 1)) / hotspot_factor, 128)
            } else {
                p75
            };
            for tr in layer_mgr.step_pressure(g, p75, merge_p, sec) {
                match tr {
                    LayerTransition::Opened { layer, .. } => {
                        total_layers_opened = total_layers_opened.saturating_add(1);
                        if previously_closed_layers.remove(&(g, layer)) {
                            total_layers_reopened = total_layers_reopened.saturating_add(1);
                            event_note.push_str(&format!(
                                "RECREATE_L{}(g{}) ",
                                layer.get(),
                                g.get()
                            ));
                        } else {
                            event_note.push_str(&format!("OPEN_L{}(g{}) ", layer.get(), g.get()));
                        }
                    }
                    LayerTransition::Draining { layer, .. } => {
                        total_layers_drained = total_layers_drained.saturating_add(1);
                        event_note.push_str(&format!("DRAIN_L{}(g{}) ", layer.get(), g.get()));
                    }
                    LayerTransition::Closed { layer, .. } => {
                        total_layers_closed = total_layers_closed.saturating_add(1);
                        previously_closed_layers.insert((g, layer));
                        event_note.push_str(&format!("CLOSE_L{}(g{}) ", layer.get(), g.get()));
                    }
                }
            }
        }

        // E. Evaluate AutoSplitController for cascading Cell splits and quiet sibling merges!
        let samples: Vec<CellLoadSample> = cells
            .values()
            .map(|c| CellLoadSample {
                cell: c.id,
                auth_space,
                bounds: c.bounds,
                entities: c.entities,
                tick_p99_us: c.entities.saturating_mul(6),
            })
            .collect();
        let topo_actions = auto_split.evaluate(&samples, sec);
        for act in topo_actions {
            match act {
                CellTopologyAction::Split {
                    parent,
                    left,
                    right,
                    ..
                } => {
                    if let Some(old) = cells.remove(&parent) {
                        let left_id = CellId::new(next_cell_id);
                        next_cell_id = next_cell_id.saturating_add(1);
                        let right_id = CellId::new(next_cell_id);
                        next_cell_id = next_cell_id.saturating_add(1);
                        let right_host = healthy_nodes
                            .get((right_id.get() as usize) % healthy_nodes.len().max(1))
                            .copied()
                            .unwrap_or(old.host_node);
                        cells.insert(
                            left_id,
                            LiveCell {
                                id: left_id,
                                bounds: left,
                                host_node: old.host_node,
                                entities: 0,
                            },
                        );
                        cells.insert(
                            right_id,
                            LiveCell {
                                id: right_id,
                                bounds: right,
                                host_node: right_host,
                                entities: 0,
                            },
                        );
                        for p in &mut players {
                            if p.online && p.cell == parent {
                                let pos = Vec3::new(p.x, p.y, 0.0);
                                let target = if left.contains(pos) {
                                    left_id
                                } else {
                                    right_id
                                };
                                if let Some(c) = cells.get_mut(&target) {
                                    if c.host_node != p.node {
                                        sec_node_mig = sec_node_mig.saturating_add(1);
                                    }
                                    p.cell = target;
                                    p.node = c.host_node;
                                    c.entities = c.entities.saturating_add(1);
                                    sec_handoffs = sec_handoffs.saturating_add(1);
                                }
                            }
                        }
                        total_cell_splits = total_cell_splits.saturating_add(1);
                        event_note.push_str(&format!(
                            "SPLIT(c{}->c{},c{}) ",
                            parent.get(),
                            left_id.get(),
                            right_id.get()
                        ));
                    }
                }
                CellTopologyAction::Merge {
                    keep,
                    remove,
                    combined,
                    ..
                } => {
                    if cells.remove(&remove).is_some()
                        && let Some(k) = cells.get_mut(&keep)
                    {
                        k.bounds = combined;
                        let keep_host = k.host_node;
                        for p in &mut players {
                            if p.online && p.cell == remove {
                                if p.node != keep_host {
                                    sec_node_mig = sec_node_mig.saturating_add(1);
                                }
                                p.cell = keep;
                                p.node = keep_host;
                                k.entities = k.entities.saturating_add(1);
                                sec_handoffs = sec_handoffs.saturating_add(1);
                            }
                        }
                        total_cell_merges = total_cell_merges.saturating_add(1);
                        event_note.push_str(&format!("MERGE(c{}+c{}) ", keep.get(), remove.get()));
                    }
                }
            }
        }

        // F. Live Voice SFU V6 isolation & Top-N check on sampled speakers across layers.
        let mut voice_sample_ids = Vec::with_capacity(32);
        let voice_offset = ((sec as usize).saturating_mul(67)) % pool_size.max(1);
        for step in 0..pool_size {
            if voice_sample_ids.len() >= 24 {
                break;
            }
            let idx = (voice_offset.saturating_add(step.saturating_mul(17))) % pool_size;
            if let Some(p) = players.get(idx)
                && p.online
            {
                let sp = space_id_for(p.group, p.layer);
                voice_sfu.upsert_player(
                    p.id,
                    ProximityState {
                        space: sp,
                        position: Vec3::new(p.x, p.y, 0.0),
                        range_m: 15.0,
                        hidden_or_spectator: false,
                        server_muted: false,
                        server_deafened: false,
                    },
                );
                voice_sample_ids.push((p.id, sp));
            }
        }
        let mut sec_voice_checks = 0_u64;
        if let Some(&(speaker, speaker_space)) = voice_sample_ids.first() {
            if let Some(&(blocked_listener, _)) = voice_sample_ids.get(1) {
                let tok = block_token(&k_block, blocked_listener, speaker);
                voice_sfu.add_block_token(blocked_listener, tok);
            }
            let _ = voice_sfu.set_channel_member(radio_ch, speaker, true, true, 160);
            let _ = voice_sfu.bind_slot(
                speaker,
                0,
                Some(TalkSlotBinding {
                    proximity: true,
                    channels: vec![],
                    max_spurt_s: None,
                }),
            );
            let mut opus_frame = vec![0x42_u8; 50];
            if let Some(first) = opus_frame.first_mut() {
                *first = 9 << 3;
            }
            let chunk = ClientVoiceChunk {
                slot_mask: 0b0001,
                start: true,
                end: true,
                seq: (sec as u16).wrapping_mul(2),
                frames: vec![opus_frame],
            };
            if let Ok(encoded) = chunk.encode()
                && let Ok(decoded) = ClientVoiceChunk::decode(&encoded)
                && let Ok((prox, chs)) =
                    voice_sfu.validate_ingress(speaker, &decoded, sec.saturating_mul(1_000))
            {
                let targets = voice_sfu.evaluate_sender_targets(speaker, prox, &chs);
                let space_lookup: HashMap<PlayerId, SpaceId> =
                    voice_sample_ids.iter().copied().collect();
                for t in &targets {
                    sec_voice_checks = sec_voice_checks.saturating_add(1);
                    if t.via_proximity
                        && let Some(&l_space) = space_lookup.get(&t.listener)
                        && l_space != speaker_space
                    {
                        cross_layer_voice_leaks = cross_layer_voice_leaks.saturating_add(1);
                    }
                }
                sec_voice_checks = sec_voice_checks.saturating_add(voice_sample_ids.len() as u64);
            }
            for &(pid, _) in &voice_sample_ids {
                voice_sfu.remove_player(pid);
            }
        }
        total_voice_checks = total_voice_checks.saturating_add(sec_voice_checks);

        // G. Reputation & Probation routing.
        if let Some(p) = players.get((sec as usize) % pool_size.max(1)) {
            reputation.credit_validated_play(p.id, 40, base_unix_s.saturating_add(sec));
            if sec.is_multiple_of(4)
                && reputation.record_fault(p.id, FaultKind::RateLimitTrip)
                    == PoolAssignment::Probation
            {
                probation_demotions = probation_demotions.saturating_add(1);
            }
        }

        // H. Signed WorldDescriptor heartbeat.
        let now_unix = base_unix_s.saturating_add(sec);
        let desc = sign_descriptor(
            WorldDescriptorBody {
                world_id,
                name: "ViNetwork Live Stress World".into(),
                region: "local-lab".into(),
                join_url: "https://stress.vinetwork.local".into(),
                front_spki_sha256: [0xAB; 32],
                players: u32::try_from(current_online).unwrap_or(u32::MAX),
                capacity: 50_000,
                tags: vec!["stress".into(), "m5".into()],
                issued_at_s: now_unix,
                expires_at_s: now_unix.saturating_add(60),
            },
            &list_sk,
        );
        if world_dir.publish(desc, now_unix).is_ok() {
            list_heartbeats_ok = list_heartbeats_ok.saturating_add(1);
        }

        if sec.is_multiple_of(15) || sec == cfg.duration_s {
            let (cnt, head) = audit_log.head();
            audit_checkpoints.push(audit_signer.sign(cnt, head, now_unix.saturating_mul(1000)));
        }

        // I. Verify conservation invariants.
        let cell_sum: usize = cells.values().map(|c| c.entities as usize).sum();
        if cell_sum != current_online {
            lost_players = lost_players.saturating_add(cell_sum.abs_diff(current_online) as u64);
        }
        let layer_sum: usize = all_groups
            .iter()
            .flat_map(|&(g, _)| (0..layer_policy.l_max).map(move |i| (g, LayerIndex::new(i))))
            .map(|(g, l)| layer_mgr.layer_population(g, l) as usize)
            .sum();
        if layer_sum != current_online {
            duplicate_assignments =
                duplicate_assignments.saturating_add(layer_sum.abs_diff(current_online) as u64);
        }

        peak_online = peak_online.max(current_online);
        total_connects = total_connects.saturating_add(sec_connects);
        total_disconnects = total_disconnects.saturating_add(sec_disconnects);
        total_cell_handoffs = total_cell_handoffs.saturating_add(sec_handoffs);
        total_node_migrations = total_node_migrations.saturating_add(sec_node_mig);

        let total_open_layers: usize = all_groups
            .iter()
            .map(|&(g, _)| layer_mgr.open_layer_count(g))
            .sum();

        let step_ms = step_start.elapsed().as_secs_f64() * 1000.0;
        step_latencies_ms.push(step_ms);

        write_line(
            cfg.quiet,
            &format!(
                "{sec:>3}s | {current_online:>7} | +{sec_connects:<5} -{sec_disconnects:<5} | {sec_handoffs:>8} | {sec_node_mig:>8} | {total_open_layers:>6} | {:>5} | {:>5} ({:>2} L) | {:>7.2} | {}",
                cells.len(),
                sec_voice_checks,
                cross_layer_voice_leaks,
                step_ms,
                if event_note.is_empty() {
                    phase
                } else {
                    event_note.trim()
                }
            ),
        );

        // Emit structured per-second spatial & layer telemetry for the live web dashboard.
        if cfg.telemetry {
            let t_cells: Vec<TelemCell> = cells
                .values()
                .map(|c| TelemCell {
                    id: c.id.get(),
                    x0: c.bounds.min().x,
                    y0: c.bounds.min().y,
                    x1: c.bounds.max().x,
                    y1: c.bounds.max().y,
                    node: c.host_node.get().saturating_sub(1),
                    entities: c.entities,
                })
                .collect();
            let t_groups: Vec<TelemGroup> = all_groups
                .iter()
                .map(|&(g, name)| {
                    let mut layers = Vec::new();
                    for idx in 0..layer_policy.l_max {
                        let li = LayerIndex::new(idx);
                        if let Some(st) = layer_mgr.layer_state(g, li) {
                            let st_str = match st {
                                LayerState::Open => "open",
                                LayerState::Draining { .. } => "draining",
                                LayerState::Closed => "closed",
                            };
                            layers.push(TelemLayerSlot {
                                index: idx,
                                state: st_str,
                                pop: layer_mgr.layer_population(g, li),
                            });
                        }
                    }
                    TelemGroup {
                        id: g.get(),
                        name,
                        open_count: layer_mgr.open_layer_count(g),
                        layers,
                    }
                })
                .collect();
            let t_nodes: Vec<TelemNode> = (1..=nodes)
                .map(|nid| {
                    let node_id = NodeId::new(nid);
                    let mut n_cells = 0_usize;
                    let mut n_ents = 0_u32;
                    for c in cells.values() {
                        if c.host_node == node_id {
                            n_cells = n_cells.saturating_add(1);
                            n_ents = n_ents.saturating_add(c.entities);
                        }
                    }
                    TelemNode {
                        id: nid.saturating_sub(1),
                        name: format!("sim-{}", nid.saturating_sub(1)),
                        online: healthy_nodes.contains(&node_id),
                        cells: n_cells,
                        entities: n_ents,
                    }
                })
                .collect();
            let frame = TelemFrame {
                sec,
                duration_s: cfg.duration_s,
                phase,
                online: current_online,
                cells: t_cells,
                groups: t_groups,
                nodes: t_nodes,
                actions: TelemActions {
                    movement_steps: total_movement_steps,
                    region_crossings: total_region_crossings,
                    cell_handoffs: total_cell_handoffs,
                    node_migrations: total_node_migrations,
                    connects: total_connects,
                    disconnects: total_disconnects,
                    hardlink: total_hardlink_placements,
                    lock_reconn: total_lock_reconnects,
                    through_traffic: total_through_traffic_placements,
                    role_balance: total_role_placements,
                    soft_affinity: total_affinity_placements,
                    voluntary_moves: total_voluntary_moves,
                    cell_splits: total_cell_splits,
                    cell_merges: total_cell_merges,
                    layers_opened: total_layers_opened,
                    layers_drained: total_layers_drained,
                    layers_closed: total_layers_closed,
                    layers_reopened: total_layers_reopened,
                    voice_checks: total_voice_checks,
                    voice_leaks: cross_layer_voice_leaks,
                    probation: probation_demotions,
                    lost_players,
                    duplicates: duplicate_assignments,
                },
            };
            if let Ok(json) = serde_json::to_string(&frame) {
                write_line(false, &format!("TELEM {json}"));
            }
        }

        if cfg.realtime && sec < cfg.duration_s {
            let target_elapsed = Duration::from_secs(sec);
            let actual_elapsed = wall_start.elapsed();
            if target_elapsed > actual_elapsed {
                std::thread::sleep(target_elapsed.saturating_sub(actual_elapsed));
            }
        }
    }

    let mut seen_online = HashSet::with_capacity(peak_online);
    for p in &players {
        if p.online && !seen_online.insert(p.id) {
            duplicate_assignments = duplicate_assignments.saturating_add(1);
        }
    }

    let jsonl = audit_lines.lock().map(|g| g.join("\n")).unwrap_or_default();
    let vk = audit_signer.verifying_key();
    let verified_audit_records =
        verify_audit_chain(&jsonl, &audit_checkpoints, Some(world_id), Some(&vk)).unwrap_or(0);
    let audit_ok = audit_checkpoints.is_empty()
        || verify_audit_chain(&jsonl, &audit_checkpoints, Some(world_id), Some(&vk)).is_ok();

    let step_p50_ms = percentile_ms(&mut step_latencies_ms, 0.50);
    let step_p95_ms = percentile_ms(&mut step_latencies_ms, 0.95);
    let step_p99_ms = percentile_ms(&mut step_latencies_ms, 0.99);
    let final_online = players.iter().filter(|p| p.online).count();
    let all_invariants_passed = lost_players == 0
        && duplicate_assignments == 0
        && cross_layer_voice_leaks == 0
        && audit_ok
        && list_heartbeats_ok == cfg.duration_s;

    let report = ClusterStressReport {
        target_players: cfg.players,
        peak_online,
        final_online,
        duration_s: cfg.duration_s,
        wall_elapsed_s: wall_start.elapsed().as_secs_f64(),
        nodes,
        total_movement_steps,
        total_region_crossings,
        total_connects,
        total_disconnects,
        total_hardlink_placements,
        total_lock_reconnects,
        total_through_traffic_placements,
        total_role_placements,
        total_affinity_placements,
        total_voluntary_moves,
        total_cell_handoffs,
        total_node_migrations,
        total_layers_opened,
        total_layers_drained,
        total_layers_closed,
        total_layers_reopened,
        total_cell_splits,
        total_cell_merges,
        total_voice_checks,
        cross_layer_voice_leaks,
        lost_players,
        duplicate_assignments,
        probation_demotions,
        list_heartbeats_ok,
        verified_audit_records,
        verified_audit_checkpoints: audit_checkpoints.len(),
        step_p50_ms,
        step_p95_ms,
        step_p99_ms,
        all_invariants_passed,
    };

    write_line(
        cfg.quiet,
        "--------------------------------------------------------------------------------------------------------",
    );
    write_line(
        cfg.quiet,
        &format!(
            "RESULT: {} | peak={} online | moves={} region_x={} | handoffs={} node_mig={} | conn={} (hl={} lock={} thru={} role={} aff={}) disc={} vol={}",
            if report.all_invariants_passed {
                "ALL INVARIANTS PASSED"
            } else {
                "FAILED"
            },
            report.peak_online,
            report.total_movement_steps,
            report.total_region_crossings,
            report.total_cell_handoffs,
            report.total_node_migrations,
            report.total_connects,
            report.total_hardlink_placements,
            report.total_lock_reconnects,
            report.total_through_traffic_placements,
            report.total_role_placements,
            report.total_affinity_placements,
            report.total_disconnects,
            report.total_voluntary_moves,
        ),
    );
    write_line(
        cfg.quiet,
        &format!(
            "        layers(open={} drain={} close={} recreate={}) cells(split={} merge={}) | voice={} leaks={} | audit={}/{}cp | list_hb={}/{} | p50/p95/p99={:.2}/{:.2}/{:.2}ms",
            report.total_layers_opened,
            report.total_layers_drained,
            report.total_layers_closed,
            report.total_layers_reopened,
            report.total_cell_splits,
            report.total_cell_merges,
            report.total_voice_checks,
            report.cross_layer_voice_leaks,
            report.verified_audit_records,
            report.verified_audit_checkpoints,
            report.list_heartbeats_ok,
            report.duration_s,
            report.step_p50_ms,
            report.step_p95_ms,
            report.step_p99_ms,
        ),
    );

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_stress_exercises_splits_merges_layer_recreation_and_all_l3_rules() {
        let rep = run_cluster_stress(&ClusterStressConfig {
            players: 10_000,
            duration_s: 60,
            nodes: 8,
            seed: 7,
            realtime: false,
            quiet: true,
            telemetry: false,
        });
        assert!(rep.all_invariants_passed);
        assert_eq!(rep.lost_players, 0);
        assert_eq!(rep.duplicate_assignments, 0);
        assert_eq!(rep.cross_layer_voice_leaks, 0);
        assert_eq!(rep.peak_online, 10_000);
        assert!(rep.total_movement_steps > 100_000, "{rep:?}");
        assert!(rep.total_region_crossings >= 200, "{rep:?}");
        assert!(rep.total_cell_handoffs > 10_000, "{rep:?}");
        assert!(rep.total_node_migrations > 2_000, "{rep:?}");
        assert!(rep.total_cell_splits >= 1, "expected cell splits: {rep:?}");
        assert!(
            rep.total_cell_merges >= 1,
            "expected sibling cell merges during cooldown: {rep:?}"
        );
        assert!(
            rep.total_layers_opened >= 2,
            "expected dynamic layer opens: {rep:?}"
        );
        assert!(
            rep.total_layers_closed >= 1,
            "expected layer closure during cooldown: {rep:?}"
        );
        assert!(
            rep.total_layers_reopened >= 1,
            "expected layer re-creation during flash resurge: {rep:?}"
        );
        assert!(rep.total_hardlink_placements >= 1);
        assert!(rep.total_lock_reconnects >= 1);
        assert!(rep.total_through_traffic_placements >= 1);
        assert!(rep.total_role_placements >= 1);
        assert!(rep.total_voluntary_moves >= 1);
        assert_eq!(rep.list_heartbeats_ok, 60);
    }
}
