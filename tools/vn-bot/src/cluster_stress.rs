// SPDX-License-Identifier: MIT OR Apache-2.0
//! Real-time 10k–45k player cluster stress harness exercising ViNetwork's real platform crates in lockstep:
//! - `vn-cell-manager`: `LayerManager` (L2/L3/L6/L7/L8/L11) + `AutoSplitController` (Cell splits/merges)
//! - `vn-voice`: `VoiceSfu` (0x0A TOC validation, V6 SpaceId-isolated proximity, radio channels, block tokens, Top-N)
//! - `vn-mgmt`: `ReputationLedger` (T6/F-7 probation) + `AuditLog` + Ed25519 `AuditCheckpointSigner` + `verify_audit_chain`
//! - `vn-list`: `WorldDirectory` + Ed25519-signed `WorldDescriptor` live heartbeats
//!
//! Designed to run for 60 real wall-clock seconds (`--realtime`, default) with a 1 Hz live dashboard so operators
//! can watch movement across Cells/nodes, connect/disconnect churn, hotspot layer opening, mid-run node failure
//! failover, off-peak consolidation, and strict invariant verification (`0 lost, 0 dup, 0 cross-layer voice leaks`).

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
    LayerLock, LayerManager, LayerTransition, LayeringPolicy, MomentClass, PlacementRequest,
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
    /// Total player connects / reconnects.
    pub total_connects: u64,
    /// Total player disconnects.
    pub total_disconnects: u64,
    /// Total reconnects honored via persistent `LayerLock` (L11).
    pub total_lock_reconnects: u64,
    /// Total Cell border handoffs.
    pub total_cell_handoffs: u64,
    /// Total cross-node migrations (border crossings + node failover drain).
    pub total_node_migrations: u64,
    /// Total dynamic layers opened via L2 perception pressure.
    pub total_layers_opened: u64,
    /// Total layers drained/closed off-peak via L7.
    pub total_layers_closed: u64,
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
    /// p50 / p95 / p99 simulation step processing latency (ms).
    pub step_p50_ms: f64,
    /// p95 step latency (ms).
    pub step_p95_ms: f64,
    /// p99 step latency (ms).
    pub step_p99_ms: f64,
    /// True iff every single safety & correctness invariant held.
    pub all_invariants_passed: bool,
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
    // Downtown hotspot: [0..2048, 0..2048], Highway corridor: [2048..4096, 0..2048], County: y >= 2048.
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

    // 1. Initialize LayerManager (accelerated hysteresis so open/drain happen cleanly inside 60 s).
    let layer_policy = LayeringPolicy {
        open_sustain_s: 3,
        close_sustain_s: 5,
        min_lifetime_s: 12,
        group_change_gap_s: 3,
        l_max: 16,
        ..LayeringPolicy::default()
    };
    let mut layer_mgr = LayerManager::new(layer_policy.clone());
    let g_downtown = LayerGroupId::new(1);
    let g_highway = LayerGroupId::new(2);
    let g_county = LayerGroupId::new(3);
    for g in [g_downtown, g_highway, g_county] {
        layer_mgr.register_group(g, 0);
    }

    // 2. Initialize 4x4 initial Cells across the 4096x4096 map assigned round-robin to `sim-0..sim-(nodes-1)`.
    let split_policy = SplitMergePolicy {
        split_entities: (cfg.players as u32 / 12).max(250),
        split_tick_p99_us: 8_000,
        split_sustain_s: 3,
        min_cell_extent_m: 256.0,
        merge_entities: (cfg.players as u32 / 40).max(80),
        merge_tick_p99_us: 5_000,
        merge_sustain_s: 6,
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

    // 3. Initialize vn-voice SFU, vn-mgmt Reputation + AuditLog + Checkpoints, and vn-list Directory.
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

    // 4. Pre-allocate player pool (up to target_players + 10% churn reserve).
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
        let fast = i % 5 == 0;
        let speed: f32 = if fast {
            rng.random_range(28.0..52.0)
        } else {
            rng.random_range(3.0..12.0)
        };
        let angle: f32 = rng.random_range(0.0..std::f32::consts::TAU);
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
            role_medic: i % 25 == 0,
            saved_lock: None,
        });
    }

    // Counters
    let mut peak_online = 0_usize;
    let mut total_connects = 0_u64;
    let mut total_disconnects = 0_u64;
    let mut total_lock_reconnects = 0_u64;
    let mut total_cell_handoffs = 0_u64;
    let mut total_node_migrations = 0_u64;
    let mut total_layers_opened = 0_u64;
    let mut total_layers_closed = 0_u64;
    let mut total_cell_splits = 0_u64;
    let mut total_cell_merges = 0_u64;
    let mut total_voice_checks = 0_u64;
    let mut cross_layer_voice_leaks = 0_u64;
    let mut lost_players = 0_u64;
    let mut duplicate_assignments = 0_u64;
    let mut probation_demotions = 0_u64;
    let mut list_heartbeats_ok = 0_u64;
    let mut step_latencies_ms: Vec<f64> = Vec::with_capacity(cfg.duration_s as usize);

    let failed_node = NodeId::new(nodes.min(3)); // sim-2 (NodeId 3) fails at midpoint
    let fail_at_s = (cfg.duration_s / 2).max(2);
    let recover_at_s = ((cfg.duration_s * 3) / 4).max(fail_at_s.saturating_add(2));
    let surge_at_s = (cfg.duration_s / 4).max(1);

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

        // Desired population curve:
        // - sec 1..=8: ramp quickly to target_players
        // - sec 9..recover_at_s: hold ~95-100% target_players with continuous churn
        // - last 25%: gentle off-peak cooldown to ~65% to exercise Cell merges & Layer drain
        let target_online_now = if sec <= 8 {
            (cfg.players.saturating_mul(sec as usize)) / 8
        } else if sec >= recover_at_s {
            (cfg.players.saturating_mul(65)) / 100
        } else {
            cfg.players
        };

        // Scheduled chaos events!
        if sec == surge_at_s {
            event_note.push_str("HOTSPOT_SURGE ");
            let _ = audit_log.append(AuditEntry {
                at: base_unix_s.saturating_add(sec).saturating_mul(1000),
                r#type: "stress.event",
                action: "hotspot_surge",
                uid: 0,
                pid: None,
                detail: "players converging on downtown plaza",
            });
        }

        if sec == fail_at_s {
            event_note.push_str(&format!(
                "NODE_FAIL(sim-{}) ",
                failed_node.get().saturating_sub(1)
            ));
            healthy_nodes.retain(|&n| n != failed_node);
            // Reassign all Cells hosted on `failed_node` to surviving nodes immediately.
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

        if sec == recover_at_s && !healthy_nodes.contains(&failed_node) {
            event_note.push_str(&format!(
                "NODE_REJOIN(sim-{}) ",
                failed_node.get().saturating_sub(1)
            ));
            healthy_nodes.push(failed_node);
            // Rebalance every Nth cell back onto recovered node.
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

        // A. Churn: disconnect ~2% of online players every second (preserving LayerLock for 50%).
        let mut current_online = players.iter().filter(|p| p.online).count();
        let churn_count = (current_online / 50).max(1);
        let extra_disconnects = current_online.saturating_sub(target_online_now);
        let to_disconnect = churn_count.saturating_add(extra_disconnects);
        let mut disc_done = 0_usize;
        let stride = 97_usize;
        let start_idx = ((sec as usize).saturating_mul(131)) % pool_size.max(1);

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

        // B. Connect / reconnect wave to reach target_online_now.
        let to_connect = target_online_now.saturating_sub(current_online);
        let mut conn_done = 0_usize;
        let conn_start = ((sec as usize).saturating_mul(257)) % pool_size.max(1);
        for step in 0..pool_size {
            if conn_done >= to_connect {
                break;
            }
            let idx = (conn_start.saturating_add(step.saturating_mul(stride))) % pool_size;
            if let Some(p) = players.get_mut(idx)
                && !p.online
            {
                // During surge window, bias new joins toward downtown hotspot.
                if sec >= surge_at_s && sec < recover_at_s && idx.is_multiple_of(3) {
                    p.x = rng.random_range(400.0..1600.0);
                    p.y = rng.random_range(400.0..1600.0);
                }
                p.group = group_for_pos(p.x, p.y);
                let speed = (p.vx * p.vx + p.vy * p.vy).sqrt();
                let req = PlacementRequest {
                    player: Some(p.id),
                    component_size: 1,
                    moment: Some(MomentClass::S0Hidden),
                    lock: p.saved_lock,
                    role_tag: p.role_medic.then(|| "medic".to_owned()),
                    speed_mps: speed,
                    ..Default::default()
                };
                let dec = layer_mgr.place_component(p.group, &req, sec);
                if matches!(dec.reason, vn_cell_manager::layers::PlacementReason::Lock) {
                    total_lock_reconnects = total_lock_reconnects.saturating_add(1);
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

        // C. Movement across the map, Cell border handoffs & cross-node migrations.
        let surge_pull = sec >= surge_at_s && sec < recover_at_s;
        for p in &mut players {
            if !p.online {
                continue;
            }
            if surge_pull && p.group == g_downtown {
                // Gently pull downtown players toward plaza (1024, 1024) to create dense crowd pressure.
                let dx = 1024.0 - p.x;
                let dy = 1024.0 - p.y;
                let norm = (dx * dx + dy * dy).sqrt().max(1.0);
                p.vx = (dx / norm) * 18.0;
                p.vy = (dy / norm) * 18.0;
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

            // Check Cell border crossing.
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

            // Check LayerGroup region transition (seamless border placement).
            let new_group = group_for_pos(p.x, p.y);
            if new_group != p.group {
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

        // D. Step LayerManager L2 open / L7 drain triggers across all 3 groups.
        for g in [g_downtown, g_highway, g_county] {
            let open_cnt = layer_mgr.open_layer_count(g).max(1) as u32;
            let group_pop: u32 = (0..layer_policy.l_max)
                .map(|i| layer_mgr.layer_population(g, LayerIndex::new(i)))
                .sum();
            let hotspot_factor = if g == g_downtown && surge_pull { 4 } else { 10 };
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
                        event_note.push_str(&format!("OPEN_L{}(g{}) ", layer.get(), g.get()));
                    }
                    LayerTransition::Draining { layer, .. } => {
                        event_note.push_str(&format!("DRAIN_L{}(g{}) ", layer.get(), g.get()));
                    }
                    LayerTransition::Closed { layer, .. } => {
                        total_layers_closed = total_layers_closed.saturating_add(1);
                        event_note.push_str(&format!("CLOSE_L{}(g{}) ", layer.get(), g.get()));
                    }
                }
            }
        }

        // E. Evaluate AutoSplitController for dynamic Cell splits and merges.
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
                        // Re-assign players of `parent` into exact left/right child Cell.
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
                        event_note.push_str(&format!("SPLIT(c{}) ", parent.get()));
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

        // F. Live Voice SFU V6 isolation & Top-N check on sampled active speakers across layers.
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
            // Test radio + proximity + block token on sampled cohort.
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
                *first = 9 << 3; // 20ms mono code-0 SILK WB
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

        // G. Reputation validated play + periodic fault probation check (vn-mgmt).
        if let Some(p) = players.get((sec as usize) % pool_size.max(1)) {
            reputation.credit_validated_play(p.id, 40, base_unix_s.saturating_add(sec));
            if sec % 5 == 0
                && reputation.record_fault(p.id, FaultKind::RateLimitTrip)
                    == PoolAssignment::Probation
            {
                probation_demotions = probation_demotions.saturating_add(1);
            }
        }

        // H. Publish Ed25519-signed WorldDescriptor heartbeat into vn-list WorldDirectory.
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

        // Sign an Ed25519 audit checkpoint every 15 seconds.
        if sec % 15 == 0 || sec == cfg.duration_s {
            let (cnt, head) = audit_log.head();
            audit_checkpoints.push(audit_signer.sign(cnt, head, now_unix.saturating_mul(1000)));
        }

        // I. Verify strict online-player conservation invariant (0 lost, 0 duplicate).
        let cell_sum: usize = cells.values().map(|c| c.entities as usize).sum();
        if cell_sum != current_online {
            lost_players = lost_players.saturating_add(cell_sum.abs_diff(current_online) as u64);
        }
        let layer_sum: usize = [g_downtown, g_highway, g_county]
            .iter()
            .flat_map(|&g| (0..layer_policy.l_max).map(move |i| (g, LayerIndex::new(i))))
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

        let total_open_layers: usize = [g_downtown, g_highway, g_county]
            .iter()
            .map(|&g| layer_mgr.open_layer_count(g))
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
                    "steady"
                } else {
                    event_note.trim()
                }
            ),
        );

        // Real-time pacing: sleep the remainder of the 1-second slot when `--realtime` is enabled.
        if cfg.realtime && sec < cfg.duration_s {
            let target_elapsed = Duration::from_secs(sec);
            let actual_elapsed = wall_start.elapsed();
            if target_elapsed > actual_elapsed {
                std::thread::sleep(target_elapsed.saturating_sub(actual_elapsed));
            }
        }
    }

    // Final uniqueness check on all online PlayerIds.
    let mut seen_online = HashSet::with_capacity(peak_online);
    for p in &players {
        if p.online && !seen_online.insert(p.id) {
            duplicate_assignments = duplicate_assignments.saturating_add(1);
        }
    }

    // Verify full SHA-256 audit chain + all Ed25519 checkpoints!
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
        total_connects,
        total_disconnects,
        total_lock_reconnects,
        total_cell_handoffs,
        total_node_migrations,
        total_layers_opened,
        total_layers_closed,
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
            "RESULT: {} | peak={} online | connects={} (lock_reconn={}) disconnects={} | handoffs={} node_migrations={}",
            if report.all_invariants_passed {
                "ALL INVARIANTS PASSED"
            } else {
                "FAILED"
            },
            report.peak_online,
            report.total_connects,
            report.total_lock_reconnects,
            report.total_disconnects,
            report.total_cell_handoffs,
            report.total_node_migrations
        ),
    );
    write_line(
        cfg.quiet,
        &format!(
            "        layers(+{}/-{}) cells(split={} merge={}) | voice_checks={} leaks={} | audit={} rec / {} cp | list_hb={}/{} | step p50/p95/p99={:.2}/{:.2}/{:.2} ms",
            report.total_layers_opened,
            report.total_layers_closed,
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
    fn cluster_stress_10k_players_fast_pass_all_invariants() {
        let rep = run_cluster_stress(&ClusterStressConfig {
            players: 10_000,
            duration_s: 20,
            nodes: 6,
            seed: 7,
            realtime: false,
            quiet: true,
        });
        assert!(rep.all_invariants_passed);
        assert_eq!(rep.lost_players, 0);
        assert_eq!(rep.duplicate_assignments, 0);
        assert_eq!(rep.cross_layer_voice_leaks, 0);
        assert_eq!(rep.peak_online, 10_000);
        assert!(rep.total_cell_handoffs > 1_000);
        assert!(rep.total_node_migrations > 100);
        assert!(rep.total_connects >= 10_000);
        assert!(rep.total_disconnects > 100);
        assert_eq!(rep.list_heartbeats_ok, 20);
    }
}
